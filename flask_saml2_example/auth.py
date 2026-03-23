from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, TypedDict
from urllib.parse import urlparse

import requests

from flask import (
    Blueprint,
    abort,
    current_app,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue
from flask_login import login_required, login_user, logout_user
from flask_saml2.exceptions import CannotHandleAssertion
from flask_saml2.sp import IdPHandler, ServiceProvider
from flask_saml2.utils import certificate_from_string

from . import cache, db
from .orm import User


auth_blueprint = Blueprint('auth', __name__)


@dataclass(frozen=True)
class IdPConfig:
    display_name: str
    entity_id: str
    sso_url: str
    slo_url: str
    certificate_pem: str


class IdPMetadataValues(TypedDict):
    entity_id: str
    sso_url: str
    slo_url: str
    certificate_pem: str


def _idp_config_cache_key(idp_name: str, settings: Mapping[str, Any]) -> str:
    """Return a stable cache key that invalidates when IdP settings change."""

    import hashlib
    import json

    payload = json.dumps(settings, sort_keys=True, separators=(',', ':'), default=str)
    digest = hashlib.sha256(payload.encode('utf-8')).hexdigest()
    return f'saml:idp-config:{idp_name}:{digest}'


def _is_safe_redirect_url(url: str) -> bool:
    """Allow only relative paths or hosts explicitly trusted by config."""

    parsed_url = urlparse(url)

    if parsed_url.scheme == '' and not parsed_url.netloc:
        return url.startswith('/')

    if parsed_url.scheme not in ('http', 'https'):
        return False

    allowed_hosts = set(current_app.config.get('ALLOWED_REDIRECT_HOSTS', ()))
    allowed_hosts.add(request.host)
    return parsed_url.netloc in allowed_hosts


def _resolve_relay_state(default_redirect: str) -> str:
    """Resolve RelayState while enforcing safe redirects."""

    relay_state = request.form.get('RelayState')
    if not relay_state:
        return default_redirect

    if _is_safe_redirect_url(relay_state):
        return relay_state

    current_app.logger.warning('Unsafe RelayState was ignored')
    return default_redirect


def _get_attribute(
    available_attributes: Mapping[str, Any],
    attribute_names: tuple[str, ...],
    default: str = '',
) -> str:
    """Return first non-empty value from known aliases."""

    for attribute_name in attribute_names:
        value = available_attributes.get(attribute_name)
        if isinstance(value, list) and value:
            return str(value[0])
        if isinstance(value, str) and value:
            return value
    return default


def _normalize_certificate_pem(certificate_value: str) -> str:
    """Return certificate text in PEM format suitable for OpenSSL parsing."""

    stripped = certificate_value.strip()
    if '-----BEGIN CERTIFICATE-----' in stripped:
        return stripped

    lines = [line.strip() for line in stripped.splitlines()]
    body_lines = [
        line
        for line in lines
        if line and not line.startswith('-----BEGIN') and not line.startswith('-----END')
    ]
    body = ''.join(body_lines) if body_lines else ''.join(stripped.split())
    wrapped = '\n'.join(body[index:index + 64] for index in range(0, len(body), 64))
    return f'-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----'


def _get_idp_metadata(metadata_url: str) -> str:
    """Fetch IdP metadata XML and cache it using Flask-Caching."""

    ttl = int(current_app.config.get('SAML_METADATA_CACHE_TTL_SECONDS', 3600))
    timeout = float(current_app.config.get('SAML_METADATA_TIMEOUT_SECONDS', 5))
    cache_key = f'saml:idp-metadata:{metadata_url}'

    if ttl > 0:
        cached_metadata = cache.get(cache_key)
        if cached_metadata is not None:
            return str(cached_metadata)

    response = requests.get(metadata_url, timeout=timeout)
    response.raise_for_status()
    metadata = response.text

    if ttl > 0:
        cache.set(cache_key, metadata, timeout=ttl)

    return metadata


def _extract_idp_values_from_metadata(metadata_xml: str) -> IdPMetadataValues:
    """Return entity_id, sso_url, slo_url and signing certificate from IdP metadata."""

    from lxml import etree  # type: ignore[import-untyped]

    namespace_map = {
        'md': 'urn:oasis:names:tc:SAML:2.0:metadata',
        'ds': 'http://www.w3.org/2000/09/xmldsig#',
    }
    xml_tree = etree.fromstring(metadata_xml.encode('utf-8'))

    entity_id = xml_tree.get('entityID')
    if not entity_id:
        raise RuntimeError('IdP metadata is missing the entityID attribute.')

    def _find_service_url(service_name: str) -> str:
        candidates = xml_tree.xpath(
            f'./md:IDPSSODescriptor/md:{service_name}[@Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"]/@Location',
            namespaces=namespace_map,
        )
        if not candidates:
            candidates = xml_tree.xpath(
                f'./md:IDPSSODescriptor/md:{service_name}/@Location',
                namespaces=namespace_map,
            )
        if not candidates:
            raise RuntimeError(f'IdP metadata is missing {service_name} endpoint URL.')
        return str(candidates[0])

    sso_url = _find_service_url('SingleSignOnService')
    slo_url = _find_service_url('SingleLogoutService')

    signing_certificates = xml_tree.xpath(
        './md:IDPSSODescriptor/md:KeyDescriptor[@use="signing"]/ds:KeyInfo/ds:X509Data/ds:X509Certificate/text()',
        namespaces=namespace_map,
    )
    if not signing_certificates:
        signing_certificates = xml_tree.xpath(
            './md:IDPSSODescriptor/md:KeyDescriptor/ds:KeyInfo/ds:X509Data/ds:X509Certificate/text()',
            namespaces=namespace_map,
        )
    if not signing_certificates:
        raise RuntimeError('IdP metadata is missing signing certificate data.')

    return {
        'entity_id': entity_id,
        'sso_url': sso_url,
        'slo_url': slo_url,
        'certificate_pem': _normalize_certificate_pem(str(signing_certificates[0])),
    }


def _certificate_pem_from_file(certificate_path: str) -> str:
    """Read a PEM certificate file and normalize to base64 body."""

    path = Path(certificate_path)
    if not path.is_absolute():
        path = Path(current_app.root_path).parent / path

    file_contents = path.read_text(encoding='utf-8')
    normalized = _normalize_certificate_pem(file_contents)
    if not normalized:
        raise RuntimeError(f'No certificate data found in {path}.')
    return normalized


def _get_idp_settings(idp_name: str) -> dict[str, Any]:
    idp_settings = current_app.config.get('SAML_IDP_SETTINGS', {})
    if idp_name not in idp_settings:
        raise KeyError(f'Settings for IDP "{idp_name}" not found on SAML_IDP_SETTINGS.')
    raw_settings = idp_settings[idp_name]
    if not isinstance(raw_settings, dict):
        raise RuntimeError(f'IDP settings for "{idp_name}" must be a dictionary.')
    return raw_settings


def _build_idp_config(idp_name: str) -> IdPConfig:
    """Build IdP configuration, resolving metadata_url when provided."""

    settings = _get_idp_settings(idp_name)
    display_name = str(settings.get('display_name', idp_name))

    if 'metadata_url' in settings:
        metadata = _get_idp_metadata(str(settings['metadata_url']))
        metadata_values = _extract_idp_values_from_metadata(metadata)
        return IdPConfig(
            display_name=display_name,
            entity_id=metadata_values['entity_id'],
            sso_url=metadata_values['sso_url'],
            slo_url=metadata_values['slo_url'],
            certificate_pem=metadata_values['certificate_pem'],
        )

    required_fields = ('entity_id', 'sso_url', 'slo_url')
    missing_fields = [field for field in required_fields if field not in settings]
    if missing_fields:
        missing = ', '.join(missing_fields)
        raise RuntimeError(
            f'IDP settings for "{idp_name}" are missing {missing}. '
            'Provide these fields or set metadata_url.'
        )

    if 'certificate' in settings:
        certificate_pem = _normalize_certificate_pem(str(settings['certificate']))
    elif 'certificate_path' in settings:
        certificate_pem = _certificate_pem_from_file(str(settings['certificate_path']))
    else:
        raise RuntimeError(
            f'IDP settings for "{idp_name}" must provide certificate or certificate_path when metadata_url is not used.'
        )

    return IdPConfig(
        display_name=display_name,
        entity_id=str(settings['entity_id']),
        sso_url=str(settings['sso_url']),
        slo_url=str(settings['slo_url']),
        certificate_pem=certificate_pem,
    )


def _get_idp_config(idp_name: str) -> IdPConfig:
    """Get IdP config from cache (or build + cache on miss)."""

    settings = _get_idp_settings(idp_name)
    cache_ttl = int(
        current_app.config.get(
            'SAML_IDP_CONFIG_CACHE_TTL_SECONDS',
            current_app.config.get('SAML_METADATA_CACHE_TTL_SECONDS', 3600),
        )
    )
    cache_key = _idp_config_cache_key(idp_name, settings)

    if cache_ttl > 0:
        cached_value = cache.get(cache_key)
        if isinstance(cached_value, dict):
            try:
                return IdPConfig(**cached_value)
            except TypeError:
                # Ignore malformed cache values and rebuild from source config.
                pass

    idp_config = _build_idp_config(idp_name)
    if cache_ttl > 0:
        cache.set(cache_key, idp_config.__dict__, timeout=cache_ttl)

    return idp_config


class NamedIdPHandler(IdPHandler):
    """Carry app-level IdP name through flask-saml2 handler lifecycle."""

    def __init__(self, sp: ServiceProvider, *, idp_name: str, **kwargs: Any):
        super().__init__(sp, **kwargs)
        self.idp_name = idp_name

    def get_sp_acs_url(self) -> str:
        """Route assertions through the idp-name aware ACS endpoint."""

        return url_for('auth.saml_sso', idp_name=self.idp_name, _external=True)


class ExampleServiceProvider(ServiceProvider):
    """SP wrapper that plugs flask-saml2 login lifecycle into Flask-Login."""

    blueprint_name = 'auth_saml'

    def get_login_url(self) -> str:
        return url_for('auth.auth_saml.login')

    def get_sls_url(self) -> str:
        return url_for('auth.auth_saml.sls', _external=True)

    def get_metadata_url(self) -> str:
        return url_for('auth.auth_saml.metadata', _external=True)

    def get_default_login_return_url(self) -> str | None:
        return url_for('user')

    def get_logout_return_url(self) -> str | None:
        return url_for('index', _external=True)

    def get_sp_entity_id(self) -> str:
        configured_entity_id = current_app.config.get('SAML_SP_ENTITY_ID')
        if configured_entity_id:
            return str(configured_entity_id)
        return self.get_metadata_url()

    def get_identity_providers(self) -> list[dict[str, Any]]:
        providers: list[dict[str, Any]] = []
        for idp_name in current_app.config.get('SAML_IDP_SETTINGS', {}):
            try:
                providers.append(self._provider_definition_for_idp_name(idp_name))
            except Exception:
                current_app.logger.exception('Skipping invalid SAML IdP configuration for %s', idp_name)
        return providers

    def _provider_definition_for_idp_name(self, idp_name: str) -> dict[str, Any]:
        idp_config = _get_idp_config(idp_name)
        return {
            'CLASS': 'flask_saml2_example.auth.NamedIdPHandler',
            'OPTIONS': {
                'idp_name': idp_name,
                'display_name': idp_config.display_name,
                'entity_id': idp_config.entity_id,
                'sso_url': idp_config.sso_url,
                'slo_url': idp_config.slo_url,
                'certificate': certificate_from_string(idp_config.certificate_pem),
            },
        }

    def get_idp_handler_by_name(self, idp_name: str) -> NamedIdPHandler:
        handler = self.make_idp_handler(self._provider_definition_for_idp_name(idp_name))
        return handler

    def get_metadata_context_for_idp(self, idp_name: str) -> dict[str, Any]:
        certificate = ''
        sp_config = self.get_sp_config()
        sp_certificate = sp_config.get('certificate') if isinstance(sp_config, dict) else None
        if sp_certificate is not None:
            from flask_saml2.utils import certificate_to_string

            certificate = certificate_to_string(sp_certificate)

        return {
            'sls_url': self.get_sls_url(),
            'acs_url': url_for('auth.saml_sso', idp_name=idp_name, _external=True),
            'entity_id': self.get_sp_entity_id(),
            'certificate': certificate,
            'nameid_format': str(
                current_app.config.get(
                    'SAML_NAME_ID_FORMAT',
                    'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
                )
            ),
            'org': None,
            'contacts': [],
        }

    def login_successful(self, auth_data, relay_state: str):
        super().login_successful(auth_data, relay_state)

        user_id = auth_data.nameid
        if not user_id:
            abort(401)

        raw_attributes = dict(auth_data.attributes)

        try:
            user = load_user(user_id)
            if user is None:
                attribute_mapping = current_app.config.get('SAML_ATTRIBUTE_MAPPING', {})
                user = User(
                    email=user_id,
                    first_name=_get_attribute(
                        raw_attributes,
                        tuple(attribute_mapping.get('first_name', ('FirstName',))),
                        default='',
                    ),
                    last_name=_get_attribute(
                        raw_attributes,
                        tuple(attribute_mapping.get('last_name', ('LastName',))),
                        default='',
                    ),
                )
                db.session.add(user)
                db.session.commit()
        except Exception:
            db.session.rollback()
            current_app.logger.exception('Failed to provision user during SAML login for %s', user_id)
            abort(500)

        session['saml_attributes'] = raw_attributes
        session['saml_idp_name'] = getattr(auth_data.handler, 'idp_name', None)
        login_user(user)

        redirect_url = relay_state if _is_safe_redirect_url(relay_state) else url_for('user')
        current_app.logger.info('User %s successfully authenticated via SAML', user_id)
        return redirect(redirect_url)


saml_service_provider = ExampleServiceProvider()
auth_blueprint.register_blueprint(saml_service_provider.create_blueprint(), url_prefix='/saml')


def load_user(user_id: str) -> User | None:
    """Resolve a logged-in principal from its SAML subject identifier."""

    return User.query.filter_by(email=user_id).first()


@auth_blueprint.route('/saml/login/<idp_name>')
def saml_login(idp_name: str) -> ResponseReturnValue:
    """Start SP-initiated login by redirecting to the selected IdP."""

    relay_state = request.args.get('next', url_for('user'))
    if not _is_safe_redirect_url(relay_state):
        relay_state = url_for('user')

    try:
        handler = saml_service_provider.get_idp_handler_by_name(idp_name)
    except KeyError:
        current_app.logger.info('Unknown SAML IdP requested: %s', idp_name)
        abort(404)
    except requests.RequestException:
        current_app.logger.warning('Failed to fetch SAML metadata for IdP %s', idp_name, exc_info=True)
        abort(502)
    except Exception:
        current_app.logger.exception('Failed to initialize SAML handler for IdP %s', idp_name)
        abort(500)

    response = redirect(handler.make_login_request_url(relay_state), code=302)
    response.headers['Cache-Control'] = 'no-cache, no-store'
    response.headers['Pragma'] = 'no-cache'
    return response


@auth_blueprint.route('/saml/sso/<idp_name>', methods=['POST'])
def saml_sso(idp_name: str) -> ResponseReturnValue:
    """Handle ACS POST for the selected IdP."""

    saml_response = request.form.get('SAMLResponse')
    if not saml_response:
        current_app.logger.info('Missing SAMLResponse for IdP %s', idp_name)
        abort(400)

    try:
        handler = saml_service_provider.get_idp_handler_by_name(idp_name)
    except KeyError:
        current_app.logger.info('Unknown SAML IdP requested: %s', idp_name)
        abort(404)
    except requests.RequestException:
        current_app.logger.warning('Failed to fetch SAML metadata for IdP %s', idp_name, exc_info=True)
        abort(502)
    except Exception:
        current_app.logger.exception('Failed to initialize SAML handler for IdP %s', idp_name)
        abort(500)

    try:
        response = handler.get_response_parser(saml_response)
        auth_data = handler.get_auth_data(response)
    except CannotHandleAssertion:
        current_app.logger.warning('Invalid SAML response for IdP %s', idp_name, exc_info=True)
        abort(401)
    except Exception:
        current_app.logger.warning('Unexpected SAML parsing failure for IdP %s', idp_name, exc_info=True)
        abort(401)

    return saml_service_provider.login_successful(auth_data, _resolve_relay_state(url_for('user')))


@auth_blueprint.route('/saml/metadata/<idp_name>', methods=['GET'])
def saml_metadata(idp_name: str) -> ResponseReturnValue:
    """Return SP metadata XML for the selected IdP setup."""

    try:
        saml_service_provider.get_idp_handler_by_name(idp_name)
    except KeyError:
        abort(404)
    except requests.RequestException:
        abort(502)
    except Exception:
        abort(500)

    metadata_xml = render_template(
        'flask_saml2_sp/metadata.xml',
        **saml_service_provider.get_metadata_context_for_idp(idp_name),
    )
    response = make_response(metadata_xml)
    response.headers['Content-Type'] = 'application/xml'
    return response


@auth_blueprint.route('/logout')
@login_required
def logout() -> ResponseReturnValue:
    """Clear local session and return to the index page."""

    logout_user()
    saml_service_provider.logout()
    return redirect(url_for('index'))
