import unittest

from unittest.mock import patch

import requests

from flask_saml2_example import create_app


IDP_SIGNING_CERT = (
    'MIICKzCCAdWgAwIBAgIJAM8DxRNtPj90MA0GCSqGSIb3DQEBBQUAMEUxCzAJBgNVBAYTAkFVMRMwEQYDVQQIEwpTb21lLVN0YXRl'
    'MSEwHwYDVQQKExhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQwHhcNMTEwODEyMjA1MTIzWhcNMTIwODExMjA1MTIzWjBFMQswCQYD'
    'VQQGEwJBVTETMBEGA1UECBMKU29tZS1TdGF0ZTEhMB8GA1UEChMYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMFwwDQYJKoZIhvcN'
    'AQEBBQADSwAwSAJBANcNmgm4YlSUAr2xdWei5aRU/DbWtsQ47gjkv28Ekje3ob+6q0M+D5phwYDcv9ygYmuJ5wOi1cPprsWdFWmv'
    'SusCAwEAAaOBpzCBpDAdBgNVHQ4EFgQUzyBR9+vE8bygqvD6CZ/w6aQPikMwdQYDVR0jBG4wbIAUzyBR9+vE8bygqvD6CZ/w6aQP'
    'ikOhSaRHMEUxCzAJBgNVBAYTAkFVMRMwEQYDVQQIEwpTb21lLVN0YXRlMSEwHwYDVQQKExhJbnRlcm5ldCBXaWRnaXRzIFB0eSBM'
    'dGSCCQDPA8UTbT4/dDAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBBQUAA0EAIQuPLA/mlMJAMF680kL7reX5WgyRwAtRzJK6FgNj'
    'E7kRaLZQ79UKYVYa0VAyrRdoNEyVhG4tJFEiQJzaLWsl/A=='
)


DEFAULT_METADATA_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:idp">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>'''+ IDP_SIGNING_CERT + '''</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso" />
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/logout" />
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
'''


class FakeResponseParser:
    def __init__(self, nameid='person@example.com', attributes=None):
        self.nameid = nameid
        self.attributes = attributes or {'FirstName': 'Pat', 'LastName': 'Lee'}


class FakeAuthData:
    def __init__(self, nameid='person@example.com', attributes=None):
        self.nameid = nameid
        self.attributes = attributes or {'FirstName': 'Pat', 'LastName': 'Lee'}
        self.handler = type('Handler', (), {'idp_name': 'example-idp'})()

    def to_dict(self):
        return {
            'handler': 'urn:example:idp',
            'data': {
                'nameid': self.nameid,
                'nameid_format': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
                'attributes': self.attributes,
            },
        }


class FakeIdPHandler:
    def __init__(self):
        self.parsed_saml_response = None
        self.relay_state = None

    def make_login_request_url(self, relay_state):
        self.relay_state = relay_state
        return f'https://idp.example.test/sso?RelayState={relay_state}'

    def get_response_parser(self, saml_response):
        self.parsed_saml_response = saml_response
        return FakeResponseParser()

    def get_auth_data(self, response_parser):
        return FakeAuthData(nameid=response_parser.nameid, attributes=response_parser.attributes)


class AuthRoutesTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                'TESTING': True,
                'SECRET_KEY': 'test-secret',
                'SERVER_NAME': 'localhost:5000',
                'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
                'SAML_IDP_SETTINGS': {
                    'example-idp': {
                        'display_name': 'Example Identity Provider',
                        'metadata_url': 'https://idp.example.test/metadata.xml',
                    }
                },
            }
        )
        self.client = self.app.test_client()

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    def test_metadata_endpoint_exposes_acs_for_idp(self, _mock_get_idp_metadata):
        response = self.client.get('/auth/saml/metadata/example-idp')

        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('AssertionConsumerService', body)
        self.assertIn('/auth/saml/sso/example-idp', body)

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    @patch('flask_saml2_example.auth.saml_service_provider.get_idp_handler_by_name')
    def test_saml_login_rejects_unsafe_next_and_redirects_to_idp(
        self,
        mock_get_handler,
        _mock_get_idp_metadata,
    ):
        fake_handler = FakeIdPHandler()
        mock_get_handler.return_value = fake_handler

        response = self.client.get('/auth/saml/login/example-idp?next=https://evil.example')

        self.assertEqual(response.status_code, 302)
        self.assertEqual(fake_handler.relay_state, '/user')
        self.assertTrue(response.location.startswith('https://idp.example.test/sso'))

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    @patch('flask_saml2_example.auth.saml_service_provider.get_idp_handler_by_name')
    def test_saml_sso_falls_back_to_user_page_for_unsafe_relay_state(
        self,
        mock_get_handler,
        _mock_get_idp_metadata,
    ):
        fake_handler = FakeIdPHandler()
        mock_get_handler.return_value = fake_handler

        response = self.client.post(
            '/auth/saml/sso/example-idp',
            data={
                'SAMLResponse': 'signed-response',
                'RelayState': 'https://evil.example',
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/user'))
        with self.client.session_transaction() as session_state:
            self.assertIn('saml_attributes', session_state)

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    @patch('flask_saml2_example.auth.saml_service_provider.get_idp_handler_by_name')
    def test_saml_sso_uses_provided_safe_relay_state(
        self,
        mock_get_handler,
        _mock_get_idp_metadata,
    ):
        fake_handler = FakeIdPHandler()
        mock_get_handler.return_value = fake_handler

        response = self.client.post(
            '/auth/saml/sso/example-idp',
            data={
                'SAMLResponse': 'signed-response',
                'RelayState': '/custom-next',
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/custom-next'))

    def test_saml_login_returns_not_found_for_unknown_idp(self):
        response = self.client.get('/auth/saml/login/unknown-idp')
        self.assertEqual(response.status_code, 404)

    @patch('flask_saml2_example.auth._get_idp_metadata')
    def test_saml_login_returns_bad_gateway_when_metadata_fetch_fails(self, mock_get_idp_metadata):
        mock_get_idp_metadata.side_effect = requests.exceptions.Timeout('metadata timeout')

        response = self.client.get('/auth/saml/login/example-idp')
        self.assertEqual(response.status_code, 502)

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    @patch('flask_saml2_example.auth.saml_service_provider.get_idp_handler_by_name')
    def test_saml_sso_rejects_missing_saml_response(self, mock_get_handler, _mock_get_idp_metadata):
        response = self.client.post('/auth/saml/sso/example-idp', data={})

        self.assertEqual(response.status_code, 400)
        mock_get_handler.assert_not_called()

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    @patch('flask_saml2_example.auth.saml_service_provider.get_idp_handler_by_name')
    def test_saml_sso_returns_unauthorized_for_invalid_saml_response(
        self,
        mock_get_handler,
        _mock_get_idp_metadata,
    ):
        fake_handler = FakeIdPHandler()
        fake_handler.get_response_parser = lambda _saml_response: (_ for _ in ()).throw(ValueError('bad assertion'))
        mock_get_handler.return_value = fake_handler

        response = self.client.post(
            '/auth/saml/sso/example-idp',
            data={'SAMLResponse': 'not-valid'},
        )

        self.assertEqual(response.status_code, 401)

    @patch('flask_saml2_example.auth._get_idp_metadata', return_value=DEFAULT_METADATA_XML)
    @patch('flask_saml2_example.auth._extract_idp_values_from_metadata')
    def test_idp_config_cache_reuses_parsed_metadata(
        self,
        mock_extract,
        _mock_get_idp_metadata,
    ):
        mock_extract.return_value = {
            'entity_id': 'urn:example:idp',
            'sso_url': 'https://idp.example.test/sso',
            'slo_url': 'https://idp.example.test/logout',
            'certificate_pem': f'-----BEGIN CERTIFICATE-----\n{IDP_SIGNING_CERT}\n-----END CERTIFICATE-----',
        }

        with self.app.app_context():
            from flask_saml2_example.auth import _get_idp_config

            first = _get_idp_config('example-idp')
            second = _get_idp_config('example-idp')

        self.assertEqual(first, second)
        mock_extract.assert_called_once()


if __name__ == '__main__':
    unittest.main()
