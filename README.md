# Introduction

This project is a SAML Service Provider (SP) example built with
[Flask](https://palletsprojects.com/p/flask/) and
[flask-saml2](https://github.com/mx-moth/flask-saml2).

It is based on the original
[abarto/flask-pysaml2-example](https://github.com/abarto/flask-pysaml2-example)
repository, adapted to use `flask-saml2` instead of direct `pysaml2`
integration.

It demonstrates a complete SP-initiated SSO flow with a pragmatic Flask app
shape: local session management (`flask-login`), JIT user provisioning, and
safe post-auth redirects.

## What This Example Includes

- Login start endpoint: `/auth/saml/login/<idp_name>`
- Assertion Consumer Service (ACS): `/auth/saml/sso/<idp_name>`
- SP metadata endpoint: `/auth/saml/metadata/<idp_name>`
- Local user session with `flask-login`
- JIT user provisioning into SQLite
- IdP metadata fetch + in-memory caching

# Requirements

- [python](https://www.python.org/) 3.12+
- [uv](https://docs.astral.sh/uv/)

`flask-saml2` relies on XML + crypto libraries. Install these system packages
before syncing Python dependencies.

## Mac OS X

```shell
brew install libffi libxml2 libxslt openssl
```

## RHEL/Fedora/CentOS

```shell
sudo yum install libffi-devel libxml2-devel libxslt-devel openssl-devel
```

## Debian/Ubuntu

```shell
sudo apt-get install libffi-dev libxml2-dev libxslt1-dev
```

# Installation

```shell
uv sync
```

# Configuration

Prefer config file or environment variables over editing application code.

## Option A: Instance Config File

Create `instance/config.py` and start from
[`config.py.example`](./config.py.example).

## Option B: Environment Variable For IdP Settings

You can pass IdP settings as JSON:

```shell
export SAML_IDP_SETTINGS_JSON='{"example-oktadev":{"display_name":"Okta Dev","metadata_url":"https://dev-12345678.okta.com/app/foobar/sso/saml/metadata"}}'
```

You can also define explicit IdP values instead of metadata:

```json
{
  "example-manual": {
    "display_name": "Example Manual IdP",
    "entity_id": "urn:example:idp",
    "sso_url": "https://idp.example.test/sso",
    "slo_url": "https://idp.example.test/logout",
    "certificate_path": "keys/idp-signing-cert.pem"
  }
}
```

# Running

```shell
FLASK_APP=flask_saml2_example FLASK_DEBUG=1 uv run flask run --port 5000
```

Or with Docker:

```shell
docker compose up
```

# Minimal SP-Initiated Flow

1. Configure one IdP in `instance/config.py` (or `SAML_IDP_SETTINGS_JSON`).
1. Start the app and open `http://localhost:5000`.
1. Click the IdP login button (`/auth/saml/login/<idp_name>`).
1. Complete login at the IdP and return to `/auth/saml/sso/<idp_name>`.
1. Confirm you land on `/user` and that a local user/session was created.

# SAML Flow (SP-Initiated)

```text
Browser -> Flask SP: GET /auth/saml/login/<idp>
Flask SP -> Browser: 302 to IdP SSO URL (+ AuthnRequest, RelayState)
Browser -> IdP: AuthnRequest
IdP -> Browser: HTML form POST (SAMLResponse + RelayState)
Browser -> Flask SP: POST /auth/saml/sso/<idp>
Flask SP: verify response, provision user, create session
Flask SP -> Browser: 302 to safe RelayState (or /user)
```

# Quick Validation With saml.oktadev.com

1. Run the Flask app and expose it through ngrok:

```shell
ngrok http 5000
```

1. Open `http://saml.oktadev.com` and configure:

- `Issuer`: `urn:example:idp`
- `SAML ACS URL`: `http://<replace-me>.ngrok.io/auth/saml/sso/example-oktadev`
- `SAML Audience URI`: `http://flask-saml2-example`

1. Import SP metadata from:

- `http://<replace-me>.ngrok.io/auth/saml/metadata/example-oktadev`

1. Submit and verify login succeeds.

If successful, output will be similar to:
![img](./docs/_static/validation-success.png)

# Minimal Production Checklist

- Use HTTPS everywhere (ACS, metadata endpoint, app base URL).
- Set a strong `SECRET_KEY`.
- Keep `SESSION_COOKIE_SECURE=true` in production.
- Validate RelayState against same-host or explicit allowlist.
- Cache IdP metadata with timeout and monitor certificate rotation.
- Log auth events but avoid logging full assertions/PII payloads.

# Tests

Run unit tests:

```shell
uv run python -m unittest discover -s tests -p 'test_*.py'
```
