import time
import uuid
from datetime import datetime
from unittest import mock

import jwt as pyjwt
import pytest
import responses
from django.http import HttpRequest
from django.test import RequestFactory, override_settings
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.request import Request
from sentry_relay.auth import generate_key_pair

from sentry.api.authentication import (
    ClientIdSecretAuthentication,
    CloudflareAccessAuthentication,
    DSNAuthentication,
    OrgAuthTokenAuthentication,
    RelayAuthentication,
    RpcSignatureAuthentication,
    UserAuthTokenAuthentication,
)
from sentry.auth.system import SystemToken, is_system_auth
from sentry.hybridcloud.models import ApiKeyReplica, ApiTokenReplica, OrgAuthTokenReplica
from sentry.models.apikey import is_api_key_auth
from sentry.models.apitoken import ApiToken, is_api_token_auth
from sentry.models.orgauthtoken import OrgAuthToken, is_org_auth_token_auth
from sentry.models.projectkey import ProjectKeyStatus
from sentry.models.relay import Relay
from sentry.services.hybrid_cloud.auth import AuthenticatedToken
from sentry.services.hybrid_cloud.rpc import (
    RpcAuthenticationSetupException,
    generate_request_signature,
)
from sentry.silo import SiloMode
from sentry.testutils.cases import TestCase
from sentry.testutils.pytest.fixtures import django_db_all
from sentry.testutils.silo import assume_test_silo_mode, control_silo_test, no_silo_test
from sentry.utils.security.orgauthtoken_token import hash_token


@control_silo_test
class TestClientIdSecretAuthentication(TestCase):
    def setUp(self):
        super().setUp()

        self.auth = ClientIdSecretAuthentication()
        self.org = self.create_organization(owner=self.user)

        self.sentry_app = self.create_sentry_app(name="foo", organization=self.org)

        self.api_app = self.sentry_app.application

    def test_authenticate(self):
        request = HttpRequest()
        request.json_body = {
            "client_id": self.api_app.client_id,
            "client_secret": self.api_app.client_secret,
        }

        user, _ = self.auth.authenticate(request)

        assert user.id == self.sentry_app.proxy_user.id

    def test_without_json_body(self):
        request = HttpRequest()
        request.json_body = None

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)

    def test_missing_client_id(self):
        request = HttpRequest()
        request.json_body = {"client_secret": self.api_app.client_secret}

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)

    def test_missing_client_secret(self):
        request = HttpRequest()
        request.json_body = {"client_id": self.api_app.client_id}

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)

    def test_incorrect_client_id(self):
        request = HttpRequest()
        request.json_body = {"client_id": "notit", "client_secret": self.api_app.client_secret}

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)

    def test_incorrect_client_secret(self):
        request = HttpRequest()
        request.json_body = {"client_id": self.api_app.client_id, "client_secret": "notit"}

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)


class TestDSNAuthentication(TestCase):
    def setUp(self):
        super().setUp()

        self.auth = DSNAuthentication()
        self.org = self.create_organization(owner=self.user)
        self.project = self.create_project(organization=self.org)
        self.project_key = self.create_project_key(project=self.project)

    def test_authenticate(self):
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = f"DSN {self.project_key.dsn_public}"

        result = self.auth.authenticate(request)
        assert result is not None

        user, auth = result
        assert user.is_anonymous
        assert auth == self.project_key

    def test_inactive_key(self):
        self.project_key.update(status=ProjectKeyStatus.INACTIVE)
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = f"DSN {self.project_key.dsn_public}"

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)


class TestOrgAuthTokenAuthentication(TestCase):
    def setUp(self):
        super().setUp()

        self.auth = OrgAuthTokenAuthentication()
        self.org = self.create_organization(owner=self.user)
        self.token = "sntrys_abc123_xyz"
        self.org_auth_token = OrgAuthToken.objects.create(
            name="Test Token 1",
            token_hashed=hash_token(self.token),
            organization_id=self.org.id,
            token_last_characters="xyz",
            scope_list=[],
            date_last_used=None,
        )

    def test_authenticate(self):
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = f"Bearer {self.token}"

        result = self.auth.authenticate(request)
        assert result is not None

        user, auth = result
        assert user.is_anonymous
        assert AuthenticatedToken.from_token(auth) == AuthenticatedToken.from_token(
            self.org_auth_token
        )

    def test_no_match(self):
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = "Bearer sntrys_abc"

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)

    def test_inactive_key(self):
        self.org_auth_token.update(date_deactivated=datetime.now())
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = f"Bearer {self.token}"

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)


class TestTokenAuthentication(TestCase):
    def setUp(self):
        super().setUp()

        self.auth = UserAuthTokenAuthentication()
        self.org = self.create_organization(owner=self.user)
        self.token = "abc123"
        self.api_token = ApiToken.objects.create(
            token=self.token,
            user=self.user,
        )

    def test_authenticate(self):
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = f"Bearer {self.token}"

        result = self.auth.authenticate(request)
        assert result is not None

        user, auth = result
        assert user.is_anonymous is False
        assert user.id == self.user.id
        assert AuthenticatedToken.from_token(auth) == AuthenticatedToken.from_token(self.api_token)

    def test_no_match(self):
        request = HttpRequest()
        request.META["HTTP_AUTHORIZATION"] = "Bearer abc"

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)


@django_db_all
@pytest.mark.parametrize("internal", [True, False])
def test_registered_relay(internal):
    sk, pk = generate_key_pair()
    relay_id = str(uuid.uuid4())

    data = {"some_data": "hello"}
    packed, signature = sk.pack(data)
    request = RequestFactory().post("/", data=packed, content_type="application/json")
    request.META["HTTP_X_SENTRY_RELAY_SIGNATURE"] = signature
    request.META["HTTP_X_SENTRY_RELAY_ID"] = relay_id
    request.META["REMOTE_ADDR"] = "200.200.200.200"  # something that is NOT local network

    Relay.objects.create(relay_id=relay_id, public_key=str(pk))
    if internal:
        white_listed_pk = [str(pk)]  # mark the relay as internal
    else:
        white_listed_pk = []

    authenticator = RelayAuthentication()
    with override_settings(SENTRY_RELAY_WHITELIST_PK=white_listed_pk):
        authenticator.authenticate(request)

    # now the request should contain a relay
    relay = request.relay
    assert relay.is_internal == internal
    assert relay.public_key == str(pk)
    # data should be deserialized in request.relay_request_data
    assert request.relay_request_data == data


@django_db_all
@pytest.mark.parametrize("internal", [True, False])
def test_statically_configured_relay(settings, internal):
    sk, pk = generate_key_pair()
    relay_id = str(uuid.uuid4())

    data = {"some_data": "hello"}
    packed, signature = sk.pack(data)
    request = RequestFactory().post("/", data=packed, content_type="application/json")
    request.META["HTTP_X_SENTRY_RELAY_SIGNATURE"] = signature
    request.META["HTTP_X_SENTRY_RELAY_ID"] = relay_id
    request.META["REMOTE_ADDR"] = "200.200.200.200"  # something that is NOT local network

    relay_options = {relay_id: {"internal": internal, "public_key": str(pk)}}

    settings.SENTRY_OPTIONS["relay.static_auth"] = relay_options
    authenticator = RelayAuthentication()
    authenticator.authenticate(request)

    # now the request should contain a relay
    relay = request.relay
    assert relay.is_internal == internal
    assert relay.public_key == str(pk)
    # data should be deserialized in request.relay_request_data
    assert request.relay_request_data == data


@control_silo_test
class TestRpcSignatureAuthentication(TestCase):
    def setUp(self):
        super().setUp()

        self.auth = RpcSignatureAuthentication()
        self.org = self.create_organization(owner=self.user)

    @override_settings(RPC_SHARED_SECRET=["a-long-secret-key"])
    def test_authenticate_success(self):
        data = b'{"meta":{},"args":{"id":1}'
        request = RequestFactory().post("/", data=data, content_type="application/json")
        request = Request(request=request)

        signature = generate_request_signature(request.path_info, request.body)
        request.META["HTTP_AUTHORIZATION"] = f"rpcsignature {signature}"

        user, token = self.auth.authenticate(request)
        assert user.is_anonymous
        assert token == signature

    def test_authenticate_old_key_validates(self):
        request = RequestFactory().post("/", data="", content_type="application/json")
        with override_settings(RPC_SHARED_SECRET=["an-old-key"]):
            signature = generate_request_signature(request.path_info, request.body)
            request.META["HTTP_AUTHORIZATION"] = f"rpcsignature {signature}"

        request = Request(request=request)

        # Update settings so that we have a new key
        with override_settings(RPC_SHARED_SECRET=["a-long-secret-key", "an-old-key"]):
            user, token = self.auth.authenticate(request)

        assert user.is_anonymous
        assert token == signature

    def test_authenticate_without_signature(self):
        request = RequestFactory().post("/", data="", content_type="application/json")
        request.META["HTTP_AUTHORIZATION"] = "Bearer abcdef"

        request = Request(request=request)

        assert self.auth.authenticate(request) is None

    @override_settings(RPC_SHARED_SECRET=["a-long-secret-key"])
    def test_authenticate_invalid_signature(self):
        request = RequestFactory().post("/", data="", content_type="application/json")
        request.META["HTTP_AUTHORIZATION"] = "rpcsignature abcdef"

        request = Request(request=request)

        with pytest.raises(AuthenticationFailed):
            self.auth.authenticate(request)

    def test_authenticate_no_shared_secret(self):
        request = RequestFactory().post("/", data="", content_type="application/json")
        request.META["HTTP_AUTHORIZATION"] = "rpcsignature abcdef"

        request = Request(request=request)

        with override_settings(RPC_SHARED_SECRET=None):
            with pytest.raises(RpcAuthenticationSetupException):
                self.auth.authenticate(request)


@no_silo_test
class TestAuthTokens(TestCase):
    def test_system_tokens(self):
        sys_token = SystemToken()
        auth_token = AuthenticatedToken.from_token(sys_token)

        assert auth_token.entity_id is None
        assert auth_token.user_id is None
        assert is_system_auth(sys_token) and is_system_auth(auth_token)
        assert auth_token.organization_id is None
        assert auth_token.application_id is None
        assert auth_token.allowed_origins == sys_token.get_allowed_origins()
        assert auth_token.scopes == sys_token.get_scopes()
        assert auth_token.audit_log_data == sys_token.get_audit_log_data()

    def test_api_tokens(self):
        app = self.create_sentry_app(user=self.user, organization_id=self.organization.id)
        app_install = self.create_sentry_app_installation(
            organization=self.organization, user=self.user, slug=app.slug
        )
        with assume_test_silo_mode(SiloMode.CONTROL):
            at = app_install.api_token
        with assume_test_silo_mode(SiloMode.REGION):
            atr = ApiTokenReplica.objects.get(apitoken_id=at.id)

        assert at.organization_id

        for token in [at, atr]:
            auth_token = AuthenticatedToken.from_token(token)

            assert auth_token.entity_id == at.id
            assert auth_token.user_id == app.proxy_user_id
            assert is_api_token_auth(token) and is_api_token_auth(auth_token)
            assert auth_token.organization_id == self.organization.id
            assert auth_token.application_id == app.application_id
            assert auth_token.allowed_origins == token.get_allowed_origins()
            assert auth_token.scopes == token.get_scopes()
            assert auth_token.audit_log_data == token.get_audit_log_data()

    def test_api_keys(self):
        ak = self.create_api_key(organization=self.organization, scope_list=["projects:read"])
        with assume_test_silo_mode(SiloMode.REGION):
            akr = ApiKeyReplica.objects.get(apikey_id=ak.id)

        for token in [ak, akr]:
            auth_token = AuthenticatedToken.from_token(token)

            assert auth_token.entity_id == ak.id
            assert auth_token.user_id is None
            assert is_api_key_auth(token) and is_api_key_auth(auth_token)
            assert auth_token.organization_id == self.organization.id
            assert auth_token.application_id is None
            assert auth_token.allowed_origins == token.get_allowed_origins()
            assert auth_token.scopes == token.get_scopes()
            assert auth_token.audit_log_data == token.get_audit_log_data()

    def test_org_auth_tokens(self):
        oat = OrgAuthToken.objects.create(
            organization_id=self.organization.id,
            name="token 1",
            token_hashed="ABCDEF",
            token_last_characters="xyz1",
            scope_list=["org:ci"],
            date_last_used=None,
        )
        with assume_test_silo_mode(SiloMode.REGION):
            oatr = OrgAuthTokenReplica.objects.get(orgauthtoken_id=oat.id)

        for token in [oat, oatr]:
            auth_token = AuthenticatedToken.from_token(token)

            assert auth_token.entity_id == oat.id
            assert auth_token.user_id is None
            assert is_org_auth_token_auth(token) and is_org_auth_token_auth(auth_token)
            assert auth_token.organization_id == self.organization.id
            assert auth_token.application_id is None
            assert auth_token.allowed_origins == token.get_allowed_origins()
            assert auth_token.scopes == token.get_scopes()
            assert auth_token.audit_log_data == token.get_audit_log_data()


# RSA key pair for testing Cloudflare Access JWT tokens
CF_ACCESS_RSA_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MAs9UANubhBUQcHb
xeHhEjgmxqCa8sld0x0XVFY5g7Q7vv8xaOC/bHuPLVAzqbBKj8qSwkgx8CHQN3Fo
s3i6TqvM1G0pIqU9FBTL0QqFHcr/muUzQ7LsdCfEQU93F+PXPtw6LhdJaUYB4VmU
lhCdD9ZSvzLqsXfxtx5kGyQhq9b8XM1X0PQHS2rHvTOhK8BfQmxNxOLh1utICi4v
E1mUK0PbkBBz0E1m0kNNczidSJd+vcOSiO+T1OvAPrfLxS0BFcUKT+WT9F0EPFKF
s1Pf+Z5i5bFPLjPOJdOV08EkuqNqJRnDZWHqoQIDAQABAoIBADw0E1c1HgujE4jB
QnQzqL7B8NL24s2YUGO8yJFuZayaqQH+2zAcYT6CjXxr7lBHgaZ7rL02ulpYsCT0
S1rNJJRshRwxbS0IyUjQvTNzGeBf/pD1kxCvkWJ/3C5gnaNxLM2v3xqEkK4bvr/5
YqqN7WAvMu7nEuKAMF/thB1rr4BLqWIAjE1Ek/O0P/HXLCTGc0l4Bz0H3FS7JEGc
JRLNxUy25kQQCOy5e4VE1E4i7F/UaLWCwdFIrk5lA+4hKQdQYXlmTJmbcAST1Szi
6WFlN9FKahKJgO9fQdVHyLMA/vPO/9ZfmYguWvvXbfpNfBNhBbMIJNMC3qbUJAMa
X1H3lzECgYEA7WHuCs3VIwbZ/xCK4p0xjsIT8O8C4HwAbYw+0J3t5r6G0TTRPVXL
k2aKLB0qzpMJfVKbKJQXKKJKhTVAIH8S3jKP8EHmAKU/W0O0qB3B6jFOkLJfBB3M
BVUF5JgVqXX7aFKi/6d4Fa2sWFRJVxKJs0OVqfE1VfP0g8b8H6CZiX0CgYEA4mJw
mP1z7KsV3Q6gTHnpGRkwxg9fK8YL1X6I7NHnT5WHKUN6F4aG1KzKfRV0Z7tLT7OL
t5F2POfZVLOE5Yf/Tba1F4s0gCq8pJ3MglJmOvv0FXgzpXVz8R8L/jZM0MqXyhKE
u/4F+t2H8ZUUJ0Y6S5TMkCPmRaWh3eqm5C0gEfUCgYBb8lYyN5wZ7GY0BKi2QBi3
Yb8jgF7H8gg0KkZ/+9rZ7dHGsNT9nFL6wyz5EhL6DT9z7P0z7mK9EyRNZHKH9k9Y
9bCzB7j5n2ckJ7hN2NqMgF5zDqxbLx2zOfrF/t/7z7ql9Ru+6HhPJfXvl8R8V6jp
H0a3xvD9RzJ1qU7bSJo7LQKBgQC1pEyNpP8YZ+RVjJFxPQAl0PrLvBEbHmf1E5RM
l3i2C8bfvpRLXt1nF7SRKT5A9UzY3EpAuFCCiO7mH6gYjWOK/2XwFylZ8TF2R/XZ
q3x3L7q3wCqp0h3qxmLwO6R7X7Y1sEHuE4t/GHuL5jOmCYrKPPDGJr8a3/DKlxWR
z/7HhQKBgQCnqKOAq+Fq+GjG2Y3S+U6N8XYM5sMVy3jFqS+rdmZ0lCj0sBiJCy6S
fBpJK+mMMi5bhED3xrQ9wLNz5gKsV/H2P9YvPJsqJEzGUeB3u3l3Y8D6+jQd7u0A
Yc7jyD1g3W5r5EZ8Ld9YEh6F3P4xD0bsHVeP7+B1kKQnN9M7EQ==
-----END RSA PRIVATE KEY-----"""

CF_ACCESS_RSA_PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy
F8PbnGy0AHB7MAs9UANubhBUQcHbxeHhEjgmxqCa8sld0x0XVFY5g7Q7vv8xaOC/
bHuPLVAzqbBKj8qSwkgx8CHQN3Fos3i6TqvM1G0pIqU9FBTL0QqFHcr/muUzQ7Ls
dCfEQU93F+PXPtw6LhdJaUYB4VmUlhCdD9ZSvzLqsXfxtx5kGyQhq9b8XM1X0PQH
S2rHvTOhK8BfQmxNxOLh1utICi4vE1mUK0PbkBBz0E1m0kNNczidSJd+vcOSiO+T
1OvAPrfLxS0BFcUKT+WT9F0EPFKFs1Pf+Z5i5bFPLjPOJdOV08EkuqNqJRnDZWHq
oQIDAQAB
-----END PUBLIC KEY-----"""

# JWK format of the public key (for JWKS mock response)
CF_ACCESS_RSA_JWK = {
    "kty": "RSA",
    "kid": "test-key-id",
    "use": "sig",
    "alg": "RS256",
    "n": "0Z3VS5JJcds3xfn_ygWyF8PbnGy0AHB7MAs9UANubhBUQcHbxeHhEjgmxqCa8sld0x0XVFY5g7Q7vv8xaOC_bHuPLVAzqbBKj8qSwkgx8CHQN3Fos3i6TqvM1G0pIqU9FBTL0QqFHcr_muUzQ7LsdCfEQU93F-PXPtw6LhdJaUYB4VmUlhCdD9ZSvzLqsXfxtx5kGyQhq9b8XM1X0PQHS2rHvTOhK8BfQmxNxOLh1utICi4vE1mUK0PbkBBz0E1m0kNNczidSJd-vcOSiO-T1OvAPrfLxS0BFcUKT-WT9F0EPFKFs1Pf-Z5i5bFPLjPOJdOV08EkuqNqJRnDZWHqoQ",
    "e": "AQAB",
}


@no_silo_test
class TestCloudflareAccessAuthentication(TestCase):
    def setUp(self):
        super().setUp()
        self.auth = CloudflareAccessAuthentication()
        self.org = self.create_organization(owner=self.user)
        self.team_domain = "testteam.cloudflareaccess.com"
        self.audience = "test-audience-tag-12345"
        self.jwks_url = f"https://{self.team_domain}/cdn-cgi/access/certs"

    def _create_cf_access_token(
        self, email=None, aud=None, exp=None, kid="test-key-id", extra_claims=None
    ):
        """Create a Cloudflare Access JWT token for testing."""
        now = int(time.time())
        claims = {
            "aud": aud or self.audience,
            "email": email or self.user.email,
            "exp": exp or (now + 3600),
            "iat": now,
            "nbf": now,
            "iss": f"https://{self.team_domain}",
            "sub": "test-user-id",
            "type": "app",
            "identity_nonce": "test-nonce",
            "custom": {"groups": ["engineering"]},
        }
        if extra_claims:
            claims.update(extra_claims)

        headers = {"kid": kid, "alg": "RS256", "typ": "JWT"}
        return pyjwt.encode(claims, CF_ACCESS_RSA_PRIVATE_KEY, algorithm="RS256", headers=headers)

    def _mock_jwks_response(self):
        """Add a mock response for the JWKS endpoint."""
        responses.add(
            responses.GET,
            self.jwks_url,
            json={"keys": [CF_ACCESS_RSA_JWK]},
            status=200,
        )

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_success(self, mock_options):
        """Test successful authentication with a valid CF Access token."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        self._mock_jwks_response()
        token = self._create_cf_access_token()

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        result = self.auth.authenticate(request)
        assert result is not None

        user, auth = result
        assert user.is_anonymous is False
        assert user.id == self.user.id

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_with_jwt_assertion_header(self, mock_options):
        """Test authentication using the Cf-Access-Jwt-Assertion header."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        self._mock_jwks_response()
        token = self._create_cf_access_token()

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_JWT_ASSERTION"] = token

        result = self.auth.authenticate(request)
        assert result is not None

        user, auth = result
        assert user.id == self.user.id

    @mock.patch("sentry.options.get")
    def test_authenticate_disabled(self, mock_options):
        """Test that authentication returns None when disabled."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": False,
        }.get(key)

        token = self._create_cf_access_token()
        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        result = self.auth.authenticate(request)
        assert result is None

    @mock.patch("sentry.options.get")
    def test_authenticate_no_token(self, mock_options):
        """Test that authentication returns None when no CF Access token is present."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        request = HttpRequest()
        # No CF Access token header

        result = self.auth.authenticate(request)
        assert result is None

    @mock.patch("sentry.options.get")
    def test_authenticate_missing_configuration(self, mock_options):
        """Test that authentication fails when configuration is missing."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": "",  # Missing
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        token = self._create_cf_access_token()
        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "not properly configured" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_invalid_audience(self, mock_options):
        """Test that authentication fails with wrong audience."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": "different-audience",
        }.get(key)

        self._mock_jwks_response()
        token = self._create_cf_access_token()  # Uses self.audience

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "Invalid Cloudflare Access token" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_expired_token(self, mock_options):
        """Test that authentication fails with an expired token."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        self._mock_jwks_response()
        # Create a token that expired 1 hour ago
        token = self._create_cf_access_token(exp=int(time.time()) - 3600)

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "Invalid Cloudflare Access token" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_user_not_found(self, mock_options):
        """Test that authentication fails when user email doesn't match any Sentry user."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        self._mock_jwks_response()
        token = self._create_cf_access_token(email="nonexistent@example.com")

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "No active Sentry user found for the authenticated email" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_missing_email_claim(self, mock_options):
        """Test that authentication fails when email claim is missing."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        self._mock_jwks_response()
        # Create token with email=None to simulate missing claim
        now = int(time.time())
        claims = {
            "aud": self.audience,
            # "email" is intentionally missing
            "exp": now + 3600,
            "iat": now,
            "sub": "test-user-id",
        }
        headers = {"kid": "test-key-id", "alg": "RS256", "typ": "JWT"}
        token = pyjwt.encode(
            claims, CF_ACCESS_RSA_PRIVATE_KEY, algorithm="RS256", headers=headers
        )

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "missing email claim" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_invalid_signature(self, mock_options):
        """Test that authentication fails with an invalid token signature."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        self._mock_jwks_response()
        token = self._create_cf_access_token()
        # Corrupt the signature by modifying the last part
        parts = token.split(".")
        parts[2] = parts[2][:-5] + "XXXXX"
        corrupted_token = ".".join(parts)

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = corrupted_token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "Invalid Cloudflare Access token" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_unknown_key_id(self, mock_options):
        """Test that authentication fails when the key ID doesn't match any known key."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        # Mock JWKS with a different key ID
        responses.add(
            responses.GET,
            self.jwks_url,
            json={"keys": [{**CF_ACCESS_RSA_JWK, "kid": "different-key-id"}]},
            status=200,
        )
        # Second call after cache clear
        responses.add(
            responses.GET,
            self.jwks_url,
            json={"keys": [{**CF_ACCESS_RSA_JWK, "kid": "different-key-id"}]},
            status=200,
        )

        token = self._create_cf_access_token()  # Uses kid="test-key-id"

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "Invalid Cloudflare Access token" in str(exc_info.value)

    @responses.activate
    @mock.patch("sentry.options.get")
    def test_authenticate_jwks_fetch_failure(self, mock_options):
        """Test that authentication fails when JWKS endpoint is unreachable."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        responses.add(
            responses.GET,
            self.jwks_url,
            status=500,
        )

        token = self._create_cf_access_token()

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = token

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "Invalid Cloudflare Access token" in str(exc_info.value)

    @mock.patch("sentry.options.get")
    def test_authenticate_malformed_token(self, mock_options):
        """Test that authentication fails with a malformed token."""
        mock_options.side_effect = lambda key: {
            "auth.cloudflare-access.enabled": True,
            "auth.cloudflare-access.team-domain": self.team_domain,
            "auth.cloudflare-access.audience": self.audience,
        }.get(key)

        request = HttpRequest()
        request.META["HTTP_CF_ACCESS_TOKEN"] = "not.a.valid.jwt.token"

        with pytest.raises(AuthenticationFailed) as exc_info:
            self.auth.authenticate(request)
        assert "Invalid Cloudflare Access token" in str(exc_info.value)
