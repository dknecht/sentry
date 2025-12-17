from __future__ import annotations

import logging
from typing import Any, Callable, ClassVar, Iterable, List, Optional, Tuple

import jwt as pyjwt
import requests
from django.conf import settings
from django.core.cache import cache
from django.contrib.auth.models import AnonymousUser
from django.utils.crypto import constant_time_compare
from django.utils.encoding import force_str
from rest_framework.authentication import (
    BaseAuthentication,
    BasicAuthentication,
    SessionAuthentication,
    get_authorization_header,
)
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.request import Request
from sentry_relay.exceptions import UnpackError

from sentry import options
from sentry.auth.system import SystemToken, is_internal_ip
from sentry.hybridcloud.models import ApiKeyReplica, ApiTokenReplica, OrgAuthTokenReplica
from sentry.models.apiapplication import ApiApplication
from sentry.models.apikey import ApiKey
from sentry.models.apitoken import ApiToken
from sentry.models.integrations.sentry_app import SentryApp
from sentry.models.orgauthtoken import OrgAuthToken
from sentry.models.projectkey import ProjectKey
from sentry.models.relay import Relay
from sentry.models.user import User
from sentry.relay.utils import get_header_relay_id, get_header_relay_signature
from sentry.services.hybrid_cloud.auth import AuthenticatedToken
from sentry.services.hybrid_cloud.rpc import compare_signature
from sentry.services.hybrid_cloud.user import RpcUser
from sentry.services.hybrid_cloud.user.service import user_service
from sentry.silo import SiloLimit, SiloMode
from sentry.utils.linksign import process_signature
from sentry.utils.sdk import configure_scope
from sentry.utils.security.orgauthtoken_token import SENTRY_ORG_AUTH_TOKEN_PREFIX, hash_token

logger = logging.getLogger(__name__)


class AuthenticationSiloLimit(SiloLimit):
    def handle_when_unavailable(
        self,
        original_method: Callable[..., Any],
        current_mode: SiloMode,
        available_modes: Iterable[SiloMode],
    ) -> Callable[..., Any]:
        def handle(obj: Any, *args: Any, **kwargs: Any) -> Any:
            mode_str = ", ".join(str(m) for m in available_modes)
            message = (
                f"{type(obj)} used for an endpoint in {current_mode} mode."
                f"This authenticator is available only in: {mode_str}"
            )
            raise self.AvailabilityError(message)

        return handle

    def __call__(self, decorated_obj: Any) -> Any:
        if isinstance(decorated_obj, type):
            if issubclass(decorated_obj, BaseAuthentication):
                constructor_override = self.create_override(decorated_obj.__init__)
                new_class = type(
                    decorated_obj.__name__,
                    (decorated_obj,),
                    {
                        "__init__": constructor_override,
                        "silo_limit": self,
                    },
                )
                new_class.__module__ = decorated_obj.__module__
                return new_class

        raise ValueError(
            "`@AuthenticationSiloLimit` can decorate only BaseAuthentication subclasses"
        )


def is_internal_relay(request, public_key):
    """
    Checks if the relay is trusted (authorized for all project configs)
    """

    # check legacy whitelisted public_key settings
    # (we can't check specific relays but we can check public keys)
    if settings.DEBUG or public_key in settings.SENTRY_RELAY_WHITELIST_PK:
        return True

    return is_internal_ip(request)


def is_static_relay(request):
    """
    Checks if the request comes from a statically configured relay

    Note: Only checks the relay_id (no public key validation is done).
    """
    relay_id = get_header_relay_id(request)
    static_relays = options.get("relay.static_auth")
    relay_info = static_relays.get(relay_id)
    return relay_info is not None


def relay_from_id(request, relay_id) -> Tuple[Optional[Relay], bool]:
    """
    Tries to find a Relay for a given id
    If the id is statically registered than no DB access will be done.
    If the id is not among the statically registered relays a lookup in the DB will be performed
    :return: A tuple (Relay,bool) containing the Relay model and a flag True for statically configured
    relays and False for Relays configured in the DB.
    """

    # first see if we have a statically configured relay and therefore we don't
    # need to go to the database for it
    static_relays = options.get("relay.static_auth")
    relay_info = static_relays.get(relay_id)

    if relay_info is not None:
        # we have a statically configured Relay
        relay = Relay(
            relay_id=relay_id,
            public_key=relay_info.get("public_key"),
            is_internal=relay_info.get("internal") is True,
        )
        return relay, True  # a statically configured Relay
    else:
        try:
            relay = Relay.objects.get(relay_id=relay_id)
            relay.is_internal = is_internal_relay(request, relay.public_key)
            return relay, False  # a Relay from the database
        except Relay.DoesNotExist:
            return None, False  # no Relay found


class QuietBasicAuthentication(BasicAuthentication):
    def authenticate_header(self, request: Request) -> str:
        return 'xBasic realm="%s"' % self.www_authenticate_realm

    def transform_auth(
        self,
        user: int | User | RpcUser | None | AnonymousUser,
        request_auth: Any,
        entity_id_tag: str | None = None,
        **tags,
    ) -> Tuple[RpcUser | AnonymousUser, AuthenticatedToken | None]:
        if isinstance(user, int):
            user = user_service.get_user(user_id=user)
        elif isinstance(user, User):
            user = user_service.get_user(user_id=user.id)
        if user is None:
            user = AnonymousUser()

        auth_token = AuthenticatedToken.from_token(request_auth)
        if auth_token and entity_id_tag:
            with configure_scope() as scope:
                scope.set_tag(entity_id_tag, auth_token.entity_id)
                for k, v in tags.items():
                    scope.set_tag(k, v)

        return (user, auth_token)


class StandardAuthentication(QuietBasicAuthentication):
    token_name: ClassVar[bytes]

    def accepts_auth(self, auth: list[bytes]) -> bool:
        return bool(auth) and auth[0].lower() == self.token_name

    def authenticate_token(self, request: Request, token_str: str) -> tuple[Any, Any]:
        raise NotImplementedError

    def authenticate(self, request: Request):
        auth = get_authorization_header(request).split()

        if not self.accepts_auth(auth):
            return None

        if len(auth) == 1:
            msg = "Invalid token header. No credentials provided."
            raise AuthenticationFailed(msg)
        elif len(auth) > 2:
            msg = "Invalid token header. Token string should not contain spaces."
            raise AuthenticationFailed(msg)

        return self.authenticate_token(request, force_str(auth[1]))


@AuthenticationSiloLimit(SiloMode.REGION)
class RelayAuthentication(BasicAuthentication):
    def authenticate(self, request: Request):
        relay_id = get_header_relay_id(request)
        relay_sig = get_header_relay_signature(request)
        if not relay_id:
            raise AuthenticationFailed("Invalid relay ID")
        if not relay_sig:
            raise AuthenticationFailed("Missing relay signature")
        return self.authenticate_credentials(relay_id, relay_sig, request)

    def authenticate_credentials(self, relay_id, relay_sig, request):
        with configure_scope() as scope:
            scope.set_tag("relay_id", relay_id)

        relay, static = relay_from_id(request, relay_id)

        if relay is None:
            raise AuthenticationFailed("Unknown relay")

        try:
            data = relay.public_key_object.unpack(request.body, relay_sig, max_age=60 * 5)
            request.relay = relay
            request.relay_request_data = data
        except UnpackError:
            raise AuthenticationFailed("Invalid relay signature")

        # TODO(mitsuhiko): can we return the relay here?  would be nice if we
        # could find some common interface for it
        return (AnonymousUser(), None)


@AuthenticationSiloLimit(SiloMode.CONTROL, SiloMode.REGION)
class ApiKeyAuthentication(QuietBasicAuthentication):
    token_name = b"basic"

    def accepts_auth(self, auth: list[bytes]) -> bool:
        return bool(auth) and auth[0].lower() == self.token_name

    def authenticate_credentials(self, userid, password, request=None):
        # We don't use request, but it needs to be passed through to DRF 3.7+.
        if password:
            return None

        if SiloMode.get_current_mode() == SiloMode.REGION:
            key = ApiKeyReplica.objects.filter(key=userid).last()
            if key is None:
                raise AuthenticationFailed("API key is not valid")
        else:
            try:
                key = ApiKey.objects.get_from_cache(key=userid)
            except ApiKey.DoesNotExist:
                raise AuthenticationFailed("API key is not valid")

        if not key.is_active:
            raise AuthenticationFailed("Key is disabled")

        return self.transform_auth(None, key, "api_key")


@AuthenticationSiloLimit(SiloMode.CONTROL, SiloMode.REGION)
class SessionNoAuthTokenAuthentication(SessionAuthentication):
    def authenticate(self, request: Request):
        auth = get_authorization_header(request)
        if auth:
            return None
        return super().authenticate(request)


@AuthenticationSiloLimit(SiloMode.CONTROL)
class ClientIdSecretAuthentication(QuietBasicAuthentication):
    """
    Authenticates a Sentry Application using its Client ID and Secret

    This will be the method by which we identify which Sentry Application is
    making the request, for any requests not scoped to an installation.

    For example, the request to exchange a Grant Code for an Api Token.
    """

    def authenticate(self, request: Request):
        if not request.json_body:
            raise AuthenticationFailed("Invalid request")

        client_id = request.json_body.get("client_id")
        client_secret = request.json_body.get("client_secret")

        invalid_pair_error = AuthenticationFailed("Invalid Client ID / Secret pair")

        if not client_id or not client_secret:
            raise invalid_pair_error

        try:
            application = ApiApplication.objects.get(client_id=client_id)
        except ApiApplication.DoesNotExist:
            raise invalid_pair_error

        if not constant_time_compare(application.client_secret, client_secret):
            raise invalid_pair_error

        try:
            user_id = application.sentry_app.proxy_user_id
        except SentryApp.DoesNotExist:
            raise invalid_pair_error
        if user_id is None:
            raise invalid_pair_error
        return self.transform_auth(user_id, None)


@AuthenticationSiloLimit(SiloMode.REGION, SiloMode.CONTROL)
class UserAuthTokenAuthentication(StandardAuthentication):
    token_name = b"bearer"

    def accepts_auth(self, auth: list[bytes]) -> bool:
        if not super().accepts_auth(auth):
            return False

        # Technically, this will not match if auth length is not 2
        # However, we want to run into `authenticate()` in this case, as this throws a more helpful error message
        if len(auth) != 2:
            return True

        token_str = force_str(auth[1])
        return not token_str.startswith(SENTRY_ORG_AUTH_TOKEN_PREFIX)

    def authenticate_token(self, request: Request, token_str: str) -> tuple[Any, Any]:
        user: AnonymousUser | RpcUser | None = AnonymousUser()

        token: SystemToken | ApiTokenReplica | ApiToken | None = SystemToken.from_request(
            request, token_str
        )

        application_is_inactive = False

        if not token:
            if SiloMode.get_current_mode() == SiloMode.REGION:
                atr = token = ApiTokenReplica.objects.filter(token=token_str).last()
                if not atr:
                    raise AuthenticationFailed("Invalid token")
                user = user_service.get_user(user_id=atr.user_id)
                application_is_inactive = not atr.application_is_active
            else:
                try:
                    at = token = (
                        ApiToken.objects.filter(token=token_str)
                        .select_related("user", "application")
                        .get()
                    )
                except ApiToken.DoesNotExist:
                    raise AuthenticationFailed("Invalid token")
                user = at.user
                application_is_inactive = (
                    at.application is not None and not at.application.is_active
                )
        elif isinstance(token, SystemToken):
            user = token.user

        if not token:
            raise AuthenticationFailed("Invalid token")

        if token.is_expired():
            raise AuthenticationFailed("Token expired")

        if user and hasattr(user, "is_active") and not user.is_active:
            raise AuthenticationFailed("User inactive or deleted")

        if application_is_inactive:
            raise AuthenticationFailed("UserApplication inactive or deleted")

        return self.transform_auth(
            user,
            token,
            "api_token",
            api_token_type=self.token_name,
            api_token_is_sentry_app=getattr(user, "is_sentry_app", False),
        )


@AuthenticationSiloLimit(SiloMode.CONTROL, SiloMode.REGION)
class OrgAuthTokenAuthentication(StandardAuthentication):
    token_name = b"bearer"

    def accepts_auth(self, auth: list[bytes]) -> bool:
        if not super().accepts_auth(auth) or len(auth) != 2:
            return False

        token_str = force_str(auth[1])
        return token_str.startswith(SENTRY_ORG_AUTH_TOKEN_PREFIX)

    def authenticate_token(self, request: Request, token_str: str) -> tuple[Any, Any]:
        token = None
        token_hashed = hash_token(token_str)

        if SiloMode.get_current_mode() == SiloMode.REGION:
            token = OrgAuthTokenReplica.objects.filter(
                token_hashed=token_hashed,
                date_deactivated__isnull=True,
            ).last()
            if token is None:
                raise AuthenticationFailed("Invalid org token")
        else:
            try:
                token = OrgAuthToken.objects.filter(
                    token_hashed=token_hashed, date_deactivated__isnull=True
                ).get()
            except OrgAuthToken.DoesNotExist:
                raise AuthenticationFailed("Invalid org token")

        return self.transform_auth(
            None, token, "api_token", api_token_type=self.token_name, api_token_is_org_token=True
        )


@AuthenticationSiloLimit(SiloMode.REGION)
class DSNAuthentication(StandardAuthentication):
    token_name = b"dsn"

    def authenticate_token(self, request: Request, token: str) -> tuple[Any, Any]:
        try:
            key = ProjectKey.from_dsn(token)
        except ProjectKey.DoesNotExist:
            raise AuthenticationFailed("Invalid dsn")

        if not key.is_active:
            raise AuthenticationFailed("Invalid dsn")

        with configure_scope() as scope:
            scope.set_tag("api_token_type", self.token_name)
            scope.set_tag("api_project_key", key.id)

        return (AnonymousUser(), key)


@AuthenticationSiloLimit(SiloMode.REGION)
class SignedRequestAuthentication(BaseAuthentication):
    def authenticate(self, request: Request) -> tuple[Any, Any]:
        user = process_signature(request)
        if not user:
            return (AnonymousUser(), None)

        setattr(request, "user_from_signed_request", True)
        return (user, None)


@AuthenticationSiloLimit(SiloMode.CONTROL, SiloMode.REGION)
class RpcSignatureAuthentication(StandardAuthentication):
    """
    Authentication for cross-region RPC requests.
    Requests are sent with an HMAC signed by a shared private key.
    """

    token_name = b"rpcsignature"

    def accepts_auth(self, auth: List[bytes]) -> bool:
        if not auth or len(auth) < 2:
            return False
        return auth[0].lower() == self.token_name

    def authenticate_token(self, request: Request, token: str) -> tuple[Any, Any]:
        if not compare_signature(request.path_info, request.body, token):
            raise AuthenticationFailed("Invalid signature")

        with configure_scope() as scope:
            scope.set_tag("rpc_auth", True)

        return (AnonymousUser(), token)


# Header names used by Cloudflare Access
CF_ACCESS_TOKEN_HEADER = "HTTP_CF_ACCESS_TOKEN"
CF_ACCESS_JWT_ASSERTION_HEADER = "HTTP_CF_ACCESS_JWT_ASSERTION"
CF_ACCESS_JWKS_CACHE_KEY = "cloudflare_access_jwks"
CF_ACCESS_JWKS_CACHE_TTL = 3600  # Cache JWKS for 1 hour


@AuthenticationSiloLimit(SiloMode.CONTROL, SiloMode.REGION)
class CloudflareAccessAuthentication(QuietBasicAuthentication):
    """
    Authentication for Cloudflare Access JWT tokens.

    This allows users behind Cloudflare Access to authenticate to the Sentry API
    using the JWT token provided by cloudflared, without needing to create
    a separate Sentry API token.

    Usage:
        curl -H "cf-access-token: $(cloudflared access login --no-verbose --app='https://your-sentry.com/')" \
             https://your-sentry.com/api/0/...

    Configuration (in sentry.conf.py or via options):
        - auth.cloudflare-access.enabled: Enable/disable this authentication method
        - auth.cloudflare-access.team-domain: Your CF Access team domain (e.g., "myteam.cloudflareaccess.com")
        - auth.cloudflare-access.audience: The Application Audience (AUD) tag from CF Access
    """

    def authenticate(self, request: Request) -> tuple[Any, Any] | None:
        # Check if Cloudflare Access authentication is enabled
        if not options.get("auth.cloudflare-access.enabled"):
            return None

        # Get the CF Access token from request headers
        # cloudflared sends the token in either cf-access-token or Cf-Access-Jwt-Assertion header
        token = request.META.get(CF_ACCESS_TOKEN_HEADER) or request.META.get(
            CF_ACCESS_JWT_ASSERTION_HEADER
        )

        if not token:
            return None

        return self._authenticate_token(request, token)

    def _authenticate_token(self, request: Request, token: str) -> tuple[Any, Any]:
        team_domain = options.get("auth.cloudflare-access.team-domain")
        audience = options.get("auth.cloudflare-access.audience")

        if not team_domain or not audience:
            logger.warning(
                "Cloudflare Access authentication enabled but team-domain or audience not configured"
            )
            raise AuthenticationFailed(
                "Cloudflare Access authentication not properly configured"
            )

        # Validate the JWT token
        try:
            claims = self._validate_cf_access_token(token, team_domain, audience)
        except Exception as e:
            logger.warning("Cloudflare Access token validation failed: %s", str(e))
            raise AuthenticationFailed("Invalid Cloudflare Access token")

        # Extract email from claims
        email = claims.get("email")
        if not email:
            raise AuthenticationFailed("Cloudflare Access token missing email claim")

        # Look up the user by email
        users = user_service.get_many_by_email(
            emails=[email],
            is_active=True,
            is_verified=True,
        )

        if not users:
            logger.warning("Cloudflare Access auth: no Sentry user found for email %s", email)
            raise AuthenticationFailed(
                "No active Sentry user found for the authenticated email"
            )

        # If multiple users match, use the first one (this shouldn't normally happen)
        user = users[0]

        with configure_scope() as scope:
            scope.set_tag("auth_type", "cloudflare_access")
            scope.set_tag("cf_access_identity", claims.get("sub", "unknown"))

        # Return user with no token (similar to session auth)
        return self.transform_auth(user, None)

    def _validate_cf_access_token(
        self, token: str, team_domain: str, audience: str
    ) -> dict:
        """
        Validate a Cloudflare Access JWT token.

        Args:
            token: The JWT token from the cf-access-token header
            team_domain: The Cloudflare Access team domain
            audience: The expected audience (Application AUD tag)

        Returns:
            The validated JWT claims

        Raises:
            Exception if validation fails
        """
        # Peek at the token header to get the key ID first (before fetching JWKS)
        # This avoids unnecessary HTTP requests for malformed tokens
        try:
            unverified_header = pyjwt.get_unverified_header(token)
        except pyjwt.exceptions.DecodeError as e:
            raise ValueError(f"Invalid JWT format: {e}")

        kid = unverified_header.get("kid")
        if not kid:
            raise ValueError("JWT missing key ID (kid) in header")

        # Get the public keys from Cloudflare Access
        public_keys = self._get_cf_access_public_keys(team_domain)

        # Find the matching public key
        public_key = None
        for key in public_keys.get("keys", []):
            if key.get("kid") == kid:
                try:
                    public_key = pyjwt.algorithms.RSAAlgorithm.from_jwk(key)
                except (ValueError, KeyError) as e:
                    logger.warning("Failed to parse JWKS key %s: %s", kid, e)
                    continue
                break

        if not public_key:
            # Clear the cache and try again in case keys were rotated
            cache.delete(f"{CF_ACCESS_JWKS_CACHE_KEY}:{team_domain}")
            public_keys = self._get_cf_access_public_keys(team_domain)
            for key in public_keys.get("keys", []):
                if key.get("kid") == kid:
                    try:
                        public_key = pyjwt.algorithms.RSAAlgorithm.from_jwk(key)
                    except (ValueError, KeyError) as e:
                        logger.warning("Failed to parse JWKS key %s: %s", kid, e)
                        continue
                    break

        if not public_key:
            raise ValueError(f"No matching public key found for kid: {kid}")

        # Verify and decode the token
        claims = pyjwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=audience,
            options={"verify_exp": True, "verify_aud": True},
        )

        return claims

    def _get_cf_access_public_keys(self, team_domain: str) -> dict:
        """
        Fetch Cloudflare Access public keys (JWKS) with caching.

        Args:
            team_domain: The Cloudflare Access team domain

        Returns:
            The JWKS response containing public keys
        """
        cache_key = f"{CF_ACCESS_JWKS_CACHE_KEY}:{team_domain}"

        # Try to get from cache first
        cached_keys = cache.get(cache_key)
        if cached_keys:
            return cached_keys

        # Construct the JWKS URL
        # Cloudflare Access JWKS endpoint format:
        # https://<team-domain>/cdn-cgi/access/certs
        if not team_domain.startswith("http"):
            certs_url = f"https://{team_domain}/cdn-cgi/access/certs"
        else:
            certs_url = f"{team_domain.rstrip('/')}/cdn-cgi/access/certs"

        try:
            response = requests.get(certs_url, timeout=10)
            response.raise_for_status()
            keys = response.json()
        except requests.RequestException as e:
            raise ValueError(f"Failed to fetch Cloudflare Access public keys: {e}")
        except ValueError as e:
            # JSON decode error
            raise ValueError(f"Invalid JWKS response from Cloudflare Access: {e}")

        # Cache the keys
        cache.set(cache_key, keys, CF_ACCESS_JWKS_CACHE_TTL)

        return keys
