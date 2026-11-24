"""Student JWT codec. See the working isolated example, not an auth server."""
from datetime import datetime, timezone
import re
import secrets

import jwt

from .config import SecuritySettings
from .config import AUDIENCE, ISSUER, LIFETIME_SECONDS, MAX_TOKEN_CHARS

REQUIRED = ("sub", "iss", "aud", "iat", "nbf", "exp", "jti", "token_use")
_SQLITE_INTEGER_MAX = 2**63 - 1
_SUB_PATTERN = re.compile(r"[1-9][0-9]*\Z")
_JTI_PATTERN = re.compile(r"[0-9a-f]{32}\Z")


class BadToken(ValueError):
    """Never expose the original library error or token to HTTP clients."""


def issue_access_token(user_id: int, settings: SecuritySettings) -> str:
    """HS256; typ JWT; sub canonical positive decimal string; UTC integer dates.

    iat=nbf=now, exp=now+900, random 32-lowercase-hex jti, token_use=access.
    Only REQUIRED payload fields, fixed issuer/audience, no password or role.
    """
    if (type(user_id) is not int or user_id < 1 or user_id > _SQLITE_INTEGER_MAX
            or type(settings) is not SecuritySettings):
        raise ValueError("invalid access-token input")

    issued_at = int(datetime.now(timezone.utc).timestamp())
    payload = {
        "sub": str(user_id),
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + LIFETIME_SECONDS,
        "jti": secrets.token_hex(16),
        "token_use": "access",
    }
    token = jwt.encode(payload, settings.key, algorithm="HS256", headers={"typ": "JWT"})
    if len(token) > MAX_TOKEN_CHARS:
        raise ValueError("issued token exceeds profile limit")
    return token


def read_access_token(token: str, settings: SecuritySettings) -> int:
    """Return verified user id or raise BadToken.

    Max4096 chars; only HS256, typ JWT and no other header keys. Verify MAC,
    required claims and fixed issuer/audience. Strict integer NumericDates,
    iat=nbf, exp-iat=900, no leeway. Canonical sub in SQLite positive-id range,
    jti exactly32 lowercase hex and token_use=access. Reject extra claims.
    Never select key/algorithm from untrusted header or disable verification.
    """
    try:
        if type(token) is not str or not token or len(token) > MAX_TOKEN_CHARS:
            raise BadToken("invalid access token")
        if type(settings) is not SecuritySettings:
            raise BadToken("invalid access token")

        header = jwt.get_unverified_header(token)
        if type(header) is not dict or header != {"alg": "HS256", "typ": "JWT"}:
            raise BadToken("invalid access token")

        payload = jwt.decode(
            token,
            settings.key,
            algorithms=["HS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": list(REQUIRED), "strict_aud": True},
        )
        if type(payload) is not dict or set(payload) != set(REQUIRED):
            raise BadToken("invalid access token")
        if payload["iss"] != ISSUER or type(payload["iss"]) is not str:
            raise BadToken("invalid access token")
        if payload["aud"] != AUDIENCE or type(payload["aud"]) is not str:
            raise BadToken("invalid access token")
        for field in ("iat", "nbf", "exp"):
            if type(payload[field]) is not int:
                raise BadToken("invalid access token")
        if payload["iat"] != payload["nbf"]:
            raise BadToken("invalid access token")
        if payload["exp"] != payload["iat"] + LIFETIME_SECONDS:
            raise BadToken("invalid access token")
        sub = payload["sub"]
        if (type(sub) is not str or not _SUB_PATTERN.fullmatch(sub)
                or len(sub) > 19 or int(sub) > _SQLITE_INTEGER_MAX):
            raise BadToken("invalid access token")
        if type(payload["jti"]) is not str or not _JTI_PATTERN.fullmatch(payload["jti"]):
            raise BadToken("invalid access token")
        if type(payload["token_use"]) is not str or payload["token_use"] != "access":
            raise BadToken("invalid access token")
        return int(sub)
    except BadToken:
        raise
    except (jwt.PyJWTError, TypeError, ValueError, OverflowError, KeyError):
        raise BadToken("invalid access token") from None
