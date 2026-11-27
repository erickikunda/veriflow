"""GitHub Actions OIDC bearer tokens: RS256 against the host issuer's keys; repository-bound."""

import base64
import json
import re
import threading
import time
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from veriflow.domain import VeriFlowError

MAX_TOKEN_CHARS = 8192
MAX_DOCUMENT_BYTES = 1024 * 1024
KEY_TTL_SECONDS = 600
REFRESH_SECONDS = 60
LEEWAY_SECONDS = 60
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9._-]{1,100}")


class OidcRejected(VeriFlowError):
    """The token is not a valid OIDC token for a configured host; the reason stays generic."""


def b64(value):
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def looks_like_jwt(value):
    return value.count(".") == 2 and len(value) <= MAX_TOKEN_CHARS


def unverified(token):
    try:
        head, body, signature = token.split(".")
        header, claims = json.loads(b64(head)), json.loads(b64(body))
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise ValueError
        return header, claims, f"{head}.{body}".encode("ascii"), b64(signature)
    except (ValueError, UnicodeError):
        raise OidcRejected("The OIDC token is malformed") from None


class KeyCache:
    """Signing keys for each issuer: refreshed after KEY_TTL_SECONDS, or for an unknown key ID
    at most once in REFRESH_SECONDS."""

    def __init__(self, clock=time.time):
        self.clock, self.keys, self.lock = clock, {}, threading.Lock()

    def key(self, issuer, kid, fetch):
        with self.lock:
            fetched, keys = self.keys.get(issuer, (0.0, {}))
            age = self.clock() - fetched
            if age > KEY_TTL_SECONDS or (kid not in keys and age > REFRESH_SECONDS):
                keys = fetch()
                self.keys[issuer] = (self.clock(), keys)
            if kid not in keys:
                raise OidcRejected("The OIDC token names an unknown signing key")
            return keys[kid]


def fetch_keys(issuer, client, limits):
    """The issuer's RSA keys from its discovery document; jwks_uri must be on the same host."""
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    def get(url):
        response = client.get(
            url,
            {"Accept": "application/json", "User-Agent": "veriflow-pr-scan"},
            MAX_DOCUMENT_BYTES,
            limits.request_timeout_seconds,
        )
        if response.status != 200:
            raise OidcRejected("The OIDC issuer did not return its keys")
        try:
            return json.loads(response.body)
        except (ValueError, UnicodeError):
            raise OidcRejected("The OIDC issuer returned malformed JSON") from None

    discovery = get(f"{issuer}/.well-known/openid-configuration")
    uri = discovery.get("jwks_uri") if isinstance(discovery, dict) else None
    if (
        not isinstance(uri, str)
        or urlsplit(uri).scheme != "https"
        or urlsplit(uri).hostname != urlsplit(issuer).hostname
        or discovery.get("issuer", issuer).rstrip("/") != issuer
    ):
        raise OidcRejected("The OIDC discovery document names an unexpected key location")
    document = get(uri)
    keys = {}
    for item in document.get("keys", []) if isinstance(document, dict) else []:
        if (
            not isinstance(item, dict)
            or item.get("kty") != "RSA"
            or item.get("use", "sig") != "sig"
        ):
            continue
        try:
            numbers = RSAPublicNumbers(
                int.from_bytes(b64(item["e"]), "big"), int.from_bytes(b64(item["n"]), "big")
            )
            keys[str(item["kid"])] = numbers.public_key()
        except (KeyError, ValueError, TypeError):
            continue
    if not keys:
        raise OidcRejected("The OIDC issuer published no RSA signing key")
    return keys


def verify(token, hosts, client_for, limits, cache, clock=time.time):
    """The claims and host of a valid token, or OidcRejected; no claim is trusted before the
    signature, issuer, audience and time checks pass."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
    from cryptography.hazmat.primitives.hashes import SHA256

    header, claims, signed, signature = unverified(token)
    if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
        raise OidcRejected("The OIDC token must be RS256 with a key ID")
    issuer = claims.get("iss")
    host = next((h for h in hosts if h.oidc is not None and h.oidc_issuer == issuer), None)
    if host is None:
        raise OidcRejected("The OIDC token issuer is not configured")
    key = cache.key(issuer, header["kid"], lambda: fetch_keys(issuer, client_for(host), limits))
    try:
        key.verify(signature, signed, PKCS1v15(), SHA256())
    except InvalidSignature:
        raise OidcRejected("The OIDC token signature is not valid") from None
    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    if host.oidc.audience not in audiences:
        raise OidcRejected("The OIDC token audience is not accepted")
    moment = clock()
    for name, test in (
        ("exp", lambda v: v > moment - LEEWAY_SECONDS),
        ("iat", lambda v: v <= moment + LEEWAY_SECONDS),
    ):
        value = claims.get(name)
        if type(value) not in (int, float) or not test(value):
            raise OidcRejected("The OIDC token is expired or not yet valid")
    if "nbf" in claims and (
        type(claims["nbf"]) not in (int, float) or claims["nbf"] > moment + LEEWAY_SECONDS
    ):
        raise OidcRejected("The OIDC token is expired or not yet valid")
    repository = claims.get("repository")
    if not isinstance(repository, str) or not REPOSITORY.fullmatch(repository):
        raise OidcRejected("The OIDC token names no repository")
    identity = f"{host.web_host}/{repository}".lower()
    if not any(fnmatchcase(identity, pattern) for pattern in host.oidc.repositories):
        raise OidcRejected("This repository may not use OIDC on this server")
    return host, identity, claims
