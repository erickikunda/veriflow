import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from test_github_pr import FakeGitHub, Response
from test_pr_scan import change, github, joern_home  # noqa: F401
from test_pr_scan_api import URL, call
from test_pr_scan_api import config as api_config
from test_triage import FakeAdapter, policy

from veriflow.csv_pipeline import PipelineOptions
from veriflow.pr_scan_api import create_app
from veriflow.pr_scan_config import PrScanConfig
from veriflow.pr_scan_oidc import KeyCache, OidcRejected, verify
from veriflow.pr_scan_service import Service, disable_token, list_tokens

ISSUER = "https://token.actions.githubusercontent.com"
GHES_ISSUER = "https://github.example.com/_services/token"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk(key, kid):
    numbers = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "kid": kid,
        "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64(numbers.e.to_bytes(3, "big")),
    }


def jwt(claims=None, key=KEY, kid="k1", alg="RS256", **changes):
    now = int(time.time())
    body = {
        "iss": ISSUER,
        "aud": "veriflow",
        "repository": "octo/app",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        **(claims or {}),
    }
    for name, value in changes.items():
        if value is None:
            body.pop(name, None)
        else:
            body[name] = value
    head = b64(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    payload = b64(json.dumps(body).encode())
    signature = key.sign(f"{head}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{payload}.{b64(signature)}"


class Issuer(FakeGitHub):
    def __init__(self, issuer=ISSUER, keys=None, routes=None):
        jwks = f"{issuer}/.well-known/jwks"
        super().__init__(
            {
                **(routes or {}),
                f"{issuer}/.well-known/openid-configuration": {"issuer": issuer, "jwks_uri": jwks},
                jwks: {"keys": keys or [jwk(KEY, "k1")]},
            }
        )


def oidc_config(repositories=("github.com/octo/*",), **oidc):
    document = json.loads(api_config().model_dump_json())
    document["hosts"][0]["oidc"] = {"repositories": list(repositories), **oidc}
    document["hosts"].append(
        {
            "web_host": "github.example.com",
            "token_env": "GHE_PAT",
            "classification": "synthetic",
            "oidc": {"repositories": ["github.example.com/*/*"]},
        }
    )
    return PrScanConfig.model_validate_json(json.dumps(document))


def check(token, cfg=None, issuer=None, cache=None, clock=time.time):
    cfg = cfg or oidc_config()
    fake = issuer or Issuer()
    return verify(token, cfg.hosts, lambda host: fake, cfg.limits, cache or KeyCache(), clock)


def test_valid_token_binds_the_workflow_repository():
    host, identity, claims = check(jwt())
    assert host.web_host == "github.com" and identity == "github.com/octo/app"


def test_enterprise_server_issuer():
    token = jwt({"iss": GHES_ISSUER, "repository": "corp/svc"})
    host, identity, _ = check(token, issuer=Issuer(GHES_ISSUER))
    assert host.web_host == "github.example.com" and identity == "github.example.com/corp/svc"


@pytest.mark.parametrize(
    ("token", "message"),
    [
        (lambda: jwt(aud="other"), "audience"),
        (lambda: jwt(iss="https://evil.example"), "issuer is not configured"),
        (lambda: jwt(exp=int(time.time()) - 120), "expired"),
        (lambda: jwt(iat=int(time.time()) + 600), "not yet valid"),
        (lambda: jwt(nbf=int(time.time()) + 600), "not yet valid"),
        (lambda: jwt(exp=None), "expired"),
        (lambda: jwt(repository="else/app"), "may not use OIDC"),
        (lambda: jwt(repository=None), "names no repository"),
        (lambda: jwt(key=OTHER_KEY), "signature"),
        (lambda: jwt(alg="HS256"), "RS256"),
        (lambda: jwt(kid="missing"), "unknown signing key"),
        (lambda: "a.b.c", "malformed"),
    ],
)
def test_rejections(token, message):
    with pytest.raises(OidcRejected, match=message):
        check(token())


def test_signature_cannot_be_moved_to_other_claims():
    good = jwt()
    forged = jwt(repository="octo/other")
    head, _, signature = good.split(".")
    payload = forged.split(".")[1]
    with pytest.raises(OidcRejected, match="signature"):
        check(f"{head}.{payload}.{signature}")


def test_key_location_must_stay_on_the_issuer_host():
    issuer = Issuer()
    issuer.routes[f"{ISSUER}/.well-known/openid-configuration"] = {
        "issuer": ISSUER,
        "jwks_uri": "https://evil.example/jwks",
    }
    with pytest.raises(OidcRejected, match="unexpected key location"):
        check(jwt(), issuer=issuer)


def test_unknown_key_refetch_is_rate_limited():
    moment = [1000.0]
    issuer = Issuer()
    cache = KeyCache(clock=lambda: moment[0])
    check(jwt(), issuer=issuer, cache=cache)
    for _ in range(3):
        with pytest.raises(OidcRejected, match="unknown signing key"):
            check(jwt(kid="rotated"), issuer=issuer, cache=cache)
    fetches = sum("jwks" in url for url, _ in issuer.calls)
    assert fetches == 1
    issuer.routes[f"{ISSUER}/.well-known/jwks"] = {"keys": [jwk(KEY, "k1"), jwk(KEY, "rotated")]}
    moment[0] += 61
    check(jwt(kid="rotated"), issuer=issuer, cache=cache)
    assert sum("jwks" in url for url, _ in issuer.calls) == 2


# Through the service


@pytest.fixture
def oidc_api(store, joern_home):  # noqa: F811
    base = github([change("LookupController.java")])
    fake = Issuer(routes=base.routes)
    options = PipelineOptions(
        config=policy(),
        adapter=FakeAdapter(),
        joern_home=joern_home.path,
        unmetered=False,
        budget_micro_usd=1_000_000,
    )
    svc = Service(
        store,
        oidc_config(),
        client_factory=lambda host: fake,
        environ={"GITHUB_COM_PAT": "ghp_SyntheticTokenValue0123456789"},
        options=options,
    )
    store.initialize()
    svc.root.mkdir(exist_ok=True)
    yield svc, create_app(svc), fake
    svc.stop(timeout=5)


def test_workflow_token_scans_only_its_own_repository(oidc_api, store):
    svc, app, _ = oidc_api
    token = jwt()
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL})
    assert status == 202, body
    other = "https://github.com/octo/other/pull/1"
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": other})
    assert status == 403 and body["error"]["code"] == "repository_not_allowed"
    [principal] = list_tokens(store)["tokens"]
    assert principal["repo_patterns"] == ["github.com/octo/app"]
    assert principal["label"] == "oidc github.com/octo/app" and principal["may_comment"] is False
    status, _, body = call(app, "POST", "/v1/pr-scans", token, {"pr_url": URL, "comment": True})
    assert status == 403 and body["error"]["code"] == "comment_not_allowed"
    disable_token(store, principal["token_id"])
    status, _, body = call(app, "GET", "/v1/config", token)
    assert status == 401 and "disabled" in body["error"]["message"]


def test_rejected_workflow_token_is_unauthenticated(oidc_api):
    svc, app, _ = oidc_api
    status, _, body = call(app, "GET", "/v1/config", jwt(aud="other"))
    assert status == 401 and body["error"]["code"] == "unauthenticated"


def test_trigger_is_audit_only(oidc_api):
    svc, app, _ = oidc_api
    trigger = {
        "source": "github_action",
        "event": "pull_request",
        "actor": "octocat",
        "workflow_run_url": "https://github.com/octo/app/actions/runs/1",
    }
    first = call(app, "POST", "/v1/pr-scans", jwt(), {"pr_url": URL, "trigger": trigger})[2]
    view = call(app, "GET", f"/v1/pr-scans/{first['run_id']}", jwt())[2]
    assert view["request"]["trigger"] == trigger
    again = call(app, "POST", "/v1/pr-scans", jwt(), {"pr_url": URL})[2]
    assert again["run_id"] == first["run_id"] and again["deduplicated"] is True
    status, _, body = call(
        app,
        "POST",
        "/v1/pr-scans",
        jwt(),
        {"pr_url": URL, "trigger": {**trigger, "workflow_run_url": "javascript:x"}},
    )
    assert status == 422 and "trigger" in body["error"]["field"]


def test_a_running_scan_does_not_absorb_a_new_push(oidc_api):
    svc, app, _ = oidc_api
    first = call(app, "POST", "/v1/pr-scans", jwt(), {"pr_url": URL})[2]
    svc._claim()  # Now running, possibly on an older head.
    second = call(app, "POST", "/v1/pr-scans", jwt(), {"pr_url": URL})[2]
    assert second["run_id"] != first["run_id"] and second["deduplicated"] is False
    third = call(app, "POST", "/v1/pr-scans", jwt(), {"pr_url": URL})[2]
    assert third["run_id"] == second["run_id"] and third["deduplicated"] is True


def test_api_tokens_still_work_beside_oidc(oidc_api, store):
    from veriflow.pr_scan_service import create_token

    svc, app, _ = oidc_api
    token = create_token(store, "ci", ["github.com/octo/*"])["token"]
    assert call(app, "GET", "/v1/config", token)[0] == 200


def test_issuer_response_failure_is_unauthenticated(oidc_api):
    svc, app, fake = oidc_api
    fake.routes[f"{ISSUER}/.well-known/openid-configuration"] = Response(500, {}, b"")
    status, _, body = call(app, "GET", "/v1/config", jwt())
    assert status == 401 and "did not return its keys" in body["error"]["message"]
