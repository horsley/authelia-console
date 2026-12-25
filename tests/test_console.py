import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import AppBody, GroupBody, UserBody, create_app
from app.store import HASHER, Problem, Store, dump_yaml, load_yaml


@pytest.fixture
def store(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "configuration.yml").write_text("""# preserved comment
theme: dark
authentication_backend:
  file:
    path: /config/users_database.yml
access_control:
  default_policy: one_factor
  rules:
    - domain: legacy.example.com
      resources: ['^/public/']
      policy: bypass
    - domain_regex: '^.*$'
      subject: ['group:blocked']
      policy: deny
identity_providers:
  oidc:
    hmac_secret: hidden-provider-secret
    clients:
      - client_id: existing
        client_name: Existing
        client_secret: hidden-client-secret
        authorization_policy: two_factor
        redirect_uris: ['oc://client.callback']
        grant_types: [authorization_code, refresh_token]
        token_endpoint_auth_method: client_secret_post
        scopes: [openid, groups, email, profile]
""")
    (config / "users_database.yml").write_text(
        dump_yaml(
            {
                "users": {
                    "alice": {
                        "displayname": "Alice",
                        "email": "alice@example.com",
                        "password": "hidden-password",
                        "groups": ["friends"],
                    },
                    "bob": {
                        "displayname": "Bob",
                        "email": "bob@example.com",
                        "password": "hidden-bob-password",
                        "groups": [],
                    },
                }
            }
        )
    )
    s = Store(config, tmp_path / "data", issuer="https://auth.example.com")
    return s


def app_body(store, **kwargs):
    return AppBody(
        version=store.view()["version"],
        kind="oidc",
        name="Existing",
        client_id="existing",
        id="oidc:existing",
        redirect_uris=["oc://client.callback"],
        access="restricted",
        subjects=["group:friends"],
        **kwargs,
    )


def fake_agent(store, fail_once=False):
    calls = []

    def hook(action):
        calls.append(action)
        if action == "validate":
            assert (store.root / ".console-candidate.yml").exists()
        if fail_once and action == "restart" and calls.count("restart") == 1:
            raise Problem("simulated health failure", 503)
        return {"ok": True}

    store.hook = hook
    return calls


def test_edit_keeps_existing_client_parameters_and_legacy_rules(store):
    before = load_yaml(store.config_path.read_text())
    store.upsert_app(app_body(store))
    after = load_yaml(store.draft()["config"])
    client = after["identity_providers"]["oidc"]["clients"][0]
    assert client["client_secret"] == "hidden-client-secret"
    assert client["grant_types"] == ["authorization_code", "refresh_token"]
    assert client["token_endpoint_auth_method"] == "client_secret_post"
    assert after["access_control"] == before["access_control"]
    assert store.draft()["config"].startswith("# preserved comment")
    policy = after["identity_providers"]["oidc"]["authorization_policies"][
        client["authorization_policy"]
    ]
    assert policy["default_policy"] == "deny"
    assert policy["rules"] == [{"policy": "two_factor", "subject": ["group:friends"]}]
    assert store.view()["applications"][0]["access"] == "restricted"


def test_secrets_absent_from_api_state_and_preview(store):
    store.upsert_app(app_body(store))
    data = json.dumps({"state": store.view(), "preview": store.preview()})
    assert "hidden-client-secret" not in data
    assert "hidden-provider-secret" not in data
    assert "hidden-password" not in data


def test_extend_existing_client_and_revert_without_touching_other_profiles(store):
    config = load_yaml(store.config_path.read_text())
    o = config["identity_providers"]["oidc"]
    o["lifespans"] = {"access_token": "1h", "custom": {"other": {"refresh_token": "72h"}}}
    o["clients"][0]["grant_types"] = ["authorization_code"]
    store.config_path.write_text(dump_yaml(config))
    store.upsert_app(app_body(store, token_lifetime="30d", scopes=["openid", "offline_access"]))
    d = load_yaml(store.draft()["config"])["identity_providers"]["oidc"]
    c = d["clients"][0]
    assert c["grant_types"] == ["authorization_code", "refresh_token"]
    assert d["lifespans"]["custom"][c["lifespan"]] == {
        "access_token": "720h", "refresh_token": "1440h"
    }
    assert store.view()["applications"][0]["token_lifetime"] == "30d"
    store.upsert_app(app_body(store, scopes=["openid", "offline_access"]))
    assert store.view()["applications"][0]["token_lifetime"] == "30d"
    with pytest.raises(Problem, match="offline_access"):
        store.upsert_app(app_body(store, scopes=["openid"]))
    store.upsert_app(app_body(store, token_lifetime="default", scopes=["openid"]))
    d = load_yaml(store.draft()["config"])["identity_providers"]["oidc"]
    assert d["lifespans"] == o["lifespans"]
    assert d["clients"][0]["grant_types"] == ["authorization_code"]
    assert "lifespan" not in d["clients"][0]


def test_lifetime_requires_offline_and_respects_manual_settings(store):
    with pytest.raises(Problem, match="offline_access"):
        store.upsert_app(app_body(store, token_lifetime="30d", scopes=["openid"]))
    assert not store.draft()["changes"]
    config = load_yaml(store.config_path.read_text())
    o = config["identity_providers"]["oidc"]
    o["lifespans"] = {"custom": {"shared": {"access_token": "15m"}}}
    o["clients"][0]["lifespan"] = "shared"
    store.config_path.write_text(dump_yaml(config))
    assert store.view()["applications"][0]["token_lifetime"] == "custom"
    store.upsert_app(app_body(store))
    assert load_yaml(store.draft()["config"])["identity_providers"]["oidc"]["lifespans"] == o["lifespans"]
    with pytest.raises(Problem, match="自定义"):
        store.upsert_app(app_body(store, token_lifetime="default"))


def test_lifetime_delete_and_shared_profile_preservation(store):
    def add(name):
        store.upsert_app(AppBody(
            version=store.view()["version"], kind="oidc", creating=True,
            name=name, client_id=name, public=True, redirect_uris=["http://127.0.0.1/cb"],
            subjects=["user:alice"], scopes=["openid", "offline_access"], token_lifetime="30d",
        ))
    add("new")
    store.delete_app("oidc:new", store.view()["version"])
    assert "lifespans" not in load_yaml(store.draft()["config"])["identity_providers"]["oidc"]
    add("again")
    draft = store.draft()
    config = load_yaml(draft["config"])
    o = config["identity_providers"]["oidc"]
    key = o["clients"][-1]["lifespan"]
    o["clients"][0]["lifespan"] = key
    draft["config"] = dump_yaml(config)
    store.save(draft, "import")
    store.delete_app("oidc:again", store.view()["version"])
    assert key in load_yaml(store.draft()["config"])["identity_providers"]["oidc"]["lifespans"]["custom"]


def test_group_membership_and_hashed_new_password(store):
    store.group("photos", ["alice"], 0)
    store.upsert_user(
        UserBody(
            version=1,
            username="carol",
            displayname="Carol",
            email="carol@example.com",
            password="correct-horse-forest",
            groups=["photos"],
            creating=True,
        )
    )
    users = load_yaml(store.draft()["users"])["users"]
    assert "photos" in users["alice"]["groups"]
    assert HASHER.verify(users["carol"]["password"], "correct-horse-forest")
    assert "password" not in store.view()["users"][0]


def test_optimistic_draft_and_external_password_reset(store):
    store.group("photos", [], 0)
    with pytest.raises(Problem, match="其他页面"):
        store.group("second", [], 0)
    current = store.users_path.read_text()
    store.users_path.write_text(
        current.replace("hidden-password", "new-user-reset-hash")
    )
    assert store.view()["conflict"]
    with pytest.raises(Problem, match="线上文件已变化"):
        store.publish(1)
    assert "new-user-reset-hash" in store.users_path.read_text()


def test_publish_failure_restores_original_files(store):
    before = store.read_live()
    store.group("photos", ["alice"], 0)
    calls = fake_agent(store, fail_once=True)
    with pytest.raises(Problem, match="已恢复原配置"):
        store.publish(1)
    assert store.read_live() == before
    assert calls == ["validate", "stop", "restart", "restart"]
    assert not (store.state / "transaction.json").exists()
    assert store.view()["changes"]


def test_successful_publish_and_rollback(store):
    before = store.read_live()
    store.group("photos", ["alice"], 0)
    fake_agent(store)
    result = store.publish(1)
    assert store.view()["changes"] == []
    assert (
        "photos" in load_yaml(store.users_path.read_text())["users"]["alice"]["groups"]
    )
    assert (store.state / "history.json").stat().st_mode & 0o777 == 0o600
    store.rollback(result["snapshot"], store.view()["version"])
    assert store.read_live() == before


def test_rollback_cannot_overwrite_newer_password_reset(store):
    store.group("photos", ["alice"], 0)
    fake_agent(store)
    result = store.publish(1)
    store.users_path.write_text(
        store.users_path.read_text().replace("hidden-password", "new-user-reset-hash")
    )
    with pytest.raises(Problem, match="密码已在此版本后变化"):
        store.rollback(result["snapshot"], store.view()["version"])
    assert "new-user-reset-hash" in store.users_path.read_text()


def test_new_proxy_rules_allow_selected_then_deny_everyone_else(store):
    legacy = load_yaml(store.draft()["config"])["access_control"]["rules"]
    store.upsert_app(
        AppBody(
            version=0,
            kind="proxy",
            creating=True,
            name="Photos",
            domains=["photos.example.com"],
            subjects=["user:alice"],
            access="restricted",
        )
    )
    c = load_yaml(store.draft()["config"])
    assert c["access_control"]["rules"][:2] == [
        {
            "domain": ["photos.example.com"],
            "policy": "two_factor",
            "subject": ["user:alice"],
        },
        {"domain": ["photos.example.com"], "policy": "deny"},
    ]
    assert c["access_control"]["rules"][2:] == legacy
    app = next(a for a in store.view()["applications"] if a["kind"] == "proxy")
    store.delete_app(app["id"], 1)
    assert (
        load_yaml(store.draft()["config"])["access_control"]["rules"][0]["policy"]
        == "deny"
    )


def test_legacy_exact_domain_cannot_be_shadowed(store):
    with pytest.raises(Problem, match="已有手工代理规则"):
        store.upsert_app(
            AppBody(
                version=0,
                kind="proxy",
                creating=True,
                name="Legacy",
                domains=["legacy.example.com"],
                access="all",
            )
        )


def test_custom_policy_not_silently_flattened(store):
    c = load_yaml(store.config_path.read_text())
    oidc = c["identity_providers"]["oidc"]
    oidc["clients"][0]["authorization_policy"] = "network_policy"
    oidc["authorization_policies"] = {
        "network_policy": {
            "default_policy": "deny",
            "rules": [
                {
                    "policy": "two_factor",
                    "networks": ["10.0.0.0/8"],
                    "subject": ["group:friends"],
                }
            ],
        }
    }
    store.config_path.write_text(dump_yaml(c))
    assert store.view()["applications"][0]["advanced"]
    with pytest.raises(Problem, match="高级策略"):
        store.upsert_app(app_body(store))


def test_change_during_validator_is_not_overwritten(store):
    store.group("photos", [], 0)

    def hook(action):
        store.users_path.write_text(
            store.users_path.read_text().replace(
                "hidden-password", "reset-during-validation"
            )
        )
        return {}

    store.hook = hook
    with pytest.raises(Problem, match="校验期间变化"):
        store.publish(1)
    assert "reset-during-validation" in store.users_path.read_text()


def test_authentication_csrf_origin_and_secret_redaction(store, monkeypatch):
    monkeypatch.delenv("BASE_PATH", raising=False)
    app = create_app(
        store, HASHER.hash("this-is-test-admin-password"), "http://testserver"
    )
    with TestClient(app) as client:
        assert client.get("/api/state").status_code == 401
        assert (
            client.post(
                "/api/login",
                json={"username": "admin", "password": "this-is-test-admin-password"},
            ).status_code
            == 403
        )
        login = client.post(
            "/api/login",
            headers={"origin": "http://testserver"},
            json={"username": "admin", "password": "this-is-test-admin-password"},
        )
        assert login.status_code == 200
        assert "HttpOnly" in login.headers["set-cookie"]
        assert "SameSite=strict" in login.headers["set-cookie"]
        assert client.get("/api/state").status_code == 200
        assert "hidden-client-secret" not in client.get("/api/state").text
        assert (
            client.post(
                "/api/groups",
                headers={"origin": "http://testserver"},
                json={"name": "test", "members": [], "version": 0},
            ).status_code
            == 403
        )
        headers = {"origin": "http://testserver", "x-csrf-token": login.json()["csrf"]}
        assert (
            client.post(
                "/api/groups",
                headers=headers,
                json={"name": "test", "members": [], "version": 0},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/groups",
                headers={**headers, "origin": "http://evil.invalid"},
                json={"name": "x", "members": [], "version": 1},
            ).status_code
            == 403
        )
        assert client.post("/api/logout", headers=headers, json={}).status_code == 200
        assert client.get("/api/state").status_code == 401


def test_new_confidential_client_requires_secret_and_preserves_mobile_redirect(store):
    body = AppBody(
        version=0,
        kind="oidc",
        creating=True,
        name="Mobile",
        client_id="new-mobile",
        public=True,
        redirect_uris=["oc://mobile.auth"],
        access="restricted",
        subjects=["user:alice"],
    )
    store.upsert_app(body)
    client = load_yaml(store.draft()["config"])["identity_providers"]["oidc"][
        "clients"
    ][-1]
    assert client["require_pkce"] and client["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in client
    assert client["redirect_uris"] == ["oc://mobile.auth"]


def test_recovery_of_interrupted_transaction(store):
    before_config, before_users = store.read_live()
    store.write_json(
        "transaction.json",
        {"config": before_config, "users": before_users, "metadata": {}},
    )
    store.config_path.write_text("broken: half-published\n")
    store.hooks_socket = "test-agent"
    calls = fake_agent(store)
    store.recover()
    assert store.read_live() == (before_config, before_users)
    assert calls == ["stop", "restart"]
    assert not (store.state / "transaction.json").exists()


def test_unquoted_authelia_secret_template_is_preserved(store):
    text = store.config_path.read_text()
    expression = '{{ secret "/secrets/private.pem" | mindent 10 "|" | msquote }}'
    text += "\ncustom_signing_key: " + expression + "\n"
    store.config_path.write_text(text)
    store.upsert_app(app_body(store))
    assert "custom_signing_key: " + expression in store.draft()["config"]
    assert "msquote: null" not in store.draft()["config"]


def test_old_browser_revision_invalid_after_publish_and_discard(store):
    store.group("photos", [], 0)
    fake_agent(store)
    store.publish(1)
    with pytest.raises(Problem, match="其他页面"):
        store.group("stale-browser", [], 0)
    current = store.view()["version"]
    store.group("draft-group", [], current)
    store.discard(store.view()["version"])
    with pytest.raises(Problem, match="其他页面"):
        store.group("stale-again", [], current)


def test_reset_during_service_stop_is_preserved_and_publication_cancelled(store):
    store.group("photos", [], 0)
    before_config = store.config_path.read_text()
    calls = []

    def hook(action):
        calls.append(action)
        if action == "stop":
            store.users_path.write_text(
                store.users_path.read_text().replace(
                    "hidden-password", "reset-before-stop-completed"
                )
            )
        return {}

    store.hook = hook
    with pytest.raises(Problem, match="已恢复原配置"):
        store.publish(1)
    assert "reset-before-stop-completed" in store.users_path.read_text()
    assert store.config_path.read_text() == before_config
    assert calls == ["validate", "stop", "restart"]


def test_oidc_id_token_profile_is_explicit_and_round_trips(store):
    body=app_body(store,scopes=['openid','profile','email'],id_token_profile=True)
    store.upsert_app(body)
    assert store.view()['applications'][0]['id_token_profile'] is True
    config=load_yaml(store.draft()['config']);oidc=config['identity_providers']['oidc']
    client=oidc['clients'][0]
    assert oidc['claims_policies'][client['claims_policy']]['id_token']==['name','email','email_verified','preferred_username']
    body.version=store.view()['version'];body.id_token_profile=False
    store.upsert_app(body)
    assert store.view()['applications'][0]['id_token_profile'] is False
    assert 'claims_policies' not in load_yaml(store.draft()['config'])['identity_providers']['oidc']


def test_custom_claims_policy_is_preserved_and_not_silently_replaced(store):
    config=load_yaml(store.config_path.read_text())
    config['identity_providers']['oidc']['clients'][0]['claims_policy']='custom'
    config['identity_providers']['oidc']['claims_policies']={'custom':{'id_token':['email']}}
    store.config_path.write_text(dump_yaml(config))
    assert store.view()['applications'][0]['id_token_profile'] is None
    store.upsert_app(app_body(store))
    assert load_yaml(store.draft()['config'])['identity_providers']['oidc']['clients'][0]['claims_policy']=='custom'
    with pytest.raises(Problem,match='自定义 Claims'):
        store.upsert_app(app_body(store,id_token_profile=True,scopes=['openid','profile','email']))


def add_signing_key(store):
    config = load_yaml(store.config_path.read_text())
    config["identity_providers"]["oidc"]["jwks"] = [
        {"key_id": "gateway", "algorithm": "RS256", "use": "sig", "key": "private-test-material"},
        {"key_id": "ignore", "algorithm": "ES256", "key": "private-test-material"},
    ]
    store.config_path.write_text(dump_yaml(config))


def test_mcp_resource_and_signing_round_trip(store):
    add_signing_key(store)
    url = "https://mcp.example.com/mcp"
    body = AppBody(
        version=0, kind="oidc", creating=True, name="Codex", client_id="codex",
        public=True, redirect_uris=["http://127.0.0.1:45555/callback/test"],
        subjects=["user:alice"], scopes=["openid"], audience=[url, url],
        access_token_signed_response_key_id="gateway",
    )
    store.upsert_app(body)
    view = store.view()
    assert view["signing_key_ids"] == ["gateway"]
    app = view["applications"][-1]
    assert app["audience"] == [url]
    assert app["access_token_signed_response_key_id"] == "gateway"
    assert app["mfa"] and app["require_pkce"]
    assert url in store.preview()["diff"]
    assert "private-test-material" not in json.dumps([view, store.preview()])
    fake_agent(store)
    store.publish(view["version"])
    client = load_yaml(store.config_path.read_text())["identity_providers"]["oidc"]["clients"][-1]
    assert client["token_endpoint_auth_method"] == "none"
    assert client["pkce_challenge_method"] == "S256"
    assert client["audience"] == [url]
    assert client["access_token_signed_response_key_id"] == "gateway"
    assert "client_secret" not in client


def test_token_preservation_and_explicit_clear(store):
    add_signing_key(store)
    url = "https://mcp.example.com/mcp"
    store.upsert_app(app_body(store, audience=[url], access_token_signed_response_key_id="gateway"))
    store.upsert_app(app_body(store))
    app = store.view()["applications"][0]
    assert app["audience"] == [url] and app["access_token_signed_response_key_id"] == "gateway"
    with pytest.raises(Problem, match="受众"):
        store.upsert_app(app_body(store, audience=[]))
    store.upsert_app(app_body(store, audience=[], access_token_signed_response_key_id=""))
    client = load_yaml(store.draft()["config"])["identity_providers"]["oidc"]["clients"][0]
    assert "audience" not in client and "access_token_signed_response_key_id" not in client


@pytest.mark.parametrize("url", ["http://app.example", "https://*.example", "https://u:p@a.test",
    "https://a.test#fragment", "https://a.test?q=1", "https://a.test:99999", "https://a.test/{{secret}}",
    "https://", "https://a.test/ bad", "https://[broken"])
def test_reject_bad_resources(store, url):
    with pytest.raises(Problem, match="受众"):
        store.upsert_app(app_body(store, audience=[url]))
    assert store.view()["changes"] == []


def test_signing_requires_known_key_and_audience(store):
    add_signing_key(store)
    for kid in ("ignore", "unknown"):
        with pytest.raises(Problem, match="密钥"):
            store.upsert_app(app_body(store, access_token_signed_response_key_id=kid))
    with pytest.raises(Problem, match="受众"):
        store.upsert_app(app_body(store, access_token_signed_response_key_id="gateway"))


def test_keep_advanced_access_token_settings(store):
    config = load_yaml(store.config_path.read_text())
    original = {"access_token_signed_response_alg": "RS256", "audience": ["urn:inventory"]}
    config["identity_providers"]["oidc"]["clients"][0].update(original)
    store.config_path.write_text(dump_yaml(config))
    assert store.view()["applications"][0]["custom_access_token"]
    store.upsert_app(app_body(store))
    client = load_yaml(store.draft()["config"])["identity_providers"]["oidc"]["clients"][0]
    assert original.items() <= client.items()
    with pytest.raises(Problem, match="自定义"):
        store.upsert_app(app_body(store, audience=[]))


def test_auto_signing_without_explicit_provider_key_id(store):
    config = load_yaml(store.config_path.read_text())
    config["identity_providers"]["oidc"]["jwks"] = [{"key": "test-only-private-key"}]
    store.config_path.write_text(dump_yaml(config))
    store.upsert_app(app_body(store, audience=["https://mcp.example.com/mcp"],
                              access_token_signed_response_alg="RS256"))
    view = store.view()
    assert view["signing_key_ids"] == []
    assert view["applications"][0]["access_token_signed_response_alg"] == "RS256"
    assert "test-only-private-key" not in json.dumps(view)
    store.upsert_app(app_body(store))
    client = load_yaml(store.draft()["config"])["identity_providers"]["oidc"]["clients"][0]
    assert client["access_token_signed_response_alg"] == "RS256"
    assert "access_token_signed_response_key_id" not in client
    store.upsert_app(app_body(store, access_token_signed_response_alg="none", audience=[]))
    client = load_yaml(store.draft()["config"])["identity_providers"]["oidc"]["clients"][0]
    assert "access_token_signed_response_alg" not in client
    assert "audience" not in client
