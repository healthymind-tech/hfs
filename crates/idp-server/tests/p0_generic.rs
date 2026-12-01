//! Generic (non-FHIR) relying parties — gap analysis P0
//! (hfs-eval/eval/idp/IDP-KEYCLOAK-GAP.md): registered resources (APIs)
//! as audiences with custom scopes and RFC 8707 `resource`,
//! client_credentials for API scopes, default scopes, optional PKCE for
//! confidential clients, loopback / pattern redirect URIs, standard claims
//! and the unknown-route 404. SMART behaviour stays as in `flows.rs`.

mod common;

use axum::http::StatusCode;
use common::*;
use helios_idp::client::{ClientAuth, ClientSpec, GrantType, LaunchType, PkcePolicy};
use helios_idp::realm::ResourceServer;
use helios_idp::scope::ScopePolicy;
use helios_idp::user::{RealmUser, UserKind};
use serde_json::{Value, json};

const API: &str = "https://api.example.org";
const HFS_API: &str = "hfs-api";

fn claims(jwt: &str) -> Value {
    use base64::Engine;
    let p = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p)
            .unwrap(),
    )
    .unwrap()
}

fn secret_client(id: &str, scopes: &str) -> ClientSpec {
    ClientSpec {
        client_id: id.into(),
        name: format!("{id} rp"),
        auth: ClientAuth::ClientSecret {
            secret_hash: String::new(),
        },
        grant_types: vec![
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
            GrantType::ClientCredentials,
        ],
        redirect_uris: vec![REDIRECT.into()],
        post_logout_redirect_uris: vec![],
        launch_types: vec![],
        scopes: ScopePolicy {
            allowed: scopes.split(' ').map(str::to_string).collect(),
            accept_v1: false,
            defaults: vec![],
        },
        trusted: true,
        require_dpop: false,
        require_par: false,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        frontchannel_logout_uri: None,
        require_mfa: false,
        roles: vec![],
        access_token_ttl_secs: None,
        disabled: false,
        pkce: PkcePolicy::Required,
        redirect_uri_patterns: vec![],
        post_logout_redirect_uri_patterns: vec![],
        resources: vec![],
        included_audiences: vec![],
    }
}

/// The harness realm plus two registered resources.
async fn with_resources() -> Harness {
    let h = Harness::new().await;
    let rec = h.rt.store().get_realm(&h.realm_id).await.unwrap().unwrap();
    let mut spec = rec.spec.clone();
    spec.resources = vec![
        ResourceServer {
            name: "Example API".into(),
            identifier: API.into(),
            scopes: vec!["api.read".into(), "api.write".into()],
            access_token_ttl_secs: Some(600),
        },
        ResourceServer {
            name: "HFS API (HTS)".into(),
            identifier: HFS_API.into(),
            scopes: vec![
                "system/*.cruds".into(),
                "user/*.rs".into(),
                "tx.read".into(),
            ],
            access_token_ttl_secs: None,
        },
    ];
    h.admin
        .update_realm(&h.realm_id, spec, rec.revision)
        .await
        .unwrap();
    h
}

async fn add_client(h: &Harness, c: ClientSpec) -> String {
    h.admin
        .create_client(&h.realm_id, c)
        .await
        .unwrap()
        .client_secret
        .unwrap()
}

/// Authorize (params as given) → complete as alice → code.
async fn code_for(h: &Harness, params: &[(String, String)], scopes: &[&str]) -> String {
    let ix = h.start(params).await;
    let resp = h.complete(&ix, h.decision("alice", scopes, None)).await;
    resp.param("code").unwrap().to_string()
}

fn params(
    client: &str,
    scope: Option<&str>,
    extra: &[(&str, &str)],
    pkce: bool,
) -> Vec<(String, String)> {
    let mut p: Vec<(String, String)> = vec![
        ("response_type".into(), "code".into()),
        ("client_id".into(), client.into()),
        ("redirect_uri".into(), REDIRECT.into()),
        ("state".into(), "st".into()),
        ("nonce".into(), "n-1".into()),
    ];
    if let Some(s) = scope {
        p.push(("scope".into(), s.into()));
    }
    if pkce {
        p.push(("code_challenge".into(), CHALLENGE.into()));
        p.push(("code_challenge_method".into(), "S256".into()));
    }
    for (k, v) in extra {
        p.push((k.to_string(), v.to_string()));
    }
    p
}

async fn exchange(
    h: &Harness,
    client: &str,
    secret: &str,
    code: &str,
    verifier: Option<&str>,
) -> Resp {
    let mut f = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
    ];
    if let Some(v) = verifier {
        f.push(("code_verifier", v));
    }
    h.token(&f, Some((client, secret))).await
}

// ------------------------------------------------------------- P0.3 PKCE

#[tokio::test]
async fn pkce_optional_only_for_marked_confidential_clients() {
    let h = Harness::new().await;
    let mut c = secret_client("legacy", "openid profile email");
    c.pkce = PkcePolicy::IfPresent;
    let secret = add_client(&h, c.clone()).await;

    // No PKCE: accepted for the marked client, the code redeems without a verifier.
    let code = code_for(
        &h,
        &params("legacy", Some("openid profile"), &[], false),
        &["openid", "profile"],
    )
    .await;
    let r = exchange(&h, "legacy", &secret, &code, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let id = claims(r.json()["id_token"].as_str().unwrap());
    assert_eq!(id["nonce"], "n-1");
    assert_eq!(id["aud"], "legacy");

    // A verifier for a code issued without a challenge: downgrade → refused.
    let code = code_for(
        &h,
        &params("legacy", Some("openid"), &[], false),
        &["openid"],
    )
    .await;
    let r = exchange(&h, "legacy", &secret, &code, Some(VERIFIER)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "invalid_grant");

    // A challenge that is sent is still enforced.
    let code = code_for(
        &h,
        &params("legacy", Some("openid"), &[], true),
        &["openid"],
    )
    .await;
    let r = exchange(&h, "legacy", &secret, &code, None).await;
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.text());
    let code = code_for(
        &h,
        &params("legacy", Some("openid"), &[], true),
        &["openid"],
    )
    .await;
    let r = exchange(&h, "legacy", &secret, &code, Some(VERIFIER)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // plain stays refused.
    let mut p = params(
        "legacy",
        Some("openid"),
        &[
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "plain"),
        ],
        false,
    );
    p.retain(|_| true);
    let r = h.authorize(&p).await;
    assert_eq!(r.redirect_params()["error"], "invalid_request");

    // Default policy: confidential and public clients still need PKCE.
    for client in ["conf", "app"] {
        let r = h
            .authorize(&params(client, Some("openid"), &[], false))
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        let q = r.redirect_params();
        assert_eq!(q["error"], "invalid_request", "{client}");
        assert_eq!(q["error_description"], "code_challenge is required");
    }

    // Public clients cannot be marked if-present.
    let mut public = secret_client("pub-legacy", "openid");
    public.auth = ClientAuth::None;
    public.grant_types = vec![GrantType::AuthorizationCode];
    public.pkce = PkcePolicy::IfPresent;
    assert!(h.admin.create_client(&h.realm_id, public).await.is_err());
}

// ---------------------------------------------------- P0.2 default scopes

#[tokio::test]
async fn default_scopes_apply_when_scope_is_omitted() {
    let h = Harness::new().await;
    let mut c = secret_client(
        "dflt",
        "openid profile email system/*.rs system/Patient.cruds",
    );
    c.scopes.defaults = vec!["openid".into(), "profile".into()];
    let secret = add_client(&h, c.clone()).await;
    let code = code_for(&h, &params("dflt", None, &[], true), &["openid", "profile"]).await;
    let r = exchange(&h, "dflt", &secret, &code, Some(VERIFIER)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["scope"], "openid profile");

    // client_credentials without scope: the defaults (system scopes → FHIR).
    let mut cc = secret_client("svc", "system/*.cruds system/Observation.rs");
    cc.grant_types = vec![GrantType::ClientCredentials];
    cc.redirect_uris.clear();
    cc.scopes.defaults = vec!["system/*.cruds".into()];
    let svc = add_client(&h, cc).await;
    let r = h
        .token(&[("grant_type", "client_credentials")], Some(("svc", &svc)))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["scope"], "system/*.cruds");
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([AUD])
    );
    // HFS named operation scopes are granted as written.
    let mut op = secret_client("bulk", "system/bulk-submit system/Patient.rs");
    op.grant_types = vec![GrantType::ClientCredentials];
    op.redirect_uris.clear();
    let bulk = add_client(&h, op).await;
    let r = h
        .token(
            &[
                ("grant_type", "client_credentials"),
                ("scope", "system/bulk-submit"),
            ],
            Some(("bulk", &bulk)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["scope"], "system/bulk-submit");
    // An explicit scope still wins over the defaults.
    let r = h
        .token(
            &[
                ("grant_type", "client_credentials"),
                ("scope", "system/Observation.rs"),
            ],
            Some(("svc", &svc)),
        )
        .await;
    assert_eq!(r.json()["scope"], "system/Observation.rs");

    // Without defaults, scope stays required (unchanged behaviour).
    let r = h
        .authorize(&params("conf", None, &[("aud", AUD)], true))
        .await;
    assert_eq!(r.redirect_params()["error"], "invalid_scope");
    let r = h.authorize(&params("conf", None, &[], true)).await;
    assert_eq!(r.redirect_params()["error_description"], "aud is required");

    // Defaults must be allowed scopes.
    let mut bad = secret_client("bad", "openid");
    bad.scopes.defaults = vec!["profile".into()];
    assert!(h.admin.create_client(&h.realm_id, bad).await.is_err());
}

// ------------------------------------------------- P0.1 resources / audiences

#[tokio::test]
async fn api_audience_from_scope_resource_or_aud() {
    let h = with_resources().await;
    let mut c = secret_client(
        "rp",
        "openid profile email offline_access api.read api.write user/*.rs system/*.cruds patient/*.rs fhirUser",
    );
    c.resources = vec![API.into(), HFS_API.into()];
    let secret = add_client(&h, c).await;

    // Custom scope, no aud: the one resource defining it becomes the audience.
    let code = code_for(
        &h,
        &params("rp", Some("openid api.read offline_access"), &[], true),
        &["openid", "api.read", "offline_access"],
    )
    .await;
    let r = exchange(&h, "rp", &secret, &code, Some(VERIFIER)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let t = r.json();
    let at = claims(t["access_token"].as_str().unwrap());
    assert_eq!(at["aud"], json!([API]));
    assert_eq!(at["scope"], "openid api.read offline_access");
    assert!(at.get("patient").is_none() && at.get("fhirUser").is_none());
    assert!(t["expires_in"].as_u64().unwrap() <= 600, "resource TTL cap");
    // Introspection sees it, refresh keeps the audience.
    assert_eq!(
        h.introspect(t["access_token"].as_str().unwrap()).await["active"],
        true
    );
    let r = h
        .token(
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", t["refresh_token"].as_str().unwrap()),
            ],
            Some(("rp", &secret)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([API])
    );

    // RFC 8707 resource, and aud, for the opaque hfs-api audience; SMART
    // patient/ scopes and fhirUser are not offered for an API.
    for key in ["resource", "aud"] {
        let p = params(
            "rp",
            Some("openid user/Patient.rs patient/*.rs fhirUser"),
            &[(key, HFS_API)],
            true,
        );
        let ix = h.start(&p).await;
        let resp = h
            .complete(
                &ix,
                h.decision("alice", &["openid", "user/Patient.rs"], None),
            )
            .await;
        let r = exchange(
            &h,
            "rp",
            &secret,
            resp.param("code").unwrap(),
            Some(VERIFIER),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let at = claims(r.json()["access_token"].as_str().unwrap());
        assert_eq!(at["aud"], json!([HFS_API]), "{key}");
        assert_eq!(at["scope"], "openid user/Patient.rs");
    }
    // patient/ scopes cannot be approved for an API (dropped at /authorize).
    let p = params(
        "rp",
        Some("openid patient/*.rs"),
        &[("resource", HFS_API)],
        true,
    );
    let ix = h.start(&p).await;
    let e = h
        .server
        .completer()
        .complete(
            "clinic",
            &ix,
            h.decision("alice", &["openid", "patient/*.rs"], None),
        )
        .await;
    assert!(e.is_err(), "patient/ was not requested-and-offered");

    // FHIR audience still works exactly as before for the same client.
    let code = code_for(
        &h,
        &params("rp", Some("openid patient/*.rs"), &[("aud", AUD)], true),
        &["openid", "patient/*.rs"],
    )
    .await;
    let r = exchange(&h, "rp", &secret, &code, Some(VERIFIER)).await;
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([AUD])
    );

    // Unknown audience: invalid_target once the realm has resources.
    let r = h
        .authorize(&params(
            "rp",
            Some("openid api.read"),
            &[("resource", "https://other.example")],
            true,
        ))
        .await;
    assert_eq!(r.redirect_params()["error"], "invalid_target");
    // A client that does not list the resource cannot target it, nor infer it.
    let r = h
        .authorize(&params(
            "conf",
            Some("openid api.read"),
            &[("resource", API)],
            true,
        ))
        .await;
    assert_eq!(r.redirect_params()["error"], "invalid_target");
    let r = h
        .authorize(&params("conf", Some("openid api.read"), &[], true))
        .await;
    assert_eq!(r.redirect_params()["error_description"], "aud is required");
}

#[tokio::test]
async fn client_credentials_for_api_scopes() {
    let h = with_resources().await;
    let mut c = secret_client("svc", "api.read api.write system/*.cruds tx.read");
    c.grant_types = vec![GrantType::ClientCredentials];
    c.redirect_uris.clear();
    c.resources = vec![API.into(), HFS_API.into()];
    let s = add_client(&h, c).await;
    let cc = |extra: Vec<(&'static str, &'static str)>| {
        let mut f = vec![("grant_type", "client_credentials")];
        f.extend(extra);
        f
    };
    // Inferred from a custom scope.
    let r = h
        .token(&cc(vec![("scope", "api.read")]), Some(("svc", &s)))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let at = claims(r.json()["access_token"].as_str().unwrap());
    assert_eq!(at["aud"], json!([API]));
    assert_eq!(at["sub"], "svc");
    assert_eq!(at["scope"], "api.read");
    // HTS: system scopes for the hfs-api audience.
    let r = h
        .token(
            &cc(vec![
                ("scope", "system/CodeSystem.cruds tx.read"),
                ("resource", HFS_API),
            ]),
            Some(("svc", &s)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let at = claims(r.json()["access_token"].as_str().unwrap());
    assert_eq!(at["aud"], json!([HFS_API]));
    assert_eq!(at["scope"], "system/CodeSystem.cruds tx.read");
    assert_eq!(
        h.introspect(r.json()["access_token"].as_str().unwrap())
            .await["active"],
        true
    );
    // A scope the resource does not define.
    let r = h
        .token(
            &cc(vec![("scope", "api.read"), ("aud", HFS_API)]),
            Some(("svc", &s)),
        )
        .await;
    assert_eq!(r.json()["error"], "invalid_scope");
    // No aud + system scope: the bound FHIR endpoints, as before.
    let r = h
        .token(&cc(vec![("scope", "system/Patient.rs")]), Some(("svc", &s)))
        .await;
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([AUD])
    );
    // Ambiguous: a scope two resources could serve is impossible here, but
    // a client not listing a resource gets invalid_target.
    let r = h
        .token(
            &cc(vec![("scope", "api.read"), ("resource", API)]),
            Some(("conf", &h.secret)),
        )
        .await;
    assert!(r.status.is_client_error());
}

#[tokio::test]
async fn included_audiences_follow_every_token() {
    let h = with_resources().await;
    let mut c = secret_client("mapped", "openid system/*.cruds patient/*.rs");
    c.resources = vec![HFS_API.into()];
    c.included_audiences = vec![HFS_API.into()];
    let s = add_client(&h, c).await;
    let r = h
        .token(
            &[
                ("grant_type", "client_credentials"),
                ("scope", "system/Patient.rs"),
            ],
            Some(("mapped", &s)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([AUD, HFS_API])
    );
    let code = code_for(
        &h,
        &params("mapped", Some("openid patient/*.rs"), &[("aud", AUD)], true),
        &["openid", "patient/*.rs"],
    )
    .await;
    let r = exchange(&h, "mapped", &s, &code, Some(VERIFIER)).await;
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([AUD, HFS_API])
    );
}

#[tokio::test]
async fn resource_registry_rules() {
    let h = with_resources().await;
    let rec = h.rt.store().get_realm(&h.realm_id).await.unwrap().unwrap();
    // A resource may not take a FHIR endpoint's or the issuer's audience.
    for clash in [AUD, ISS] {
        let mut spec = rec.spec.clone();
        spec.resources.push(ResourceServer {
            name: "x".into(),
            identifier: format!("{clash}/"),
            scopes: vec![],
            access_token_ttl_secs: None,
        });
        assert!(
            h.admin
                .update_realm(&h.realm_id, spec, rec.revision)
                .await
                .is_err(),
            "{clash}"
        );
    }
    // Clients may only list registered resources.
    let mut c = secret_client("x", "api.read");
    c.resources = vec!["https://unknown.example".into()];
    assert!(h.admin.create_client(&h.realm_id, c).await.is_err());
    // A resource in use cannot be removed.
    let mut c = secret_client("user-of-api", "api.read");
    c.resources = vec![API.into()];
    add_client(&h, c).await;
    let rec = h.rt.store().get_realm(&h.realm_id).await.unwrap().unwrap();
    let mut spec = rec.spec.clone();
    spec.resources.retain(|r| r.identifier != API);
    assert!(
        h.admin
            .update_realm(&h.realm_id, spec, rec.revision)
            .await
            .is_err()
    );
    // Discovery lists the API scopes and client_credentials.
    let m = h
        .get("/idp/clinic/.well-known/openid-configuration")
        .await
        .json();
    assert!(
        m["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("api.read"))
    );
}

// -------------------------------------------------------- P0.4 redirects

#[tokio::test]
async fn localhost_and_pattern_redirects() {
    let h = Harness::new().await;
    let mut c = secret_client("dev", "openid");
    c.redirect_uris = vec!["http://localhost/callback".into()];
    c.redirect_uri_patterns = vec!["https://hfs.test/apps/*".into()];
    add_client(&h, c).await;
    let with_ru = |ru: &str| {
        let mut p = params("dev", Some("openid"), &[], true);
        for kv in p.iter_mut() {
            if kv.0 == "redirect_uri" {
                kv.1 = ru.into();
            }
        }
        p
    };
    for ok in [
        "http://localhost/callback",
        "http://localhost:8765/callback",
        "https://hfs.test/apps/one/cb",
    ] {
        let r = h.authorize(&with_ru(ok)).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{ok}: {}", r.text());
        assert!(r.location().contains("/idp/clinic/login?ix="), "{ok}");
    }
    for bad in [
        "http://localhost:8765/other",
        "https://hfs.test/apps",
        "https://hfs.test/appsx/cb",
        "https://hfs.test/apps/%2e%2e/admin",
        "https://hfs.test.evil/apps/cb",
    ] {
        let r = h.authorize(&with_ru(bad)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(r.location().is_empty(), "never redirect to {bad}");
    }
    // Patterns are admin-validated: a host wildcard is refused.
    let mut c = secret_client("wild", "openid");
    c.redirect_uri_patterns = vec!["https://*.hfs.test/*".into()];
    assert!(h.admin.create_client(&h.realm_id, c).await.is_err());
}

// --------------------------------------------------- P0.5 standard claims

#[tokio::test]
async fn standard_claims_in_id_token_and_userinfo() {
    let h = Harness::new().await;
    h.admin
        .create_user(
            &h.realm_id,
            RealmUser {
                id: "carol".into(),
                username: "carol.c".into(),
                kind: UserKind::Staff,
                display_name: None,
                email: Some("carol@example.org".into()),
                email_verified: true,
                links: vec![],
                external_subject: None,
                disabled: false,
                given_name: Some("Carol".into()),
                family_name: Some("Chen".into()),
                authz: Default::default(),
            },
            None,
            false,
        )
        .await
        .unwrap();
    let secret = add_client(&h, secret_client("sso", "openid profile email")).await;
    let p = params("sso", Some("openid profile email"), &[], true);
    let ix = h.start(&p).await;
    let resp = h
        .complete(
            &ix,
            h.decision("carol", &["openid", "profile", "email"], None),
        )
        .await;
    let r = exchange(
        &h,
        "sso",
        &secret,
        resp.param("code").unwrap(),
        Some(VERIFIER),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let t = r.json();
    let id = claims(t["id_token"].as_str().unwrap());
    assert_eq!(id["preferred_username"], "carol.c");
    assert_eq!(id["given_name"], "Carol");
    assert_eq!(id["family_name"], "Chen");
    assert_eq!(id["name"], "Carol Chen");
    assert_eq!(id["email"], "carol@example.org");
    assert_eq!(id["email_verified"], true);
    let ui = h
        .send(
            axum::http::Request::get("/idp/clinic/userinfo")
                .header(
                    "authorization",
                    format!("Bearer {}", t["access_token"].as_str().unwrap()),
                )
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(ui.status, StatusCode::OK, "{}", ui.text());
    let u = ui.json();
    for (k, v) in [
        ("sub", json!("carol")),
        ("preferred_username", json!("carol.c")),
        ("given_name", json!("Carol")),
        ("family_name", json!("Chen")),
        ("name", json!("Carol Chen")),
        ("email", json!("carol@example.org")),
        ("email_verified", json!(true)),
    ] {
        assert_eq!(u[k], v, "{k}");
    }
    // Scope-gated: openid alone carries none of them.
    let p = params("sso", Some("openid"), &[], true);
    let ix = h.start(&p).await;
    let resp = h
        .complete(&ix, h.decision("carol", &["openid"], None))
        .await;
    let r = exchange(
        &h,
        "sso",
        &secret,
        resp.param("code").unwrap(),
        Some(VERIFIER),
    )
    .await;
    let id = claims(r.json()["id_token"].as_str().unwrap());
    for k in [
        "preferred_username",
        "given_name",
        "email",
        "name",
        "email_verified",
    ] {
        assert!(id.get(k).is_none(), "{k}");
    }
    // Discovery advertises exactly what is emitted.
    let m = h
        .get("/idp/clinic/.well-known/openid-configuration")
        .await
        .json();
    let cs = m["claims_supported"].as_array().unwrap();
    for k in [
        "preferred_username",
        "given_name",
        "family_name",
        "email_verified",
    ] {
        assert!(cs.contains(&json!(k)), "{k}");
    }
    // acr is emitted since P1 (password "1", second factor "2").
    assert!(cs.contains(&json!("acr")));
    assert_eq!(m["acr_values_supported"], json!(["1", "2"]));
    assert_eq!(m["backchannel_logout_supported"], true);
}

#[tokio::test]
async fn unknown_custom_scopes_are_dropped_from_a_sign_in() {
    let h = Harness::new().await;
    let secret = add_client(
        &h,
        secret_client("oidc", "openid profile email address phone"),
    )
    .await;
    // OIDC address/phone are not offered: granted less, not an error.
    let code = code_for(
        &h,
        &params("oidc", Some("openid address phone email"), &[], true),
        &["openid", "email"],
    )
    .await;
    let r = exchange(&h, "oidc", &secret, &code, Some(VERIFIER)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["scope"], "openid email");
    assert_eq!(
        claims(r.json()["access_token"].as_str().unwrap())["aud"],
        json!([ISS])
    );
    // SMART scopes without aud still need aud.
    let r = h
        .authorize(&params("app", Some("openid patient/*.rs"), &[], true))
        .await;
    assert_eq!(r.redirect_params()["error_description"], "aud is required");
}

#[tokio::test]
async fn refused_request_object_error_uses_its_response_mode() {
    use base64::Engine;
    let h = Harness::new().await;
    let enc = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    let jwt = format!(
        "{}.{}.",
        enc(json!({"alg": "none"})),
        enc(json!({"response_mode": "form_post", "client_id": "app"}))
    );
    let mut p = params("app", Some("openid"), &[], true);
    p.push(("request".into(), jwt));
    let r = h.authorize(&p).await;
    assert_eq!(r.status, StatusCode::OK, "form_post page: {}", r.text());
    let body = r.text();
    assert!(body.contains("request_not_supported"), "{body}");
    assert!(body.contains("method=\"post\""), "{body}");
    // Without a response_mode anywhere: the query string, as before.
    let mut p = params("app", Some("openid"), &[], true);
    p.push(("request".into(), "e30.e30.".into()));
    let r = h.authorize(&p).await;
    assert_eq!(r.redirect_params()["error"], "request_not_supported");
}

// ------------------------------------------------------- P0.6 routing

#[tokio::test]
async fn unknown_idp_paths_are_oauth_json_404() {
    let h = Harness::new().await;
    for path in [
        "/idp/clinic/register",
        "/idp/clinic/par",
        "/idp/clinic/device_authorization",
        "/idp/clinic/a/b/c",
        "/idp/clinic",
        "/idp/nope/token",
    ] {
        let r = h.post(path, &[("client_id", "app")], &[]).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(r.json()["error"], "not_found", "{path}");
    }
    // Wrong method on a real route is 405, not the catch-all.
    assert_eq!(
        h.get("/idp/clinic/token").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let _ = LaunchType::Ehr;
}
