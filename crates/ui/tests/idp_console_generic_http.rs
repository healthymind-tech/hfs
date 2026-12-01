//! Console pages of the generic-OIDC settings (gap analysis P0): the
//! realm's APIs tab (add, edit, validation, delete, in-use guard), a
//! client's "APIs and sign-in" section (default scopes, allowed / included
//! APIs, PKCE optional, redirect patterns, sign-out URIs) and the user's
//! given / family name. Own test binary: the console service is global.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use helios_endpoints::{
    Actor, EndpointName, EndpointSpec, EndpointStore, MemoryEndpointStore, SecretKeyRing,
};
use helios_idp::admin::IdpAdmin;
use helios_idp::memory::MemoryStore;
use helios_idp::runtime::{ConventionalEndpointUrls, IdpRuntime};
use helios_idp_admin::binding::StoreBinder;
use helios_idp_admin::service::{self, IdpConsole};
use http_body_util::BodyExt;
use reqwest::Url;
use tower::ServiceExt;

fn app() -> Router {
    helios_ui::mount_with_conformance_source(
        Router::new(),
        "9.9.9",
        Some(std::path::PathBuf::from("../../data")),
        helios_ui::NlSearch::default(),
        None,
        None,
        "default".to_string(),
        Arc::new(helios_ui::StaticConformanceSource::from_data_dir(
            std::path::Path::new("../../data"),
        )),
        helios_fhir::FhirVersion::R4,
        None,
        "http://localhost:8080/fhir".to_string(),
        None,
    )
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn get_lang(uri: &str, lang: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(header::ACCEPT_LANGUAGE, lang)
        .body(Body::empty())
        .unwrap()
}

fn post(uri: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "http://localhost")
        .header(header::HOST, "localhost")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn location(h: &axum::http::HeaderMap) -> String {
    h.get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

async fn install() -> (Arc<IdpConsole>, Arc<dyn EndpointStore>) {
    let base = Url::parse("http://127.0.0.1:9").unwrap();
    let ring = Arc::new(SecretKeyRing::parse(&SecretKeyRing::generate_spec("t1")).unwrap());
    let rt = IdpRuntime::new(
        Arc::new(MemoryStore::new()),
        Some(ring),
        base.clone(),
        Arc::new(ConventionalEndpointUrls {
            public_base: base.to_string(),
        }),
    );
    let eps: Arc<dyn EndpointStore> = Arc::new(MemoryEndpointStore::new());
    eps.create(
        EndpointSpec::named(EndpointName::parse("clinic").unwrap(), "Clinic"),
        &Actor::bootstrap(),
    )
    .await
    .unwrap();
    let rt2 = rt.clone();
    let binder = StoreBinder {
        store: eps.clone(),
        server_base: format!("{base}fhir"),
        public_base: base,
        jwks_via: None,
        realms: Arc::new(move || rt2.realms().iter().map(|r| r.spec.clone()).collect()),
    };
    let mut c = IdpConsole::new(IdpAdmin::new(rt), Some(Arc::new(binder))).with_type_provider(
        Some(Arc::new(|_: &str| {
            [
                "Patient",
                "Observation",
                "Condition",
                "MedicationRequest",
                "Basic",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect()
        })),
    );
    c.timeout = std::time::Duration::from_secs(2);
    let c = Arc::new(c);
    service::install(c.clone());
    helios_ui::idp::register_nav();
    (c, eps)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idp_console_generic_oidc_settings() {
    use helios_idp::client::{ClientAuth, ClientSpec, PkcePolicy};
    use helios_idp::realm::{RealmName, RealmSpec};
    let app = app();
    let (c, _eps) = install().await;
    let rec = c
        .admin
        .create_realm(RealmSpec::new(RealmName::parse("corp").unwrap(), "Corp"))
        .await
        .unwrap();

    // APIs tab: empty, then add.
    let (s, _, html) = send(&app, get("/ui/idp/corp/apis")).await;
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("No APIs registered"), "{html}");
    assert!(html.contains("href=\"/ui/idp/corp/apis\""), "tab link");
    let (s, h, html) = send(
        &app,
        post(
            "/ui/idp/corp/apis",
            "name=Orders+API&identifier=https%3A%2F%2Fapi.example.org&scopes=orders.read+orders.write&ttl=600",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{html}");
    assert_eq!(location(&h), "/ui/idp/corp/apis?done=saved");
    let (s, _, _) = send(
        &app,
        post(
            "/ui/idp/corp/apis",
            "name=HTS&identifier=hfs-api&scopes=system%2F*.cruds",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    // Field-anchored validation errors.
    let (s, _, html) = send(
        &app,
        post("/ui/idp/corp/apis", "name=Bad&identifier=has+space&scopes="),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("href=\"#f-identifier\""), "{html}");
    let (_, _, html) = send(
        &app,
        post(
            "/ui/idp/corp/apis",
            "name=Bad&identifier=x&scopes=patient%2F*.rs",
        ),
    )
    .await;
    assert!(html.contains("href=\"#f-scopes\""), "{html}");
    let (s, _, html) = send(&app, get("/ui/idp/corp/apis")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("https://api.example.org") && html.contains("orders.read orders.write"));
    // Edit keeps the index.
    let (_, _, html) = send(&app, get("/ui/idp/corp/apis?edit=0")).await;
    assert!(html.contains("name=\"index\" value=\"0\""), "{html}");
    let (s, _, _) = send(
        &app,
        post(
            "/ui/idp/corp/apis",
            "index=0&name=Orders&identifier=https%3A%2F%2Fapi.example.org&scopes=orders.read+orders.write",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let spec = c.realm("corp").await.unwrap().spec;
    assert_eq!(spec.resources.len(), 2);
    assert_eq!(spec.resources[0].name, "Orders");
    assert_eq!(spec.resources[0].access_token_ttl_secs, None);

    // A confidential client: the "APIs and sign-in" section.
    let client: ClientSpec = serde_json::from_value(serde_json::json!({
        "clientId": "portal", "name": "Portal",
        "auth": {"method": "client_secret", "secret_hash": ""},
        "grantTypes": ["authorization_code", "refresh_token", "client_credentials"],
        "redirectUris": ["https://portal.example.org/cb"],
        "scopes": {"allowed": ["openid", "profile", "email", "orders.read", "system/*.cruds"]}
    }))
    .unwrap();
    c.admin.create_client(&rec.id, client).await.unwrap();
    let (s, _, html) = send(&app, get("/ui/idp/corp/clients/portal")).await;
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("APIs and sign-in"), "{html}");
    assert!(html.contains("name=\"pkce_optional\""));
    assert!(html.contains("value=\"hfs-api\""));
    let form = [
        ("name", "Portal"),
        ("redirectUris", "https://portal.example.org/cb"),
        (
            "scopes_text",
            "openid profile email orders.read system/*.cruds",
        ),
        ("generic_form", "1"),
        ("defaultScopes", "openid profile"),
        ("resource", "https://api.example.org"),
        ("resource", "hfs-api"),
        ("included_audience", "hfs-api"),
        ("pkce_optional", "on"),
        ("redirectUriPatterns", "https://portal.example.org/app/*"),
        ("postLogoutRedirectUris", "https://portal.example.org/bye"),
    ];
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let (s, h, html) = send(&app, post("/ui/idp/corp/clients/portal", &body)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{html}");
    assert!(location(&h).ends_with("done=saved"));
    let saved = c
        .admin
        .list_clients(&rec.id)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.spec.client_id == "portal")
        .unwrap()
        .spec;
    assert_eq!(saved.scopes.defaults, vec!["openid", "profile"]);
    assert_eq!(saved.resources, vec!["https://api.example.org", "hfs-api"]);
    assert_eq!(saved.included_audiences, vec!["hfs-api"]);
    assert_eq!(saved.pkce, PkcePolicy::IfPresent);
    assert_eq!(
        saved.redirect_uri_patterns,
        vec!["https://portal.example.org/app/*"]
    );
    assert_eq!(
        saved.post_logout_redirect_uris,
        vec!["https://portal.example.org/bye"]
    );
    assert!(matches!(saved.auth, ClientAuth::ClientSecret { .. }));
    // The page shows what is stored.
    let (_, _, html) = send(&app, get("/ui/idp/corp/clients/portal")).await;
    assert!(html.contains("https://portal.example.org/app/*"));
    assert!(html.contains("openid profile"));
    // Errors land on the right fields: a bad pattern, a default not allowed.
    let bad = body
        .replace("defaultScopes=openid+profile", "defaultScopes=api.unknown")
        .replace(
            "redirectUriPatterns=https%3A%2F%2Fportal.example.org%2Fapp%2F*",
            "redirectUriPatterns=https%3A%2F%2F*.example.org%2F*",
        );
    let (s, _, html) = send(&app, post("/ui/idp/corp/clients/portal", &bad)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{html}");
    assert!(
        html.contains("href=\"#f-redirectUriPatterns\"")
            || html.contains("href=\"#f-defaultScopes\""),
        "{html}"
    );
    // An API in use cannot be deleted.
    let (s, _, html) = send(&app, post("/ui/idp/corp/apis/1/delete", "")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{html}");
    assert!(html.contains("still used by client"), "{html}");
    assert_eq!(c.realm("corp").await.unwrap().spec.resources.len(), 2);

    // Users: given / family names and email verified.
    let (s, _, html) = send(
        &app,
        post(
            "/ui/idp/corp/users",
            "user_username=dana&user_display=&user_given=Dana&user_family=Lee&user_kind=staff&user_password=a-long-password-1",
        ),
    )
    .await;
    assert!(
        s == StatusCode::SEE_OTHER || s == StatusCode::OK,
        "{s} {html}"
    );
    let u = c
        .admin
        .list_users(&rec.id)
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.username == "dana")
        .unwrap();
    assert_eq!(u.given_name.as_deref(), Some("Dana"));
    assert_eq!(u.family_name.as_deref(), Some("Lee"));
    let (s, _, html) = send(&app, get(&format!("/ui/idp/corp/users/{}", u.id))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.contains("value=\"Dana\"") && html.contains("Given name"),
        "{html}"
    );
    let (s, _, _) = send(
        &app,
        post(
            &format!("/ui/idp/corp/users/{}", u.id),
            "names_form=1&user_display=&user_given=Dana&user_family=Li&user_email=dana%40corp.example&user_email_verified=on&user_kind=staff",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let u = c
        .admin
        .runtime()
        .store()
        .get_user(&rec.id, &u.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u.family_name.as_deref(), Some("Li"));
    assert!(u.email_verified);

    // zh-Hant strings.
    let (_, _, html) = send(&app, get_lang("/ui/idp/corp/apis", "zh-TW")).await;
    assert!(html.contains("API（資源伺服器）"), "{html}");
    service::uninstall();
}
