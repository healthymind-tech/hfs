//! The admin API, `/admin/idp/**` (design §12), over [`IdpConsole`].
//!
//! * Authorization is the host's: [`router`] takes an [`Authorize`] hook
//!   (the `hfs` wiring passes the endpoint admin API's authorizer: console
//!   session with role admin + CSRF, administrator credential, or an admin
//!   token). Without one every request is refused.
//! * Realms are addressed by **name** (`/admin/idp/realms/clinic`).
//! * Optimistic concurrency: `GET` returns `ETag: "{revision}"`; `PUT`
//!   honours `If-Match`.
//! * Secrets are write-only: client secret hashes come back as
//!   `{"set": true}`; a generated secret is returned once, on creation or
//!   `$reset-secret`.
//! * Errors: `{"error": "...", "field": "lifetimes.accessToken"|null, "status": 400}`.
//!
//! [`ROUTES`] lists every route; a test checks it against the OpenAPI
//! document served at `/admin/idp/openapi.json` and against the router.

// Handlers return `Result<Response, Response>` (both arms are responses).
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use helios_endpoints::Actor;
use helios_idp::admin::LaunchRequest;
use helios_idp::client::{ClientAuth, ClientSpec};
use helios_idp::realm::RealmSpec;
use helios_idp::store::GrantFilter;
use helios_idp::user::RealmUser;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::binding::BindMode;
use crate::service::{self, DIAGNOSTIC_PREFIX, DiagnoseOptions, IdpConsole, OpError, error_json};

/// Result of an authorization decision.
pub type AuthResult = Result<Actor, (StatusCode, String)>;

/// Decides whether a request may use the API, and who it acts as (async:
/// the host's authorizer may consult session stores).
pub type Authorize = Arc<
    dyn for<'a> Fn(
            &'a axum::http::request::Parts,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = AuthResult> + Send + 'a>>
        + Send
        + Sync,
>;

/// An [`Authorize`] from a synchronous decision.
pub fn authorize_sync(
    f: impl Fn(&axum::http::request::Parts) -> AuthResult + Send + Sync + 'static,
) -> Authorize {
    Arc::new(move |p| {
        let r = f(p);
        Box::pin(async move { r })
    })
}

/// The OpenAPI 3.1 description of this API.
pub const OPENAPI: &str = include_str!("../openapi/admin-idp.json");

/// Every route: `(method, path)`.
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/admin/idp/openapi.json"),
    ("GET", "/admin/idp/realms"),
    ("POST", "/admin/idp/realms"),
    ("GET", "/admin/idp/realms/{realm}"),
    ("PUT", "/admin/idp/realms/{realm}"),
    ("DELETE", "/admin/idp/realms/{realm}"),
    ("POST", "/admin/idp/realms/{realm}/$diagnose"),
    ("GET", "/admin/idp/realms/{realm}/diagnostics"),
    ("GET", "/admin/idp/realms/{realm}/keys"),
    ("POST", "/admin/idp/realms/{realm}/$rotate-keys"),
    ("POST", "/admin/idp/realms/{realm}/$emergency-rotate"),
    ("GET", "/admin/idp/realms/{realm}/clients"),
    ("POST", "/admin/idp/realms/{realm}/clients"),
    ("GET", "/admin/idp/realms/{realm}/clients/{client}"),
    ("PUT", "/admin/idp/realms/{realm}/clients/{client}"),
    ("DELETE", "/admin/idp/realms/{realm}/clients/{client}"),
    (
        "POST",
        "/admin/idp/realms/{realm}/clients/{client}/$reset-secret",
    ),
    ("GET", "/admin/idp/realms/{realm}/users"),
    ("POST", "/admin/idp/realms/{realm}/users"),
    ("GET", "/admin/idp/realms/{realm}/users/{user}"),
    ("PUT", "/admin/idp/realms/{realm}/users/{user}"),
    ("DELETE", "/admin/idp/realms/{realm}/users/{user}"),
    (
        "POST",
        "/admin/idp/realms/{realm}/users/{user}/$set-password",
    ),
    (
        "POST",
        "/admin/idp/realms/{realm}/users/{user}/$import-password-hash",
    ),
    ("GET", "/admin/idp/realms/{realm}/users/{user}/credentials"),
    ("POST", "/admin/idp/realms/{realm}/users/{user}/$reset-mfa"),
    ("POST", "/admin/idp/realms/{realm}/users/{user}/$logout"),
    ("GET", "/admin/idp/realms/{realm}/logouts"),
    ("GET", "/admin/idp/realms/{realm}/users/{user}/links"),
    ("PUT", "/admin/idp/realms/{realm}/users/{user}/links"),
    ("PATCH", "/admin/idp/realms/{realm}/users/{user}/links"),
    ("GET", "/admin/idp/realms/{realm}/sessions"),
    ("DELETE", "/admin/idp/realms/{realm}/sessions/{session}"),
    ("GET", "/admin/idp/realms/{realm}/grants"),
    ("DELETE", "/admin/idp/realms/{realm}/grants/{grant}"),
    ("POST", "/admin/idp/realms/{realm}/launches"),
    ("GET", "/admin/idp/realms/{realm}/endpoints/{endpoint}"),
    ("GET", "/admin/idp/scopes/catalog"),
    ("POST", "/admin/idp/realms/{realm}/scopes/$analyze"),
    ("PUT", "/admin/idp/realms/{realm}/endpoints/{endpoint}"),
    ("DELETE", "/admin/idp/realms/{realm}/endpoints/{endpoint}"),
];

#[derive(Clone)]
struct ApiState {
    auth: Option<Authorize>,
}

/// The `/admin/idp` router. Mount it only with `HFS_IDP=on`; requests are
/// answered `503` until [`service::install`] has run.
pub fn router(auth: Option<Authorize>) -> Router {
    let st = ApiState { auth };
    let r = "/admin/idp/realms/{realm}";
    Router::new()
        .route("/admin/idp/realms", get(list_realms).post(create_realm))
        .route(r, get(get_realm).put(put_realm).delete(delete_realm))
        .route(&format!("{r}/$diagnose"), post(diagnose))
        .route(&format!("{r}/diagnostics"), get(diagnostics))
        .route(&format!("{r}/keys"), get(list_keys))
        .route(&format!("{r}/$rotate-keys"), post(rotate_keys))
        .route(&format!("{r}/$emergency-rotate"), post(emergency_rotate))
        .route(
            &format!("{r}/clients"),
            get(list_clients).post(create_client),
        )
        .route(
            &format!("{r}/clients/{{client}}"),
            get(get_client).put(put_client).delete(delete_client),
        )
        .route(
            &format!("{r}/clients/{{client}}/$reset-secret"),
            post(reset_secret),
        )
        .route(&format!("{r}/users"), get(list_users).post(create_user))
        .route(
            &format!("{r}/users/{{user}}"),
            get(get_user).put(put_user).delete(delete_user),
        )
        .route(
            &format!("{r}/users/{{user}}/$set-password"),
            post(set_password),
        )
        .route(
            &format!("{r}/users/{{user}}/links"),
            get(crate::access::get_links)
                .put(crate::access::put_links)
                .patch(crate::access::patch_links)
                .layer(axum::extract::DefaultBodyLimit::max(
                    helios_idp::access::MAX_TEXT_BYTES + 64 * 1024,
                )),
        )
        .route(
            &format!("{r}/users/{{user}}/$import-password-hash"),
            post(import_password_hash),
        )
        .route(
            &format!("{r}/users/{{user}}/credentials"),
            get(list_credentials),
        )
        .route(&format!("{r}/users/{{user}}/$reset-mfa"), post(reset_mfa))
        .route(&format!("{r}/users/{{user}}/$logout"), post(logout_user))
        .route(&format!("{r}/logouts"), get(list_logouts))
        .route(&format!("{r}/sessions"), get(list_sessions))
        .route(
            &format!("{r}/sessions/{{session}}"),
            axum::routing::delete(revoke_session),
        )
        .route(&format!("{r}/grants"), get(list_grants))
        .route(
            &format!("{r}/grants/{{grant}}"),
            axum::routing::delete(revoke_grant),
        )
        .route(&format!("{r}/launches"), post(create_launch))
        .route("/admin/idp/scopes/catalog", get(scope_catalog))
        .route(&format!("{r}/scopes/$analyze"), post(analyze_scopes))
        .route(
            &format!("{r}/endpoints/{{endpoint}}"),
            get(bind_diff).put(bind).delete(unbind),
        )
        .route_layer(middleware::from_fn_with_state(st.clone(), authorize))
        .route("/admin/idp/openapi.json", get(openapi))
        .with_state(st)
}

async fn authorize(State(st): State<ApiState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let Some(auth) = st.auth.as_ref() else {
        return err(&OpError::other(
            401,
            "the IdP admin API has no authorizer configured",
        ));
    };
    match auth(&parts).await {
        Ok(actor) => {
            parts.extensions.insert(actor);
            next.run(Request::from_parts(parts, body)).await
        }
        Err((status, msg)) => err(&OpError::other(status.as_u16(), msg)),
    }
}

async fn openapi() -> Response {
    ([(header::CONTENT_TYPE, "application/json")], OPENAPI).into_response()
}

fn err(e: &OpError) -> Response {
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(error_json(e))).into_response()
}

fn console() -> Result<Arc<IdpConsole>, Response> {
    service::global().ok_or_else(|| {
        err(&OpError::other(
            503,
            "the built-in authorization server is not enabled (HFS_IDP=on)",
        ))
    })
}

type ApiResult = Result<Response, Response>;

fn ok(v: impl serde::Serialize) -> ApiResult {
    Ok(Json(v).into_response())
}

fn op<T>(r: Result<T, OpError>) -> Result<T, Response> {
    r.map_err(|e| err(&e))
}

fn idp<T>(r: Result<T, helios_idp::IdpError>) -> Result<T, Response> {
    r.map_err(|e| err(&OpError::from(e)))
}

fn if_match(h: &HeaderMap) -> Option<i64> {
    h.get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.trim()
                .trim_start_matches("W/")
                .trim_matches('"')
                .parse()
                .ok()
        })
}

fn etag(rev: i64) -> (header::HeaderName, String) {
    (header::ETAG, format!("\"{rev}\""))
}

/// A client as the API shows it: secret hash replaced by `{"set": true}`.
pub fn redact_client(spec: &ClientSpec) -> Value {
    let mut v = serde_json::to_value(spec).unwrap_or(Value::Null);
    if let ClientAuth::ClientSecret { secret_hash } = &spec.auth {
        v["auth"]["secret_hash"] = json!({"set": !secret_hash.is_empty()});
    }
    v
}

/// Accepts a client body whose secret is absent (generated) or `{"set": …}`.
fn client_from_body(mut v: Value) -> Result<ClientSpec, Response> {
    if v["auth"]["method"] == "client_secret" {
        let keep = match &v["auth"]["secret_hash"] {
            Value::String(s) if s.starts_with("$argon2id$") => s.clone(),
            _ => String::new(),
        };
        v["auth"]["secret_hash"] = json!(keep);
    }
    serde_json::from_value(v).map_err(|e| err(&OpError::invalid("body", e.to_string())))
}

// ------------------------------------------------------------ scopes

#[derive(Deserialize, Default)]
struct CatalogQuery {
    /// Realm name: list the types of its endpoints (bound, else chosen in
    /// the wizard, else all); absent: every endpoint of the server.
    realm: Option<String>,
}

async fn scope_catalog(Query(q): Query<CatalogQuery>) -> ApiResult {
    let c = console()?;
    ok(op(c
        .scope_catalog(q.realm.as_deref().filter(|r| !r.is_empty()))
        .await)?)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnalyzeBody {
    scopes: Vec<String>,
    /// Take the client's shape (auth, grants, launch types, acceptV1) from
    /// this registered client…
    #[serde(default)]
    client_id: Option<String>,
    /// …or from this description of a client not saved yet.
    #[serde(default)]
    shape: Option<helios_idp::scope_catalog::ClientShape>,
}

/// Findings as the API returns them: each with its English message.
fn analysis_json(a: &helios_idp::scope_catalog::Analysis) -> Value {
    json!({
        "invalid": a.invalid.iter().map(|(s, e)| json!({
            "scope": s, "code": e.code(), "message": e.message(),
        })).collect::<Vec<_>>(),
        "redundant": a.redundant,
        "findings": a.findings.iter().map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
            v["message"] = json!(f.message());
            v
        }).collect::<Vec<_>>(),
    })
}

async fn analyze_scopes(Path(realm): Path<String>, Json(body): Json<AnalyzeBody>) -> ApiResult {
    let c = console()?;
    let shape = match (&body.client_id, body.shape) {
        (Some(id), _) => {
            let rec = op(c.realm(&realm).await)?;
            let cl = find_client(&c, &rec.id, id).await?;
            helios_idp::scope_catalog::ClientShape::of(&cl.spec)
        }
        (None, Some(s)) => s,
        (None, None) => {
            return Err(err(&OpError::invalid(
                "clientId",
                "give clientId (a registered app) or shape",
            )));
        }
    };
    let a = op(c.analyze_scopes(&realm, &body.scopes, &shape).await)?;
    ok(analysis_json(&a))
}

// ------------------------------------------------------------ realms

async fn list_realms() -> ApiResult {
    let c = console()?;
    ok(json!({"realms": op(c.summaries().await)?}))
}

async fn create_realm(Json(spec): Json<RealmSpec>) -> ApiResult {
    let c = console()?;
    let rec = idp(c.admin.create_realm(spec).await)?;
    Ok((
        StatusCode::CREATED,
        [etag(rec.revision)],
        Json(realm_json(&c, &rec)),
    )
        .into_response())
}

fn realm_json(c: &IdpConsole, rec: &helios_idp::store::RealmRecord) -> Value {
    let mut spec = serde_json::to_value(&rec.spec).unwrap_or(Value::Null);
    // Sealed secrets (the realm SMTP password) are write-only.
    helios_endpoints::secret::redact_sealed(&mut spec);
    json!({
        "id": rec.id,
        "revision": rec.revision,
        "issuer": c.issuer(&rec.spec),
        "spec": spec,
    })
}

/// A realm body from the API: `account.smtp.password` is `{"set": "…"}`
/// (seal a new one), `{"set": true}` / absent (keep the stored one) or
/// `"clear"`.
pub fn realm_from_body(
    mut v: Value,
    current: &RealmSpec,
    ring: Option<&helios_endpoints::SecretKeyRing>,
    realm_id: &str,
) -> Result<RealmSpec, service::OpError> {
    let pw = v
        .get_mut("account")
        .and_then(|a| a.get_mut("smtp"))
        .and_then(|m| m.as_object_mut())
        .and_then(|m| m.remove("password"));
    let mut spec: RealmSpec =
        serde_json::from_value(v).map_err(|e| service::OpError::invalid("spec", e.to_string()))?;
    let stored = current
        .account
        .smtp
        .as_ref()
        .and_then(|m| m.password.clone());
    let input = match pw {
        None | Some(Value::Null) => helios_endpoints::secret::SecretInput::Keep,
        Some(Value::Object(o)) if o.get("set") == Some(&Value::Bool(true)) => {
            helios_endpoints::secret::SecretInput::Keep
        }
        Some(other) => serde_json::from_value(other).map_err(|_| {
            service::OpError::invalid(
                "account.smtp.password",
                r#"{"set": "<password>"}, {"set": true} (keep) or "clear""#,
            )
        })?,
    };
    if let Some(m) = spec.account.smtp.as_mut() {
        m.password = input
            .apply(
                stored,
                ring,
                &helios_idp::realm::smtp_password_aad(realm_id),
            )
            .map_err(|e| service::OpError::invalid("account.smtp.password", e.to_string()))?;
    }
    Ok(spec)
}

async fn get_realm(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    Ok(([etag(rec.revision)], Json(realm_json(&c, &rec))).into_response())
}

async fn put_realm(Path(realm): Path<String>, h: HeaderMap, Json(body): Json<Value>) -> ApiResult {
    let c = console()?;
    let current = op(c.realm(&realm).await)?;
    let ring = c.admin.runtime().key_ring().cloned();
    let spec = op(realm_from_body(
        body,
        &current.spec,
        ring.as_deref(),
        &current.id,
    ))?;
    let rec = op(c
        .update(&realm, if_match(&h), move |s| {
            *s = spec;
            Ok(())
        })
        .await)?;
    Ok(([etag(rec.revision)], Json(realm_json(&c, &rec))).into_response())
}

async fn delete_realm(Path(realm): Path<String>, Extension(actor): Extension<Actor>) -> ApiResult {
    let c = console()?;
    op(c.delete_realm(&realm, &actor).await)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize, Default)]
struct DiagnoseQuery {
    /// `only` = configuration checks only.
    preflight: Option<String>,
}

async fn diagnose(
    Path(realm): Path<String>,
    Query(q): Query<DiagnoseQuery>,
    body: Option<Json<DiagnoseOptions>>,
) -> ApiResult {
    let c = console()?;
    let opts = body.map(|b| b.0).unwrap_or_default();
    let report = if q.preflight.as_deref() == Some("only") {
        op(c.preflight(&realm, opts.app.as_ref()).await)?
    } else {
        op(c.diagnose(&realm, opts).await)?
    };
    ok(report)
}

async fn diagnostics(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    op(c.realm(&realm).await)?;
    ok(json!({"runs": c.history(&realm)}))
}

// ------------------------------------------------------------ keys

async fn list_keys(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    ok(json!({"keys": idp(c.admin.list_keys(&rec.id).await)?}))
}

async fn rotate_keys(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let created = idp(c.admin.rotate_keys(&rec.id).await)?;
    ok(json!({"created": created, "keys": idp(c.admin.list_keys(&rec.id).await)?}))
}

async fn emergency_rotate(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let created = idp(c.admin.emergency_rotate(&rec.id).await)?;
    ok(json!({"created": created, "keys": idp(c.admin.list_keys(&rec.id).await)?}))
}

// ------------------------------------------------------------ clients

async fn list_clients(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let list: Vec<Value> = idp(c.admin.list_clients(&rec.id).await)?
        .iter()
        .filter(|r| !r.spec.client_id.starts_with(DIAGNOSTIC_PREFIX))
        .map(|r| json!({"revision": r.revision, "registration": r.registration.as_str(), "spec": redact_client(&r.spec)}))
        .collect();
    ok(json!({"clients": list}))
}

async fn create_client(Path(realm): Path<String>, Json(body): Json<Value>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let spec = client_from_body(body)?;
    let created = idp(c.admin.create_client(&rec.id, spec).await)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "revision": created.record.revision,
            "spec": redact_client(&created.record.spec),
            "clientSecret": created.client_secret,
        })),
    )
        .into_response())
}

async fn find_client(
    c: &IdpConsole,
    realm_id: &str,
    client: &str,
) -> Result<helios_idp::store::ClientRecord, Response> {
    idp(c.admin.list_clients(realm_id).await)?
        .into_iter()
        .find(|r| r.spec.client_id == client)
        .ok_or_else(|| err(&OpError::other(404, format!("no client {client}"))))
}

async fn get_client(Path((realm, client)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let cl = find_client(&c, &rec.id, &client).await?;
    Ok((
        [etag(cl.revision)],
        Json(json!({"revision": cl.revision, "spec": redact_client(&cl.spec)})),
    )
        .into_response())
}

async fn put_client(
    Path((realm, client)): Path<(String, String)>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let cur = find_client(&c, &rec.id, &client).await?;
    let mut spec = client_from_body(body)?;
    if spec.client_id != client {
        return Err(err(&OpError::invalid(
            "clientId",
            "the client id cannot be changed",
        )));
    }
    if let (ClientAuth::ClientSecret { secret_hash }, ClientAuth::ClientSecret { secret_hash: old }) =
        (&mut spec.auth, &cur.spec.auth)
        && secret_hash.is_empty()
    {
        old.clone_into(secret_hash);
    }
    let r = idp(c
        .admin
        .update_client(&rec.id, spec, if_match(&h).unwrap_or(cur.revision))
        .await)?;
    Ok((
        [etag(r.revision)],
        Json(json!({"revision": r.revision, "spec": redact_client(&r.spec)})),
    )
        .into_response())
}

async fn delete_client(Path((realm, client)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    if !idp(c.admin.delete_client(&rec.id, &client).await)? {
        return Err(err(&OpError::other(404, format!("no client {client}"))));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn reset_secret(Path((realm, client)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let created = idp(c.admin.reset_client_secret(&rec.id, &client).await)?;
    ok(json!({"spec": redact_client(&created.record.spec), "clientSecret": created.client_secret}))
}

// ------------------------------------------------------------ users

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewUser {
    #[serde(flatten)]
    user: RealmUser,
    password: Option<String>,
    #[serde(default)]
    must_change_password: bool,
}

async fn list_users(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let users: Vec<RealmUser> = idp(c.admin.list_users(&rec.id).await)?
        .into_iter()
        .filter(|u| !u.username.starts_with(DIAGNOSTIC_PREFIX))
        .collect();
    ok(json!({"users": users}))
}

async fn create_user(Path(realm): Path<String>, Json(b): Json<NewUser>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let u = idp(c
        .admin
        .create_user(
            &rec.id,
            b.user,
            b.password.as_deref(),
            b.must_change_password,
        )
        .await)?;
    Ok((StatusCode::CREATED, Json(u)).into_response())
}

async fn get_user(Path((realm, user)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let u = idp(c.admin.runtime().store().get_user(&rec.id, &user).await)?
        .ok_or_else(|| err(&OpError::other(404, format!("no user {user}"))))?;
    ok(u)
}

async fn put_user(
    Path((realm, user)): Path<(String, String)>,
    Json(mut u): Json<RealmUser>,
) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    u.id = user;
    ok(idp(c.admin.update_user(&rec.id, u).await)?)
}

async fn delete_user(Path((realm, user)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    if !idp(c.admin.delete_user(&rec.id, &user).await)? {
        return Err(err(&OpError::other(404, format!("no user {user}"))));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetPassword {
    password: String,
    #[serde(default)]
    must_change: bool,
}

async fn set_password(
    Path((realm, user)): Path<(String, String)>,
    Json(b): Json<SetPassword>,
) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    idp(c
        .admin
        .set_password(&rec.id, &user, &b.password, b.must_change)
        .await)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportHash {
    /// A Keycloak credential: `algorithm` (`pbkdf2-sha256`, `pbkdf2-sha512`,
    /// `pbkdf2`, `argon2`), `iterations`, base64 `salt` and `value`, and for
    /// argon2 `memory`, `parallelism`, `type`, `version`. Or `hash`: a PHC
    /// string as stored.
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    iterations: Option<u32>,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    memory: Option<u32>,
    #[serde(default)]
    parallelism: Option<u32>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    must_change: bool,
}

impl ImportHash {
    fn phc(&self) -> Result<String, String> {
        if let Some(h) = &self.hash {
            return Ok(h.clone());
        }
        let alg = self
            .algorithm
            .as_deref()
            .ok_or("algorithm or hash is required")?;
        let salt = self.salt.as_deref().ok_or("salt is required")?;
        let value = self.value.as_deref().ok_or("value is required")?;
        let iterations = self.iterations.ok_or("iterations is required")?;
        if alg == "argon2" {
            helios_idp::password::argon2_phc(
                self.kind.as_deref().unwrap_or("id"),
                self.version.as_deref().unwrap_or("1.3"),
                self.memory.unwrap_or(7168),
                iterations,
                self.parallelism.unwrap_or(1),
                salt,
                value,
            )
        } else {
            helios_idp::password::pbkdf2_phc(alg, iterations, salt, value)
        }
    }
}

async fn import_password_hash(
    Path((realm, user)): Path<(String, String)>,
    Json(b): Json<ImportHash>,
) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let phc = b
        .phc()
        .map_err(|e| err(&OpError::invalid("algorithm", e)))?;
    idp(c
        .admin
        .import_password_hash(&rec.id, &user, &phc, b.must_change)
        .await)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_credentials(Path((realm, user)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let creds = idp(c.admin.list_credentials(&rec.id, &user).await)?;
    let out: Vec<Value> = creds
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "kind": c.kind,
                "label": c.meta.get("label"),
                "pending": c.meta.get("pending").and_then(Value::as_bool).unwrap_or(false),
                "createdAt": c.created_at,
                "lastUsedAt": c.last_used_at,
            })
        })
        .collect();
    ok(json!({"credentials": out}))
}

#[derive(Deserialize, Default)]
struct ResetMfa {
    /// `totp`, `webauthn`, `recovery-code`; all when absent.
    #[serde(default)]
    kind: Option<String>,
}

async fn reset_mfa(
    Path((realm, user)): Path<(String, String)>,
    body: Option<Json<ResetMfa>>,
) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let kind = body.and_then(|b| b.0.kind);
    let n = idp(c.admin.reset_mfa(&rec.id, &user, kind.as_deref()).await)?;
    ok(json!({"removed": n}))
}

async fn logout_user(Path((realm, user)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let n = idp(c.admin.logout_user(&rec.id, &user).await)?;
    ok(json!({"sessionsEnded": n}))
}

async fn list_logouts(Path(realm): Path<String>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let v = idp(c.admin.runtime().store().list_logouts(&rec.id, 200).await)?;
    // Claims hold no secrets (iss, aud, sub, sid, events).
    ok(json!({"logouts": v}))
}

// ------------------------------------------------------------ sessions / grants / launches

#[derive(Deserialize, Default)]
struct UserQuery {
    user: Option<String>,
    client: Option<String>,
    #[serde(default)]
    include_revoked: bool,
}

async fn list_sessions(Path(realm): Path<String>, Query(q): Query<UserQuery>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    ok(json!({"sessions": idp(c.admin.list_sessions(&rec.id, q.user.as_deref()).await)?}))
}

async fn revoke_session(Path((realm, session)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    idp(c.admin.revoke_session(&rec.id, &session).await)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_grants(Path(realm): Path<String>, Query(q): Query<UserQuery>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    let f = GrantFilter {
        sso_session_id: None,
        subject: q.user,
        client_id: q.client,
        include_revoked: q.include_revoked,
        limit: Some(500),
    };
    ok(json!({"grants": idp(c.admin.list_grants(&rec.id, &f).await)?}))
}

async fn revoke_grant(Path((realm, grant)): Path<(String, String)>) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    idp(c.admin.revoke_grant(&rec.id, &grant).await)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn create_launch(
    Path(realm): Path<String>,
    Extension(actor): Extension<Actor>,
    Json(mut req): Json<LaunchRequest>,
) -> ApiResult {
    let c = console()?;
    let rec = op(c.realm(&realm).await)?;
    if req.launched_by.is_none() {
        req.launched_by = Some(actor.subject.clone());
    }
    Ok((
        StatusCode::CREATED,
        Json(idp(c.admin.create_launch(&rec.id, req).await)?),
    )
        .into_response())
}

// ------------------------------------------------------------ endpoint binding

#[derive(Deserialize, Default)]
struct BindBody {
    #[serde(default)]
    mode: Option<String>,
}

async fn bind_diff(
    Path((realm, endpoint)): Path<(String, String)>,
    Query(q): Query<BindBody>,
) -> ApiResult {
    let c = console()?;
    let mode = BindMode::parse(q.mode.as_deref().unwrap_or(""));
    ok(op(c.bind_diff(&realm, &endpoint, mode).await)?)
}

async fn bind(
    Path((realm, endpoint)): Path<(String, String)>,
    Extension(actor): Extension<Actor>,
    body: Option<Json<BindBody>>,
) -> ApiResult {
    let c = console()?;
    let mode = BindMode::parse(body.and_then(|b| b.0.mode).as_deref().unwrap_or(""));
    op(c.bind(&realm, &endpoint, mode, &actor).await)?;
    ok(json!({"bound": endpoint, "realm": realm}))
}

async fn unbind(
    Path((realm, endpoint)): Path<(String, String)>,
    Extension(actor): Extension<Actor>,
) -> ApiResult {
    let c = console()?;
    op(c.unbind(&realm, &endpoint, &actor).await)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
