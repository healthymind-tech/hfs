//! WebAuthn security keys and passkeys in the hosted pages (P1.1), on top
//! of [`helios_idp::webauthn`]:
//!
//! * the second-factor page offers "Use a security key" when the user has
//!   one (`POST /mfa/webauthn`);
//! * enrolment in the account console (`/account/webauthn`) and, when the
//!   realm requires MFA with WebAuthn as its only method, during sign-in
//!   (`/mfa/webauthn-setup`).
//!
//! The ceremony challenge is random and travels in a short HttpOnly cookie
//! (`hmidp-wac`) MAC-bound to the browser's CSRF binding, the realm, the
//! interaction and the purpose; it is cleared after use. The browser part
//! is `/idp/assets/webauthn.js` (CSP `script-src 'self'`): it reads the
//! options from `data-webauthn-options`, calls `navigator.credentials` and
//! posts the result in the page's form.

// Handlers short-circuit with a finished `Response` as the error value.
#![allow(clippy::result_large_err)]

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::Utc;
use helios_idp::events::{IdpEvent, account_action};
use helios_idp::mfa;
use helios_idp::runtime::RealmRuntime;
use helios_idp::store::Credential;
use helios_idp::user::RealmUser;
use helios_idp::webauthn::{self, Rp, StoredKey};
use serde::Deserialize;

use crate::pages::{
    Banner, Page, Pages, Peer, Shell, binding_of, client_ip, cookie_name, read_cookie, set_cookie,
};

const CHALLENGE_COOKIE: &str = "hmidp-wac";
const CHALLENGE_TTL: i64 = 300;

/// The relying party of `realm` on this server.
pub(crate) fn rp_of<'a>(pages: &'a Pages, realm: &'a RealmRuntime, host: &'a mut String) -> Rp<'a> {
    *host = url::Url::parse(&pages.config.public_origin)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let w = &realm.spec.security.webauthn;
    Rp {
        id: w.rp_id.as_deref().unwrap_or(host.as_str()),
        name: &realm.spec.display_name,
        origin: &pages.config.public_origin,
        require_user_verification: w.require_user_verification,
    }
}

fn mac_input(realm_id: &str, purpose: &str, ix: &str, challenge: &str, exp: i64) -> String {
    format!("{realm_id}|{purpose}|{ix}|{challenge}|{exp}")
}

/// A new challenge and the cookie that carries it.
pub(crate) fn new_challenge(
    pages: &Pages,
    binding: &str,
    realm_id: &str,
    purpose: &str,
    ix: &str,
) -> (String, String) {
    let ch = webauthn::new_challenge();
    let exp = Utc::now().timestamp() + CHALLENGE_TTL;
    let mac = pages.csrf.token(
        binding,
        "webauthn",
        &mac_input(realm_id, purpose, ix, &ch, exp),
    );
    let cookie = set_cookie(
        &pages.config,
        &cookie_name(&pages.config, CHALLENGE_COOKIE),
        &format!("{ch}.{exp}.{mac}"),
        "Strict",
        Some(CHALLENGE_TTL),
    );
    (ch, cookie)
}

/// The challenge of this browser for `purpose`, if valid.
pub(crate) fn take_challenge(
    pages: &Pages,
    headers: &HeaderMap,
    realm_id: &str,
    purpose: &str,
    ix: &str,
) -> Option<String> {
    let (binding, new) = binding_of(pages, headers);
    if new {
        return None;
    }
    let v = read_cookie(headers, &cookie_name(&pages.config, CHALLENGE_COOKIE))?;
    let mut p = v.splitn(3, '.');
    let ch = p.next()?.to_string();
    let exp: i64 = p.next()?.parse().ok()?;
    let mac = p.next()?;
    (exp >= Utc::now().timestamp()
        && pages.csrf.verify(
            &binding,
            "webauthn",
            &mac_input(realm_id, purpose, ix, &ch, exp),
            mac,
        ))
    .then_some(ch)
}

pub(crate) fn clear_challenge(pages: &Pages) -> String {
    set_cookie(
        &pages.config,
        &cookie_name(&pages.config, CHALLENGE_COOKIE),
        "",
        "Strict",
        Some(0),
    )
}

/// The user's WebAuthn credentials: (credential, base64url id, key, count).
pub(crate) async fn keys_of(
    pages: &Pages,
    realm: &RealmRuntime,
    user_id: &str,
) -> Vec<(Credential, String, StoredKey, u32)> {
    pages
        .store()
        .list_credentials(&realm.id, user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.kind == mfa::KIND_WEBAUTHN)
        .filter_map(|c| {
            let id = c.meta.get("credentialId")?.as_str()?.to_string();
            let key: StoredKey = serde_json::from_str(&c.secret).ok()?;
            let n = c
                .meta
                .get("signCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            Some((c, id, key, n))
        })
        .collect()
}

/// Request options (JSON text) for the user's keys, or `None` without keys.
pub(crate) fn request_json(
    pages: &Pages,
    realm: &RealmRuntime,
    challenge: &str,
    ids: &[String],
) -> String {
    let mut host = String::new();
    let rp = rp_of(pages, realm, &mut host);
    webauthn::request_options(&rp, challenge, ids).to_string()
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct AssertionForm {
    #[serde(default)]
    pub ix: String,
    #[serde(default)]
    pub csrf: String,
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub client_data: String,
    #[serde(default)]
    pub authenticator_data: String,
    #[serde(default)]
    pub signature: String,
}

/// Verifies an assertion of one of `user`'s keys and stores the new
/// counter. `true` = accepted.
pub(crate) async fn verify_assertion(
    pages: &Pages,
    realm: &RealmRuntime,
    user: &RealmUser,
    challenge: &str,
    f: &AssertionForm,
) -> bool {
    let mut host = String::new();
    let rp = rp_of(pages, realm, &mut host);
    for (c, id, key, count) in keys_of(pages, realm, &user.id).await {
        if id != f.credential_id.trim_end_matches('=') {
            continue;
        }
        match webauthn::verify_assertion(
            &rp,
            challenge,
            &key,
            count,
            &f.client_data,
            &f.authenticator_data,
            &f.signature,
        ) {
            Ok(n) => {
                let mut meta = c.meta.clone();
                meta["signCount"] = n.into();
                let _ = pages
                    .store()
                    .update_credential_meta(&realm.id, &c.id, meta, Utc::now())
                    .await;
                return true;
            }
            Err(e) => {
                tracing::warn!(realm = %realm.spec.name.as_str(), error = %e, "idp: WebAuthn assertion refused");
                return false;
            }
        }
    }
    false
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct RegisterForm {
    #[serde(default)]
    pub ix: String,
    #[serde(default)]
    pub csrf: String,
    #[serde(default)]
    pub client_data: String,
    #[serde(default)]
    pub attestation: String,
    #[serde(default)]
    pub label: String,
}

/// Verifies a registration and stores the key. `Ok(label)`.
pub(crate) async fn register(
    pages: &Pages,
    realm: &RealmRuntime,
    user: &RealmUser,
    challenge: &str,
    f: &RegisterForm,
) -> Result<String, String> {
    let mut host = String::new();
    let rp = rp_of(pages, realm, &mut host);
    let reg = webauthn::verify_registration(&rp, challenge, &f.client_data, &f.attestation)
        .map_err(|e| e.to_string())?;
    if keys_of(pages, realm, &user.id)
        .await
        .iter()
        .any(|(_, id, _, _)| *id == reg.credential_id)
    {
        return Err("key already registered".into());
    }
    let label: String = f.label.trim().chars().take(60).collect();
    let label = if label.is_empty() {
        "Security key".to_string()
    } else {
        label
    };
    pages
        .store()
        .put_credential(
            &realm.id,
            Credential {
                id: format!("cred_{}", helios_idp::util::random_b64(12)),
                user_id: user.id.clone(),
                kind: mfa::KIND_WEBAUTHN.into(),
                secret: serde_json::to_string(&reg.key).map_err(|e| e.to_string())?,
                meta: serde_json::json!({
                    "credentialId": reg.credential_id,
                    "signCount": reg.sign_count,
                    "label": label,
                }),
                created_at: Utc::now(),
                last_used_at: None,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(label)
}

/// Creation options (JSON text) for `user`, excluding their keys.
pub(crate) async fn creation_json(
    pages: &Pages,
    realm: &RealmRuntime,
    user: &RealmUser,
    challenge: &str,
) -> String {
    let exclude: Vec<String> = keys_of(pages, realm, &user.id)
        .await
        .into_iter()
        .map(|(_, id, _, _)| id)
        .collect();
    let mut host = String::new();
    let rp = rp_of(pages, realm, &mut host);
    webauthn::creation_options(
        &rp,
        &user.id,
        &user.username,
        &user.full_name(),
        challenge,
        &exclude,
    )
    .to_string()
}

#[derive(Template)]
#[template(path = "idp/webauthn_register.html")]
pub(crate) struct RegisterTemplate {
    pub shell: Shell,
    pub lede: String,
    pub action: String,
    pub ix: String,
    pub csrf: String,
    pub options: String,
    pub error: Option<Banner>,
    pub cancel_href: Option<String>,
}

// ------------------------------------------------- account console routes

#[derive(Debug, Deserialize, Default)]
pub(crate) struct LangQuery {
    #[serde(default)]
    lang: Option<String>,
}

async fn account_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<LangQuery>,
    headers: HeaderMap,
) -> Response {
    let me = match crate::account::me(&pages, &realm, q.lang.as_deref(), &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    render_account(&pages, &me, &headers, None, StatusCode::OK).await
}

async fn render_account(
    pages: &Pages,
    me: &crate::account::Me,
    headers: &HeaderMap,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    let s = &me.realm.spec.security;
    if !(s.mfa_available() && s.webauthn.enabled) {
        return crate::pages::error_page(
            headers,
            Some(&me.realm),
            me.i18n,
            StatusCode::NOT_FOUND,
            me.i18n.t("idp-mfa-unavailable"),
        );
    }
    let (ch, cookie) = new_challenge(pages, &me.binding, &me.realm.id, "register", "account");
    let shell = Shell::new(me.i18n, headers, &me.realm.spec.display_name, "");
    let nonce = shell.nonce.clone();
    let home = format!("/idp/{}/account", me.realm.spec.name.as_str());
    let t = RegisterTemplate {
        lede: me.i18n.t("idp-wa-register-lede"),
        action: format!("{home}/webauthn"),
        ix: "account".into(),
        csrf: me.csrf(pages),
        options: creation_json(pages, &me.realm, &me.user, &ch).await,
        error,
        cancel_href: Some(home),
        shell,
    };
    let mut cookies = me.cookies.clone();
    cookies.push(cookie);
    Page::new(t.render().unwrap_or_default(), nonce, Some(&me.realm))
        .status(status)
        .cookies(cookies)
        .into_response()
}

async fn account_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<RegisterForm>,
) -> Response {
    let me = match crate::account::me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = crate::account::check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let Some(ch) = take_challenge(&pages, &headers, &me.realm.id, "register", "account") else {
        let b = Banner::danger(me.i18n.t("idp-wa-failed"), "idp-error");
        return render_account(&pages, &me, &headers, Some(b), StatusCode::BAD_REQUEST).await;
    };
    match register(&pages, &me.realm, &me.user, &ch, &f).await {
        Ok(label) => {
            pages.runtime.emit(
                IdpEvent::account(
                    me.realm.spec.name.as_str(),
                    account_action::MFA_ENROLLED,
                    Some(&me.user.id),
                    "0",
                )
                .with_ip(Some(ip))
                .with_actor("user")
                .with_detail(format!("webauthn: {label}")),
            );
            let mut cookies = me.cookies.clone();
            cookies.push(clear_challenge(&pages));
            crate::pages::redirect(
                &format!("/idp/{}/account?done=webauthn", me.realm.spec.name.as_str()),
                cookies,
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "idp: WebAuthn registration refused");
            let b = Banner::danger(me.i18n.t("idp-wa-failed"), "idp-error");
            render_account(&pages, &me, &headers, Some(b), StatusCode::BAD_REQUEST).await
        }
    }
}

pub(crate) fn routes() -> Router<Pages> {
    Router::new()
        .route(
            "/idp/{realm}/account/webauthn",
            get(account_page).post(account_submit),
        )
        .route(
            "/idp/{realm}/mfa/webauthn",
            post(crate::mfa_pages::webauthn_submit),
        )
        .route(
            "/idp/{realm}/mfa/webauthn-setup",
            post(crate::mfa_pages::webauthn_setup_submit),
        )
        .route("/idp/assets/webauthn.js", get(script))
}

async fn script() -> Response {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/javascript; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "public, max-age=3600"),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("../assets/webauthn.js"),
    )
        .into_response()
}
