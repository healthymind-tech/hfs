//! E-mail flows of the account (P1.3): forgotten password, e-mail
//! verification and self-registration — each off until the realm turns it
//! on (`account.resetPassword`, `account.verifyEmail`,
//! `account.registration`).
//!
//! * Links carry a 256-bit random token; only its SHA-256 digest is stored
//!   (`hfs_idp_action_tokens`), with an expiry, and it is consumed
//!   atomically on use (single use). Issuing a new link invalidates the
//!   previous one, and at most one link per user and kind is sent a minute.
//! * Following a link never changes anything by itself (mail scanners
//!   prefetch links): a page with a button posts the change.
//! * "Forgot password" answers the same whether or not the account exists,
//!   and sends in the background, so neither the text nor the timing
//!   reveals accounts.
//! * Sending fails closed: no mailer or SMTP → the links are not offered.

// Handlers short-circuit with a finished `Response` as the error value.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{Duration, Utc};
use helios_idp::events::{IdpEvent, account_action};
use helios_idp::runtime::RealmRuntime;
use helios_idp::store::ActionToken;
use helios_idp::user::RealmUser;
use helios_idp::util::{random_b64, sha256_b64};
use serde::Deserialize;

use crate::i18n::I18n;
use crate::lockout::Attempt;
use crate::mfa_pages::Then;
use crate::pages::{
    ACCOUNT_IX, Banner, CSRF_COOKIE, Page, Pages, Peer, Shell, binding_of, client_ip, cookie_name,
    error_page, load_step, realm_or_404, set_cookie,
};

pub(crate) const KIND_RESET: &str = "reset-password";
pub(crate) const KIND_VERIFY: &str = "verify-email";
/// One link per user and kind per this many seconds.
const MIN_INTERVAL_SECS: i64 = 60;

#[derive(Template)]
#[template(path = "idp/notice.html")]
struct NoticeTemplate {
    shell: Shell,
    title: String,
    text: String,
    banner: Option<Banner>,
    link: Option<(String, String)>,
}

#[derive(Template)]
#[template(path = "idp/forgot.html")]
struct ForgotTemplate {
    shell: Shell,
    action: String,
    ix: String,
    csrf: String,
    back_href: String,
}

#[derive(Template)]
#[template(path = "idp/reset.html")]
struct ResetTemplate {
    shell: Shell,
    action: String,
    token: String,
    ix: String,
    csrf: String,
    rules: String,
    min_length: u32,
    error: Option<Banner>,
}

#[derive(Template)]
#[template(path = "idp/verify.html")]
struct VerifyTemplate {
    shell: Shell,
    action: String,
    token: String,
    ix: String,
    csrf: String,
}

#[derive(Template)]
#[template(path = "idp/register.html")]
struct RegisterTemplate {
    shell: Shell,
    lede: String,
    action: String,
    ix: String,
    csrf: String,
    username: String,
    email: String,
    given_name: String,
    family_name: String,
    rules: String,
    min_length: u32,
    error: Option<Banner>,
    back_href: String,
}

/// A form page context: realm, language, CSRF binding (with the cookie to
/// set when new) and the `ix` to return to.
struct Ctx {
    realm: Arc<RealmRuntime>,
    i18n: I18n,
    binding: String,
    cookies: Vec<String>,
    /// A valid interaction handle, or [`ACCOUNT_IX`].
    ix: String,
}

impl Ctx {
    fn token(&self, pages: &Pages, purpose: &str) -> String {
        pages.csrf.token(&self.binding, purpose, &self.ix)
    }
    fn back_href(&self) -> String {
        let name = self.realm.spec.name.as_str();
        if self.ix == ACCOUNT_IX {
            format!("/idp/{name}/account")
        } else {
            format!("/idp/{name}/login?ix={}", self.ix)
        }
    }
    fn shell(&self, headers: &HeaderMap) -> Shell {
        Shell::new(self.i18n, headers, &self.realm.spec.display_name, "")
    }
}

async fn ctx(
    pages: &Pages,
    realm_name: &str,
    ix: &str,
    lang: Option<&str>,
    headers: &HeaderMap,
) -> Result<Ctx, Response> {
    let (i18n, explicit) = I18n::negotiate(lang, headers, &[]);
    let Some(realm) = realm_or_404(pages, realm_name) else {
        return Err(error_page(
            headers,
            None,
            i18n,
            StatusCode::NOT_FOUND,
            i18n.t("idp-error-realm"),
        ));
    };
    // The interaction is optional (links from e-mail outlive it).
    let ix = if !ix.is_empty() && ix != ACCOUNT_IX {
        match load_step(pages, realm_name, ix, lang, headers).await {
            Ok(_) => ix.to_string(),
            Err(_) => ACCOUNT_IX.to_string(),
        }
    } else {
        ACCOUNT_IX.to_string()
    };
    let (binding, new) = binding_of(pages, headers);
    let mut cookies = vec![];
    if new {
        cookies.push(set_cookie(
            &pages.config,
            &cookie_name(&pages.config, CSRF_COOKIE),
            &binding,
            "Strict",
            None,
        ));
    }
    if explicit {
        cookies.push(i18n.cookie());
    }
    Ok(Ctx {
        realm,
        i18n,
        binding,
        cookies,
        ix,
    })
}

fn check(
    pages: &Pages,
    c: &Ctx,
    headers: &HeaderMap,
    purpose: &str,
    token: &str,
) -> Result<(), Response> {
    let (_, new) = binding_of(pages, headers);
    if !new
        && crate::csrf::same_origin(headers, &pages.config.public_origin)
        && pages.csrf.verify(&c.binding, purpose, &c.ix, token)
    {
        Ok(())
    } else {
        Err(error_page(
            headers,
            Some(&c.realm),
            c.i18n,
            StatusCode::FORBIDDEN,
            c.i18n.t("idp-csrf"),
        ))
    }
}

fn notice(
    c: &Ctx,
    headers: &HeaderMap,
    title: String,
    text: String,
    banner: Option<Banner>,
    link: Option<(String, String)>,
    status: StatusCode,
) -> Response {
    let shell = c.shell(headers);
    let nonce = shell.nonce.clone();
    let t = NoticeTemplate {
        shell,
        title,
        text,
        banner,
        link,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&c.realm))
        .status(status)
        .cookies(c.cookies.clone())
        .into_response()
}

fn not_enabled(c: &Ctx, headers: &HeaderMap) -> Response {
    error_page(
        headers,
        Some(&c.realm),
        c.i18n,
        StatusCode::NOT_FOUND,
        c.i18n.t("idp-feature-off"),
    )
}

/// `a***@example.org`.
pub(crate) fn mask_email(e: &str) -> String {
    match e.split_once('@') {
        Some((l, d)) => {
            let first: String = l.chars().take(1).collect();
            format!("{first}***@{d}")
        }
        None => "***".into(),
    }
}

/// Issues a link token and sends the message in the background. `false`
/// when no mail can be sent (no mailer, no SMTP, no address) or a link was
/// sent less than a minute ago.
async fn issue_and_send(
    pages: &Pages,
    realm: &RealmRuntime,
    user: &RealmUser,
    kind: &str,
    i18n: I18n,
    ix: &str,
    ip: &str,
) -> bool {
    let Some(mail) = pages.mail.clone() else {
        return false;
    };
    let Some(to) = user
        .email
        .clone()
        .filter(|e| helios_idp::mail::looks_like_address(e))
    else {
        return false;
    };
    let Some(target) = crate::smtp::target_for(&pages.runtime, realm, mail.server.as_ref()) else {
        tracing::warn!(realm = %realm.spec.name.as_str(), "idp: no SMTP configured for the account e-mail");
        return false;
    };
    let token = random_b64(32);
    let now = Utc::now();
    let ttl = if kind == KIND_RESET {
        realm.spec.account.reset_link_ttl_secs
    } else {
        realm.spec.account.verify_link_ttl_secs
    };
    let t = ActionToken {
        token_hash: sha256_b64(token.as_bytes()),
        realm_id: realm.id.clone(),
        user_id: user.id.clone(),
        kind: kind.to_string(),
        payload: serde_json::json!({"email": to}),
        created_at: now,
        expires_at: now + Duration::seconds(ttl as i64),
    };
    match pages.store().issue_action_token(t, MIN_INTERVAL_SECS).await {
        Ok(true) => {}
        Ok(false) => return false,
        Err(e) => {
            tracing::error!(error = %e, "idp: cannot store an e-mail link");
            return false;
        }
    }
    let page = if kind == KIND_RESET {
        "reset"
    } else {
        "verify-email"
    };
    let mut link = url::Url::parse(&format!("{}/{page}", realm.issuer())).expect("issuer is a URL");
    link.query_pairs_mut().append_pair("token", &token);
    if ix != ACCOUNT_IX {
        link.query_pairs_mut().append_pair("ix", ix);
    }
    let realm_name = realm.spec.display_name.clone();
    let minutes = (ttl / 60).max(1).to_string();
    let (subject, lines, label) = if kind == KIND_RESET {
        (
            i18n.t_arg("idp-mail-reset-subject", "realm", realm_name.clone()),
            vec![
                i18n.t_arg("idp-mail-reset-body", "realm", realm_name.clone()),
                i18n.t_arg("idp-mail-expires", "minutes", minutes),
            ],
            i18n.t("idp-mail-reset-link"),
        )
    } else {
        (
            i18n.t_arg("idp-mail-verify-subject", "realm", realm_name.clone()),
            vec![
                i18n.t_arg("idp-mail-verify-body", "realm", realm_name.clone()),
                i18n.t_arg("idp-mail-expires", "minutes", minutes),
            ],
            i18n.t("idp-mail-verify-link"),
        )
    };
    let email = helios_idp::mail::action_email(
        &to,
        &subject,
        &i18n.t_arg("idp-mail-greeting", "user", user.full_name()),
        &lines,
        &label,
        link.as_str(),
        &i18n.t("idp-mail-footer"),
    );
    let rt = pages.runtime.clone();
    let realm_n = realm.spec.name.as_str().to_string();
    let uid = user.id.clone();
    let action = if kind == KIND_RESET {
        account_action::RESET_REQUESTED
    } else {
        account_action::VERIFY_SENT
    };
    let ip = ip.to_string();
    tokio::spawn(async move {
        match mail.mailer.send(&target, email).await {
            Ok(()) => {
                rt.emit(IdpEvent::account(&realm_n, action, Some(&uid), "0").with_ip(Some(ip)))
            }
            Err(e) => {
                tracing::warn!(realm = %realm_n, error = %e, "idp: account e-mail not sent");
                rt.emit(
                    IdpEvent::account(&realm_n, account_action::MAIL_FAILED, Some(&uid), "4")
                        .with_ip(Some(ip))
                        .with_detail(e.chars().take(200).collect::<String>()),
                );
            }
        }
    });
    true
}

/// The sign-in stops until the address is verified: a link is sent (at
/// most one a minute) and the page says so.
pub(crate) async fn verification_required(
    pages: &Pages,
    realm: &Arc<RealmRuntime>,
    headers: &HeaderMap,
    ip: &str,
    i18n: I18n,
    user: &RealmUser,
) -> Response {
    let sent = issue_and_send(pages, realm, user, KIND_VERIFY, i18n, ACCOUNT_IX, ip).await;
    let c = Ctx {
        realm: realm.clone(),
        i18n,
        binding: String::new(),
        cookies: vec![],
        ix: ACCOUNT_IX.into(),
    };
    let addr = mask_email(user.email.as_deref().unwrap_or(""));
    let text = if sent {
        i18n.t_arg("idp-verify-sent", "email", addr)
    } else {
        i18n.t_arg("idp-verify-pending", "email", addr)
    };
    notice(
        &c,
        headers,
        i18n.t("idp-verify-title"),
        text,
        None,
        None,
        StatusCode::OK,
    )
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct LinkQuery {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    lang: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ForgotForm {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    who: String,
}

async fn forgot_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<LinkQuery>,
    headers: HeaderMap,
) -> Response {
    let c = match ctx(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !c.realm.spec.account.reset_password || pages.mail.is_none() {
        return not_enabled(&c, &headers);
    }
    let shell = c.shell(&headers);
    let nonce = shell.nonce.clone();
    let t = ForgotTemplate {
        action: format!("/idp/{realm}/forgot"),
        ix: c.ix.clone(),
        csrf: c.token(&pages, "forgot"),
        back_href: c.back_href(),
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&c.realm))
        .cookies(c.cookies.clone())
        .into_response()
}

async fn forgot_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<ForgotForm>,
) -> Response {
    let c = match ctx(&pages, &realm, &f.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !c.realm.spec.account.reset_password || pages.mail.is_none() {
        return not_enabled(&c, &headers);
    }
    if let Err(r) = check(&pages, &c, &headers, "forgot", &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let who = f.who.trim();
    if !who.is_empty() && who.len() <= 256 {
        let store = pages.store();
        let user = match store.find_user_by_username(&c.realm.id, who).await {
            Ok(Some(u)) => Some(u),
            _ if who.contains('@') => store
                .find_user_by_email(&c.realm.id, who)
                .await
                .ok()
                .flatten(),
            _ => None,
        };
        match user.filter(|u| !u.disabled) {
            Some(u) => {
                issue_and_send(&pages, &c.realm, &u, KIND_RESET, c.i18n, &c.ix, &ip).await;
            }
            None => pages.runtime.emit(
                IdpEvent::account(
                    c.realm.spec.name.as_str(),
                    account_action::RESET_REQUESTED,
                    None,
                    "4",
                )
                .with_ip(Some(ip))
                .with_detail("no such account"),
            ),
        }
    }
    notice(
        &c,
        &headers,
        c.i18n.t("idp-forgot-title"),
        c.i18n.t("idp-forgot-sent"),
        None,
        Some((c.back_href(), c.i18n.t("idp-back-to-login"))),
        StatusCode::OK,
    )
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ResetForm {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    new_password: String,
    #[serde(default)]
    confirm: String,
}

fn render_reset(
    pages: &Pages,
    c: &Ctx,
    headers: &HeaderMap,
    token: &str,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    let min = c.realm.spec.security.password_min_length.max(8);
    let shell = c.shell(headers);
    let nonce = shell.nonce.clone();
    let t = ResetTemplate {
        action: format!("/idp/{}/reset", c.realm.spec.name.as_str()),
        token: token.to_string(),
        ix: c.ix.clone(),
        csrf: c.token(pages, "reset"),
        rules: c.i18n.t_arg("idp-pw-rules", "min", min.to_string()),
        min_length: min,
        error,
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&c.realm))
        .status(status)
        .cookies(c.cookies.clone())
        .into_response()
}

fn valid_token_shape(t: &str) -> bool {
    t.len() == 43
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn reset_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<LinkQuery>,
    headers: HeaderMap,
) -> Response {
    let c = match ctx(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !c.realm.spec.account.reset_password {
        return not_enabled(&c, &headers);
    }
    if !valid_token_shape(&q.token) {
        return link_invalid(&c, &headers);
    }
    render_reset(&pages, &c, &headers, &q.token, None, StatusCode::OK)
}

fn link_invalid(c: &Ctx, headers: &HeaderMap) -> Response {
    notice(
        c,
        headers,
        c.i18n.t("idp-link-invalid-title"),
        c.i18n.t("idp-link-invalid"),
        None,
        None,
        StatusCode::BAD_REQUEST,
    )
}

async fn reset_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<ResetForm>,
) -> Response {
    let c = match ctx(&pages, &realm, &f.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !c.realm.spec.account.reset_password {
        return not_enabled(&c, &headers);
    }
    if let Err(r) = check(&pages, &c, &headers, "reset", &f.csrf) {
        return r;
    }
    if !valid_token_shape(&f.token) {
        return link_invalid(&c, &headers);
    }
    let again = |b: Banner| {
        render_reset(
            &pages,
            &c,
            &headers,
            &f.token,
            Some(b),
            StatusCode::BAD_REQUEST,
        )
    };
    if f.new_password != f.confirm {
        return again(Banner::danger(c.i18n.t("idp-pw-mismatch"), "idp-error"));
    }
    let min = c.realm.spec.security.password_min_length;
    if helios_idp::password::check_policy(min, "", &f.new_password).is_err() {
        return again(Banner::danger(
            c.i18n.t_arg("idp-pw-rules", "min", min.max(8).to_string()),
            "idp-error",
        ));
    }
    let store = pages.store();
    let hash = sha256_b64(f.token.as_bytes());
    let Some(tok) = store
        .take_action_token(&c.realm.id, &hash, KIND_RESET, Utc::now())
        .await
        .ok()
        .flatten()
    else {
        return link_invalid(&c, &headers);
    };
    let user = match store.get_user(&c.realm.id, &tok.user_id).await {
        Ok(Some(u)) if !u.disabled => u,
        _ => return link_invalid(&c, &headers),
    };
    if helios_idp::password::check_policy(min, &user.username, &f.new_password).is_err() {
        // Not the token's fault: give it back so the link still works.
        let _ = store.issue_action_token(tok, 0).await;
        return again(Banner::danger(
            c.i18n.t_arg("idp-pw-rules", "min", min.max(8).to_string()),
            "idp-error",
        ));
    }
    let pw = f.new_password.clone();
    let phc = match pages.hashing.clone().acquire_owned().await {
        Ok(_p) => tokio::task::spawn_blocking(move || helios_idp::password::hash(&pw))
            .await
            .ok(),
        Err(_) => None,
    };
    let Some(phc) = phc else {
        return again(Banner::danger(c.i18n.t("idp-error-generic"), "idp-error"));
    };
    if store
        .set_password_hash(&c.realm.id, &user.id, &phc, false)
        .await
        .is_err()
    {
        return again(Banner::danger(c.i18n.t("idp-error-generic"), "idp-error"));
    }
    // The link proved control of the address it was sent to.
    if !user.email_verified
        && tok.payload.get("email").and_then(|v| v.as_str()) == user.email.as_deref()
    {
        let mut u = user.clone();
        u.email_verified = true;
        let _ = store.put_user(&c.realm.id, u).await;
    }
    // Sign out everywhere (with back-channel logouts) and lift a lockout.
    let ended = helios_idp::admin::IdpAdmin::new(pages.runtime.clone())
        .logout_user(&c.realm.id, &user.id)
        .await
        .unwrap_or(0);
    if ended > 0 {
        crate::backchannel::notify();
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    pages
        .lockout
        .succeeded(&Attempt::new(
            &c.realm.id,
            Some(&user.id),
            &user.username,
            &ip,
        ))
        .await;
    pages.runtime.emit(
        IdpEvent::account(
            c.realm.spec.name.as_str(),
            account_action::PASSWORD_RESET,
            Some(&user.id),
            "0",
        )
        .with_ip(Some(ip))
        .with_detail(format!("{ended} session(s) ended")),
    );
    notice(
        &c,
        &headers,
        c.i18n.t("idp-reset-title"),
        c.i18n.t("idp-reset-done"),
        None,
        Some((c.back_href(), c.i18n.t("idp-sign-in-again"))),
        StatusCode::OK,
    )
}

async fn verify_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<LinkQuery>,
    headers: HeaderMap,
) -> Response {
    let c = match ctx(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !valid_token_shape(&q.token) {
        return link_invalid(&c, &headers);
    }
    let shell = c.shell(&headers);
    let nonce = shell.nonce.clone();
    let t = VerifyTemplate {
        action: format!("/idp/{realm}/verify-email"),
        token: q.token.clone(),
        ix: c.ix.clone(),
        csrf: c.token(&pages, "verify-email"),
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&c.realm))
        .cookies(c.cookies.clone())
        .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct VerifyForm {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    token: String,
}

async fn verify_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<VerifyForm>,
) -> Response {
    let c = match ctx(&pages, &realm, &f.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &c, &headers, "verify-email", &f.csrf) {
        return r;
    }
    if !valid_token_shape(&f.token) {
        return link_invalid(&c, &headers);
    }
    let store = pages.store();
    let Some(tok) = store
        .take_action_token(
            &c.realm.id,
            &sha256_b64(f.token.as_bytes()),
            KIND_VERIFY,
            Utc::now(),
        )
        .await
        .ok()
        .flatten()
    else {
        return link_invalid(&c, &headers);
    };
    let mut user = match store.get_user(&c.realm.id, &tok.user_id).await {
        Ok(Some(u)) => u,
        _ => return link_invalid(&c, &headers),
    };
    // The address must still be the one the link was sent to.
    if tok.payload.get("email").and_then(|v| v.as_str()) != user.email.as_deref() {
        return link_invalid(&c, &headers);
    }
    user.email_verified = true;
    if store.put_user(&c.realm.id, user.clone()).await.is_err() {
        return error_page(
            &headers,
            Some(&c.realm),
            c.i18n,
            StatusCode::SERVICE_UNAVAILABLE,
            c.i18n.t("idp-error-generic"),
        );
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    pages.runtime.emit(
        IdpEvent::account(
            c.realm.spec.name.as_str(),
            account_action::EMAIL_VERIFIED,
            Some(&user.id),
            "0",
        )
        .with_ip(Some(ip)),
    );
    notice(
        &c,
        &headers,
        c.i18n.t("idp-verify-title"),
        c.i18n.t("idp-verify-done"),
        None,
        Some((c.back_href(), c.i18n.t("idp-sign-in-again"))),
        StatusCode::OK,
    )
}

/// `POST /account/verify-email`: the signed-in user asks for a link.
pub(crate) async fn send_verification_for(
    pages: &Pages,
    realm: &RealmRuntime,
    user: &RealmUser,
    i18n: I18n,
    ip: &str,
) -> bool {
    issue_and_send(pages, realm, user, KIND_VERIFY, i18n, ACCOUNT_IX, ip).await
}

// ----------------------------------------------------------- registration

#[derive(Debug, Deserialize, Default)]
pub(crate) struct RegisterForm {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    given_name: String,
    #[serde(default)]
    family_name: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    confirm: String,
}

fn render_register(
    pages: &Pages,
    c: &Ctx,
    headers: &HeaderMap,
    f: &RegisterForm,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    let min = c.realm.spec.security.password_min_length.max(8);
    let shell = c.shell(headers);
    let nonce = shell.nonce.clone();
    let t = RegisterTemplate {
        lede: c.i18n.t_arg(
            "idp-register-lede",
            "realm",
            c.realm.spec.display_name.clone(),
        ),
        action: format!("/idp/{}/signup", c.realm.spec.name.as_str()),
        ix: c.ix.clone(),
        csrf: c.token(pages, "register"),
        username: f.username.trim().to_string(),
        email: f.email.trim().to_string(),
        given_name: f.given_name.trim().to_string(),
        family_name: f.family_name.trim().to_string(),
        rules: c.i18n.t_arg("idp-pw-rules", "min", min.to_string()),
        min_length: min,
        error,
        back_href: c.back_href(),
        shell,
    };
    let mut p = Page::new(t.render().unwrap_or_default(), nonce, Some(&c.realm))
        .status(status)
        .cookies(c.cookies.clone());
    if c.ix != ACCOUNT_IX {
        p = p.form_target(None);
    }
    p.into_response()
}

async fn register_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<LinkQuery>,
    headers: HeaderMap,
) -> Response {
    let c = match ctx(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !c.realm.spec.account.registration {
        return not_enabled(&c, &headers);
    }
    render_register(
        &pages,
        &c,
        &headers,
        &RegisterForm::default(),
        None,
        StatusCode::OK,
    )
}

async fn register_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<RegisterForm>,
) -> Response {
    let c = match ctx(&pages, &realm, &f.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let acc = c.realm.spec.account.clone();
    if !acc.registration {
        return not_enabled(&c, &headers);
    }
    if let Err(r) = check(&pages, &c, &headers, "register", &f.csrf) {
        return r;
    }
    let bad = |key: &str| {
        render_register(
            &pages,
            &c,
            &headers,
            &f,
            Some(Banner::danger(c.i18n.t(key), "idp-error")),
            StatusCode::BAD_REQUEST,
        )
    };
    let username = f.username.trim();
    let email = f.email.trim();
    if username.is_empty()
        || username.len() > 128
        || username.contains('@') && username != email
        || username
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return bad("idp-register-bad-username");
    }
    if !helios_idp::mail::looks_like_address(email) {
        return bad("idp-register-bad-email");
    }
    if f.password != f.confirm {
        return bad("idp-pw-mismatch");
    }
    if helios_idp::password::check_policy(
        c.realm.spec.security.password_min_length,
        username,
        &f.password,
    )
    .is_err()
    {
        return render_register(
            &pages,
            &c,
            &headers,
            &f,
            Some(Banner::danger(
                c.i18n.t_arg(
                    "idp-pw-rules",
                    "min",
                    c.realm.spec.security.password_min_length.max(8).to_string(),
                ),
                "idp-error",
            )),
            StatusCode::BAD_REQUEST,
        );
    }
    let store = pages.store();
    // Same answer for a taken name or address (no enumeration beyond what
    // a registration form must say).
    let taken = store
        .find_user_by_username(&c.realm.id, username)
        .await
        .ok()
        .flatten()
        .is_some()
        || store
            .find_user_by_email(&c.realm.id, email)
            .await
            .ok()
            .flatten()
            .is_some()
        || store
            .find_user_by_username(&c.realm.id, email)
            .await
            .ok()
            .flatten()
            .is_some();
    if taken {
        return bad("idp-register-taken");
    }
    let opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.chars().take(100).collect::<String>())
    };
    let user = RealmUser {
        id: String::new(),
        username: username.to_string(),
        kind: acc.registration_kind,
        display_name: None,
        email: Some(email.to_string()),
        email_verified: false,
        links: vec![],
        external_subject: None,
        disabled: false,
        given_name: opt(&f.given_name),
        family_name: opt(&f.family_name),
        authz: helios_idp::user::UserAuthz {
            realm_roles: acc.default_roles.clone(),
            groups: acc.default_groups.clone(),
            ..Default::default()
        },
    };
    let admin = helios_idp::admin::IdpAdmin::new(pages.runtime.clone());
    let user = match admin
        .create_user(&c.realm.id, user, Some(&f.password), false)
        .await
    {
        Ok(u) => u,
        Err(helios_idp::IdpError::Conflict(_)) => return bad("idp-register-taken"),
        Err(e) => {
            tracing::warn!(error = %e, "idp: registration failed");
            return bad("idp-error-generic");
        }
    };
    let ip = client_ip(&pages.config, &headers, peer.0);
    pages.runtime.emit(
        IdpEvent::account(
            c.realm.spec.name.as_str(),
            account_action::REGISTERED,
            Some(&user.id),
            "0",
        )
        .with_ip(Some(ip.clone())),
    );
    let then = if c.ix == ACCOUNT_IX {
        Then::Account(c.realm.clone())
    } else {
        match load_step(&pages, &realm, &c.ix, None, &headers).await {
            Ok(step) => Then::Interaction(step),
            Err(_) => Then::Account(c.realm.clone()),
        }
    };
    let mut r =
        crate::mfa_pages::after_password(&pages, &c.realm, &headers, &ip, c.i18n, then, user).await;
    for ck in &c.cookies {
        if let Ok(v) = axum::http::HeaderValue::from_str(ck) {
            r.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
    }
    r
}

pub(crate) fn routes() -> Router<Pages> {
    Router::new()
        .route("/idp/{realm}/forgot", get(forgot_page).post(forgot_submit))
        .route("/idp/{realm}/reset", get(reset_page).post(reset_submit))
        .route(
            "/idp/{realm}/verify-email",
            get(verify_page).post(verify_submit),
        )
        .route(
            "/idp/{realm}/signup",
            get(register_page).post(register_submit),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masking_and_token_shape() {
        assert_eq!(mask_email("alice@example.org"), "a***@example.org");
        assert_eq!(mask_email("x"), "***");
        assert!(valid_token_shape(&random_b64(32)));
        assert!(!valid_token_shape("short"));
        assert!(!valid_token_shape(&"a".repeat(42).replace('a', "+")));
    }
}
