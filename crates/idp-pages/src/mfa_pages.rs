//! Second-factor steps of a sign-in (P1.1): the TOTP / recovery-code
//! challenge, enrolment during sign-in, and step-up of an existing session.
//!
//! After the password is right, [`after_password`] decides what follows:
//!
//! 1. e-mail verification required and the address unverified: a link is
//!    sent, no session;
//! 2. MFA available in the realm (`security.mfa` not off and a method
//!    enabled) and the user has a factor: the challenge (`/mfa`);
//! 3. no factor but MFA required (realm `required`, client `requireMfa`, or
//!    the app asked `acr_values=2`): enrolment (`/mfa/setup`);
//! 4. otherwise the session starts (`acr` 1, `amr` `["pwd"]`).
//!
//! Between the password and the second factor nothing is stored: a short
//! cookie (`hmidp-mfa`, 10 minutes, HttpOnly) carries the user id, the mode
//! (fresh sign-in or step-up of the current session) and an HMAC bound to
//! the browser's CSRF binding, the realm and the interaction. Failed codes
//! count towards the account lockout like failed passwords. TOTP codes are
//! single-use (the accepted time step is stored and must increase).

// Handlers short-circuit with a finished `Response` as the error value.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use chrono::Utc;
use helios_endpoints::SealedSecret;
use helios_idp::error::OAuthErrorCode;
use helios_idp::events::{IdpEvent, account_action};
use helios_idp::interaction::Prompt;
use helios_idp::mfa;
use helios_idp::realm::MfaPolicy;
use helios_idp::runtime::RealmRuntime;
use helios_idp::store::{Credential, SsoSession};
use helios_idp::user::RealmUser;
use serde::Deserialize;

use crate::i18n::I18n;
use crate::lockout::Attempt;
use crate::pages::{
    ACCOUNT_IX, Banner, Page, Pages, Peer, Shell, Step, binding_of, client_ip, continue_signed_in,
    cookie_name, current_session, deny, error_page, load_step, read_cookie, realm_or_404, redirect,
    save_progress, set_cookie, signed_in_progress, start_session_with,
};

const MFA_COOKIE: &str = "hmidp-mfa";
const MFA_TTL_SECS: i64 = 600;

/// Where a sign-in continues once it has a session.
pub(crate) enum Then {
    /// An authorization in progress.
    Interaction(Step),
    /// The account console.
    Account(Arc<RealmRuntime>),
}

impl Then {
    fn ix(&self) -> &str {
        match self {
            Then::Interaction(s) => &s.ix,
            Then::Account(_) => ACCOUNT_IX,
        }
    }
    fn client_id(&self) -> Option<&str> {
        match self {
            Then::Interaction(s) => Some(&s.pending.client_id),
            Then::Account(_) => None,
        }
    }
    fn form_target(&self) -> Option<&str> {
        match self {
            Then::Interaction(s) => Some(&s.pending.redirect_uri),
            Then::Account(_) => None,
        }
    }
}

/// Mode of the pending second factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The password was just verified: a new session starts.
    Fresh,
    /// The browser's session is upgraded.
    StepUp,
}

impl Mode {
    fn code(self) -> &'static str {
        match self {
            Mode::Fresh => "f",
            Mode::StepUp => "s",
        }
    }
}

fn mac_input(realm_id: &str, user_id: &str, exp: i64, mode: Mode, ix: &str) -> String {
    format!("{realm_id}|{user_id}|{exp}|{}|{ix}", mode.code())
}

fn mfa_cookie(
    pages: &Pages,
    binding: &str,
    realm_id: &str,
    user_id: &str,
    mode: Mode,
    ix: &str,
) -> String {
    let exp = Utc::now().timestamp() + MFA_TTL_SECS;
    let mac = pages.csrf.token(
        binding,
        "mfa-pending",
        &mac_input(realm_id, user_id, exp, mode, ix),
    );
    let uid = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(user_id.as_bytes());
    set_cookie(
        &pages.config,
        &cookie_name(&pages.config, MFA_COOKIE),
        &format!("{uid}.{exp}.{}.{mac}", mode.code()),
        "Strict",
        Some(MFA_TTL_SECS),
    )
}

fn clear_mfa_cookie(pages: &Pages) -> String {
    set_cookie(
        &pages.config,
        &cookie_name(&pages.config, MFA_COOKIE),
        "",
        "Strict",
        Some(0),
    )
}

/// The pending second factor of this browser: (user id, mode).
fn read_pending(
    pages: &Pages,
    headers: &HeaderMap,
    realm_id: &str,
    ix: &str,
) -> Option<(String, Mode)> {
    let (binding, new) = binding_of(pages, headers);
    if new {
        return None;
    }
    let v = read_cookie(headers, &cookie_name(&pages.config, MFA_COOKIE))?;
    let mut parts = v.splitn(4, '.');
    let uid = parts.next()?;
    let exp: i64 = parts.next()?.parse().ok()?;
    let mode = match parts.next()? {
        "f" => Mode::Fresh,
        "s" => Mode::StepUp,
        _ => return None,
    };
    let mac = parts.next()?;
    if exp < Utc::now().timestamp() {
        return None;
    }
    let user_id = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(uid)
            .ok()?,
    )
    .ok()?;
    pages
        .csrf
        .verify(
            &binding,
            "mfa-pending",
            &mac_input(realm_id, &user_id, exp, mode, ix),
            mac,
        )
        .then_some((user_id, mode))
}

/// Active (enrolled, not pending) second factors of a user.
pub(crate) async fn active_factors(
    pages: &Pages,
    realm: &RealmRuntime,
    user_id: &str,
) -> Vec<Credential> {
    let s = &realm.spec.security;
    pages
        .store()
        .list_credentials(&realm.id, user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|c| {
            (c.kind == mfa::KIND_TOTP && s.otp.enabled
                || c.kind == mfa::KIND_WEBAUTHN && s.webauthn.enabled)
                && !c
                    .meta
                    .get("pending")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
        })
        .collect()
}

/// Whether MFA is (a) required by policy, (b) requested by the app.
async fn mfa_wanted(
    pages: &Pages,
    realm: &RealmRuntime,
    then_client: Option<&str>,
    acr_values: &[String],
) -> (bool, bool) {
    let client_requires = match then_client {
        Some(cid) => pages
            .store()
            .get_client(&realm.id, cid)
            .await
            .ok()
            .flatten()
            .is_some_and(|c| c.require_mfa),
        None => false,
    };
    let required = realm.spec.security.mfa == MfaPolicy::Required || client_requires;
    let requested = mfa::requested_level(acr_values).is_some();
    (required, requested)
}

/// What follows a verified password (see the module docs).
pub(crate) async fn after_password(
    pages: &Pages,
    realm: &Arc<RealmRuntime>,
    headers: &HeaderMap,
    ip: &str,
    i18n: I18n,
    then: Then,
    user: RealmUser,
) -> Response {
    let acc = &realm.spec.account;
    if acc.verify_email
        && !user.email_verified
        && user.email.as_deref().is_some_and(|e| !e.trim().is_empty())
    {
        return crate::email_flows::verification_required(pages, realm, headers, ip, i18n, &user)
            .await;
    }
    if realm.spec.security.mfa_available() {
        let acr_values = match &then {
            Then::Interaction(s) => s.pending.acr_values.clone(),
            Then::Account(_) => vec![],
        };
        let (required, requested) = mfa_wanted(pages, realm, then.client_id(), &acr_values).await;
        let has = !active_factors(pages, realm, &user.id).await.is_empty();
        if has || required || requested {
            let (binding, _) = binding_of(pages, headers);
            let cookie = mfa_cookie(pages, &binding, &realm.id, &user.id, Mode::Fresh, then.ix());
            let page = if has { "mfa" } else { "mfa/setup" };
            return redirect(
                &format!("/idp/{}/{page}?ix={}", realm.spec.name.as_str(), then.ix()),
                vec![cookie],
            );
        }
    }
    match start_session_with(
        pages,
        realm,
        headers,
        ip,
        &user,
        then.client_id(),
        i18n,
        vec!["pwd".into()],
        mfa::ACR_PASSWORD,
    )
    .await
    {
        Ok((session, cookie)) => {
            continue_signed_in(pages, headers, then, user, session, vec![cookie]).await
        }
        Err(b) => error_page(
            headers,
            Some(realm),
            i18n,
            StatusCode::SERVICE_UNAVAILABLE,
            b.text,
        ),
    }
}

/// Step-up of an existing session (SSO reuse) when the request needs a
/// second factor the session does not have. `None` = proceed as is.
pub(crate) async fn step_up(
    pages: &Pages,
    step: &Step,
    headers: &HeaderMap,
    session: &SsoSession,
) -> Option<Response> {
    let realm = &step.realm;
    if !realm.spec.security.mfa_available() || session.acr.as_deref() == Some(mfa::ACR_MFA) {
        return None;
    }
    let (required, requested) = mfa_wanted(
        pages,
        realm,
        Some(&step.pending.client_id),
        &step.pending.acr_values,
    )
    .await;
    let has = !active_factors(pages, realm, &session.user_id)
        .await
        .is_empty();
    // A factor the user enrolled is asked at every sign-in; a session
    // started without it (before enrolment) is stepped up too.
    if !(required || requested || has) {
        return None;
    }
    if step.pending.has_prompt(Prompt::None) {
        if required {
            return Some(
                deny(
                    pages,
                    step,
                    headers,
                    OAuthErrorCode::InteractionRequired,
                    "a second factor is required",
                )
                .await,
            );
        }
        // acr_values is a voluntary claim: issue what the session has.
        return None;
    }
    let (binding, new) = binding_of(pages, headers);
    let mut cookies = step.cookies(pages);
    if new {
        // `step.cookies` sets the new binding; the MAC uses that value.
        cookies.retain(|c| !c.is_empty());
    }
    let binding = if new { step.binding.clone() } else { binding };
    cookies.push(mfa_cookie(
        pages,
        &binding,
        &realm.id,
        &session.user_id,
        Mode::StepUp,
        &step.ix,
    ));
    Some(redirect(
        &step.path(if has { "mfa" } else { "mfa/setup" }),
        cookies,
    ))
}

// ----------------------------------------------------------------- pages

#[derive(Template)]
#[template(path = "idp/mfa.html")]
struct MfaTemplate {
    shell: Shell,
    lede: String,
    action: String,
    ix: String,
    csrf: String,
    digits: u32,
    error: Option<Banner>,
    /// Request options of the user's security keys (JSON), if any.
    webauthn: Option<String>,
}

#[derive(Template)]
#[template(path = "idp/mfa_setup.html")]
struct MfaSetupTemplate {
    shell: Shell,
    lede: String,
    action: String,
    ix: String,
    csrf: String,
    qr: String,
    secret: String,
    uri: String,
    digits: u32,
    error: Option<Banner>,
    cancel_href: Option<String>,
}

#[derive(Template)]
#[template(path = "idp/mfa_codes.html")]
struct MfaCodesTemplate {
    shell: Shell,
    lede: String,
    codes: Vec<String>,
    next: String,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct MfaQuery {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    lang: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct MfaForm {
    #[serde(default)]
    ix: String,
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    code: String,
}

/// The loaded state of an MFA step.
struct Ctx {
    realm: Arc<RealmRuntime>,
    then: Then,
    i18n: I18n,
    user: RealmUser,
    mode: Mode,
    binding: String,
}

async fn load(
    pages: &Pages,
    realm_name: &str,
    ix: &str,
    lang: Option<&str>,
    headers: &HeaderMap,
) -> Result<Ctx, Response> {
    let (then, realm, i18n) = if ix == ACCOUNT_IX {
        let (i18n, _) = I18n::negotiate(lang, headers, &[]);
        let Some(realm) = realm_or_404(pages, realm_name) else {
            return Err(error_page(
                headers,
                None,
                i18n,
                StatusCode::NOT_FOUND,
                i18n.t("idp-error-realm"),
            ));
        };
        (Then::Account(realm.clone()), realm, i18n)
    } else {
        let step = load_step(pages, realm_name, ix, lang, headers).await?;
        let realm = step.realm.clone();
        let i18n = step.i18n;
        (Then::Interaction(step), realm, i18n)
    };
    let expired = || {
        error_page(
            headers,
            Some(&realm),
            i18n,
            StatusCode::BAD_REQUEST,
            i18n.t("idp-mfa-expired"),
        )
    };
    let Some((user_id, mode)) = read_pending(pages, headers, &realm.id, then.ix()) else {
        return Err(expired());
    };
    let user = match pages.store().get_user(&realm.id, &user_id).await {
        Ok(Some(u)) if !u.disabled => u,
        _ => return Err(expired()),
    };
    if !realm.spec.security.mfa_available() {
        return Err(expired());
    }
    let (binding, _) = binding_of(pages, headers);
    Ok(Ctx {
        realm,
        then,
        i18n,
        user,
        mode,
        binding,
    })
}

fn check_csrf(
    pages: &Pages,
    ctx: &Ctx,
    headers: &HeaderMap,
    purpose: &str,
    token: &str,
) -> Result<(), Response> {
    if crate::csrf::same_origin(headers, &pages.config.public_origin)
        && pages
            .csrf
            .verify(&ctx.binding, purpose, ctx.then.ix(), token)
    {
        Ok(())
    } else {
        Err(error_page(
            headers,
            Some(&ctx.realm),
            ctx.i18n,
            StatusCode::FORBIDDEN,
            ctx.i18n.t("idp-csrf"),
        ))
    }
}

fn lang_suffix(ctx: &Ctx) -> String {
    format!("&ix={}", ctx.then.ix())
}

async fn render_challenge(
    pages: &Pages,
    ctx: &Ctx,
    headers: &HeaderMap,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    let shell = Shell::new(
        ctx.i18n,
        headers,
        &ctx.realm.spec.display_name,
        &lang_suffix(ctx),
    );
    let nonce = shell.nonce.clone();
    let s = &ctx.realm.spec.security;
    let has_totp = s.otp.enabled
        && active_factors(pages, &ctx.realm, &ctx.user.id)
            .await
            .iter()
            .any(|c| c.kind == mfa::KIND_TOTP);
    let mut cookies = vec![];
    let webauthn = if s.webauthn.enabled {
        let ids: Vec<String> = crate::webauthn_pages::keys_of(pages, &ctx.realm, &ctx.user.id)
            .await
            .into_iter()
            .map(|(_, id, _, _)| id)
            .collect();
        if ids.is_empty() {
            None
        } else {
            let (ch, cookie) = crate::webauthn_pages::new_challenge(
                pages,
                &ctx.binding,
                &ctx.realm.id,
                "mfa",
                ctx.then.ix(),
            );
            cookies.push(cookie);
            Some(crate::webauthn_pages::request_json(
                pages, &ctx.realm, &ch, &ids,
            ))
        }
    } else {
        None
    };
    let t = MfaTemplate {
        lede: ctx.i18n.t(if webauthn.is_some() && !has_totp {
            "idp-mfa-lede-key"
        } else {
            "idp-mfa-lede"
        }),
        action: format!("/idp/{}/mfa", ctx.realm.spec.name.as_str()),
        ix: ctx.then.ix().to_string(),
        csrf: pages.csrf.token(&ctx.binding, "mfa", ctx.then.ix()),
        digits: s.otp.digits,
        error,
        webauthn,
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&ctx.realm))
        .form_target(ctx.then.form_target())
        .status(status)
        .cookies(cookies)
        .into_response()
}

pub(crate) async fn challenge_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<MfaQuery>,
    headers: HeaderMap,
) -> Response {
    match load(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(ctx) => render_challenge(&pages, &ctx, &headers, None, StatusCode::OK).await,
        Err(r) => r,
    }
}

fn open_seed(pages: &Pages, realm_id: &str, c: &Credential) -> Option<Vec<u8>> {
    let ring = pages.runtime.key_ring()?;
    let sealed = SealedSecret::from_envelope(c.secret.clone()).ok()?;
    let plain = ring.open(&sealed, &mfa::totp_aad(realm_id, &c.id)).ok()?;
    Some(plain.expose().to_vec())
}

/// Checks a TOTP or recovery code against the user's factors; `Some(method
/// detail)` when accepted (a TOTP step or recovery code is used up).
async fn verify_code(
    pages: &Pages,
    realm: &RealmRuntime,
    user: &RealmUser,
    code: &str,
) -> Option<&'static str> {
    let code = code.trim();
    if code.is_empty() || code.len() > 64 {
        return None;
    }
    let store = pages.store();
    if mfa::looks_like_recovery(code) {
        return store
            .consume_credential(
                &realm.id,
                &user.id,
                mfa::KIND_RECOVERY,
                &mfa::recovery_digest(code),
            )
            .await
            .ok()
            .filter(|ok| *ok)
            .map(|_| "recovery-code");
    }
    let settings = &realm.spec.security.otp;
    let now = Utc::now();
    for c in active_factors(pages, realm, &user.id).await {
        if c.kind != mfa::KIND_TOTP {
            continue;
        }
        let Some(seed) = open_seed(pages, &realm.id, &c) else {
            tracing::error!(realm = %realm.spec.name.as_str(), "idp: a TOTP seed cannot be opened (HFS_SECRET_KEYS?)");
            continue;
        };
        let last = c.meta.get("lastStep").and_then(|v| v.as_i64());
        if let Some(step) = mfa::verify_totp(&seed, code, now.timestamp(), settings, last)
            && store
                .advance_credential_step(&realm.id, &c.id, step, now)
                .await
                .unwrap_or(false)
        {
            return Some("totp");
        }
    }
    None
}

/// Finishes the second factor: new or upgraded session, then onwards.
async fn complete(
    pages: &Pages,
    ctx: Ctx,
    headers: &HeaderMap,
    ip: &str,
    method: &str,
    show_codes: Option<Vec<String>>,
) -> Response {
    let amr = mfa::amr_with(if method == "webauthn" { "hwk" } else { "otp" });
    let mut cookies = vec![clear_mfa_cookie(pages)];
    let session = match ctx.mode {
        Mode::Fresh => match start_session_with(
            pages,
            &ctx.realm,
            headers,
            ip,
            &ctx.user,
            ctx.then.client_id(),
            ctx.i18n,
            amr,
            mfa::ACR_MFA,
        )
        .await
        {
            Ok((s, c)) => {
                cookies.push(c);
                s
            }
            Err(b) => {
                return error_page(
                    headers,
                    Some(&ctx.realm),
                    ctx.i18n,
                    StatusCode::SERVICE_UNAVAILABLE,
                    b.text,
                );
            }
        },
        Mode::StepUp => {
            let Some(mut s) = current_session(pages, &ctx.realm, headers)
                .await
                .filter(|s| s.user_id == ctx.user.id)
            else {
                return error_page(
                    headers,
                    Some(&ctx.realm),
                    ctx.i18n,
                    StatusCode::BAD_REQUEST,
                    ctx.i18n.t("idp-mfa-expired"),
                );
            };
            s.amr = amr;
            s.acr = Some(mfa::ACR_MFA.into());
            s.auth_time = Utc::now();
            if pages.store().put_session(s.clone()).await.is_err() {
                return error_page(
                    headers,
                    Some(&ctx.realm),
                    ctx.i18n,
                    StatusCode::SERVICE_UNAVAILABLE,
                    ctx.i18n.t("idp-error-generic"),
                );
            }
            s
        }
    };
    let Some(codes) = show_codes else {
        return continue_signed_in(pages, headers, ctx.then, ctx.user, session, cookies).await;
    };
    // Enrolment: show the recovery codes once, then continue.
    let next = match &ctx.then {
        Then::Interaction(step) => {
            if save_progress(pages, step, signed_in_progress(&ctx.user, &session))
                .await
                .is_err()
            {
                return error_page(
                    headers,
                    Some(&ctx.realm),
                    ctx.i18n,
                    StatusCode::BAD_REQUEST,
                    ctx.i18n.t("idp-error-expired"),
                );
            }
            step.path("mfa/continue")
        }
        Then::Account(r) => format!("/idp/{}/account", r.spec.name.as_str()),
    };
    let shell = Shell::new(ctx.i18n, headers, &ctx.realm.spec.display_name, "");
    let nonce = shell.nonce.clone();
    let t = MfaCodesTemplate {
        lede: ctx.i18n.t("idp-mfa-codes-lede"),
        codes,
        next,
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&ctx.realm))
        .cookies(cookies)
        .into_response()
}

pub(crate) async fn challenge_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(form): Form<MfaForm>,
) -> Response {
    let ctx = match load(&pages, &realm, &form.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&pages, &ctx, &headers, "mfa", &form.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let attempt = Attempt::new(&ctx.realm.id, Some(&ctx.user.id), &ctx.user.username, &ip);
    let realm_name = ctx.realm.spec.name.as_str().to_string();
    let locked = |until: i64, ctx: &Ctx| {
        let minutes = ((until - Utc::now().timestamp()).max(60) + 59) / 60;
        Banner::danger(
            ctx.i18n.t_arg("idp-locked", "minutes", minutes.to_string()),
            "idp-locked",
        )
    };
    if let Some(until) = pages.lockout.locked_until(&attempt).await {
        let b = locked(until, &ctx);
        return render_challenge(&pages, &ctx, &headers, Some(b), StatusCode::UNAUTHORIZED).await;
    }
    match verify_code(&pages, &ctx.realm, &ctx.user, &form.code).await {
        Some(method) => {
            pages.lockout.succeeded(&attempt).await;
            pages.runtime.emit(
                IdpEvent::account(
                    &realm_name,
                    account_action::MFA_VERIFIED,
                    Some(&ctx.user.id),
                    "0",
                )
                .with_ip(Some(ip.clone()))
                .with_client(ctx.then.client_id().map(String::from))
                .with_detail(method),
            );
            if method == "recovery-code" {
                pages.runtime.emit(
                    IdpEvent::account(
                        &realm_name,
                        account_action::RECOVERY_CODE_USED,
                        Some(&ctx.user.id),
                        "0",
                    )
                    .with_ip(Some(ip.clone())),
                );
            }
            complete(&pages, ctx, &headers, &ip, method, None).await
        }
        None => {
            pages.runtime.emit(
                IdpEvent::account(
                    &realm_name,
                    account_action::MFA_FAILED,
                    Some(&ctx.user.id),
                    "4",
                )
                .with_ip(Some(ip.clone()))
                .with_client(ctx.then.client_id().map(String::from)),
            );
            let b = match pages
                .lockout
                .failed(&attempt, &ctx.realm.spec.security)
                .await
            {
                Some(until) => {
                    pages.runtime.emit(IdpEvent::LockedOut {
                        realm: realm_name.clone(),
                        username: Some(ctx.user.username.clone()),
                        until_unix: until,
                        ip: Some(ip.clone()),
                    });
                    locked(until, &ctx)
                }
                None => Banner::danger(ctx.i18n.t("idp-mfa-bad-code"), "idp-error"),
            };
            render_challenge(&pages, &ctx, &headers, Some(b), StatusCode::UNAUTHORIZED).await
        }
    }
}

// ------------------------------------------------------------ enrolment

/// A new, pending TOTP credential (replacing earlier pending ones).
/// Returns (credential id, seed).
pub(crate) async fn begin_totp(
    pages: &Pages,
    realm: &RealmRuntime,
    user_id: &str,
) -> Result<(String, Vec<u8>), &'static str> {
    let ring = pages.runtime.key_ring().ok_or("no key ring")?;
    let store = pages.store();
    for c in store
        .list_credentials(&realm.id, user_id)
        .await
        .map_err(|_| "store")?
    {
        if c.kind == mfa::KIND_TOTP && c.meta.get("pending").and_then(|v| v.as_bool()) == Some(true)
        {
            let _ = store
                .delete_credentials(&realm.id, user_id, None, Some(&c.id))
                .await;
        }
    }
    let id = format!("cred_{}", helios_idp::util::random_b64(12));
    let seed = mfa::new_totp_secret();
    let sealed = ring.seal(&seed, &mfa::totp_aad(&realm.id, &id));
    store
        .put_credential(
            &realm.id,
            Credential {
                id: id.clone(),
                user_id: user_id.to_string(),
                kind: mfa::KIND_TOTP.into(),
                secret: sealed.envelope().to_string(),
                meta: serde_json::json!({"pending": true, "label": "Authenticator app"}),
                created_at: Utc::now(),
                last_used_at: None,
            },
        )
        .await
        .map_err(|_| "store")?;
    Ok((id, seed))
}

/// Verifies the first code of the pending TOTP credential and activates
/// it; issues new recovery codes. `Some(codes)` on success.
pub(crate) async fn finish_totp(
    pages: &Pages,
    realm: &RealmRuntime,
    user_id: &str,
    code: &str,
) -> Option<Vec<String>> {
    let store = pages.store();
    let pending = store
        .list_credentials(&realm.id, user_id)
        .await
        .ok()?
        .into_iter()
        .rev()
        .find(|c| {
            c.kind == mfa::KIND_TOTP
                && c.meta.get("pending").and_then(|v| v.as_bool()) == Some(true)
        })?;
    let seed = open_seed(pages, &realm.id, &pending)?;
    let now = Utc::now();
    let step = mfa::verify_totp(&seed, code, now.timestamp(), &realm.spec.security.otp, None)?;
    store
        .update_credential_meta(
            &realm.id,
            &pending.id,
            serde_json::json!({"label": "Authenticator app", "lastStep": step}),
            now,
        )
        .await
        .ok()?;
    Some(new_recovery_codes(pages, realm, user_id).await)
}

/// Replaces the user's recovery codes; returns the new plaintext codes.
pub(crate) async fn new_recovery_codes(
    pages: &Pages,
    realm: &RealmRuntime,
    user_id: &str,
) -> Vec<String> {
    let store = pages.store();
    let _ = store
        .delete_credentials(&realm.id, user_id, Some(mfa::KIND_RECOVERY), None)
        .await;
    let codes = mfa::new_recovery_codes();
    let now = Utc::now();
    for c in &codes {
        let _ = store
            .put_credential(
                &realm.id,
                Credential {
                    id: format!("cred_{}", helios_idp::util::random_b64(12)),
                    user_id: user_id.to_string(),
                    kind: mfa::KIND_RECOVERY.into(),
                    secret: mfa::recovery_digest(c),
                    meta: serde_json::json!({}),
                    created_at: now,
                    last_used_at: None,
                },
            )
            .await;
    }
    codes
}

/// Enrolment page data: QR SVG, grouped secret, otpauth URI.
pub(crate) fn totp_display(
    realm: &RealmRuntime,
    user: &RealmUser,
    seed: &[u8],
) -> (String, String, String) {
    let issuer = realm.spec.display_name.clone();
    let account = user.email.clone().unwrap_or_else(|| user.username.clone());
    let uri = mfa::otpauth_uri(&issuer, &account, seed, &realm.spec.security.otp);
    let qr = mfa::qr_svg(&uri).unwrap_or_default();
    let b32 = mfa::base32_encode(seed);
    let grouped = b32
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    (qr, grouped, uri)
}

async fn render_setup(
    pages: &Pages,
    ctx: &Ctx,
    headers: &HeaderMap,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    if !ctx.realm.spec.security.otp.enabled && ctx.realm.spec.security.webauthn.enabled {
        return render_webauthn_setup(pages, ctx, headers, error, status).await;
    }
    if !ctx.realm.spec.security.otp.enabled {
        return error_page(
            headers,
            Some(&ctx.realm),
            ctx.i18n,
            StatusCode::BAD_REQUEST,
            ctx.i18n.t("idp-mfa-unavailable"),
        );
    }
    let (_, seed) = match begin_totp(pages, &ctx.realm, &ctx.user.id).await {
        Ok(x) => x,
        Err(e) => {
            tracing::error!(error = e, "idp: cannot start TOTP enrolment");
            return error_page(
                headers,
                Some(&ctx.realm),
                ctx.i18n,
                StatusCode::SERVICE_UNAVAILABLE,
                ctx.i18n.t("idp-error-generic"),
            );
        }
    };
    let (qr, secret, uri) = totp_display(&ctx.realm, &ctx.user, &seed);
    let shell = Shell::new(
        ctx.i18n,
        headers,
        &ctx.realm.spec.display_name,
        &lang_suffix(ctx),
    );
    let nonce = shell.nonce.clone();
    let t = MfaSetupTemplate {
        lede: ctx.i18n.t("idp-mfa-setup-lede"),
        action: format!("/idp/{}/mfa/setup", ctx.realm.spec.name.as_str()),
        ix: ctx.then.ix().to_string(),
        csrf: pages.csrf.token(&ctx.binding, "mfa-setup", ctx.then.ix()),
        qr,
        secret,
        uri,
        digits: ctx.realm.spec.security.otp.digits,
        error,
        cancel_href: None,
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&ctx.realm))
        .form_target(ctx.then.form_target())
        .status(status)
        .into_response()
}

pub(crate) async fn setup_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<MfaQuery>,
    headers: HeaderMap,
) -> Response {
    match load(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(ctx) => render_setup(&pages, &ctx, &headers, None, StatusCode::OK).await,
        Err(r) => r,
    }
}

pub(crate) async fn setup_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(form): Form<MfaForm>,
) -> Response {
    let ctx = match load(&pages, &realm, &form.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&pages, &ctx, &headers, "mfa-setup", &form.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    match finish_totp(&pages, &ctx.realm, &ctx.user.id, &form.code).await {
        Some(codes) => {
            pages.runtime.emit(
                IdpEvent::account(
                    ctx.realm.spec.name.as_str(),
                    account_action::MFA_ENROLLED,
                    Some(&ctx.user.id),
                    "0",
                )
                .with_ip(Some(ip.clone()))
                .with_detail("totp"),
            );
            complete(&pages, ctx, &headers, &ip, "totp", Some(codes)).await
        }
        None => {
            let b = Banner::danger(ctx.i18n.t("idp-mfa-bad-code"), "idp-error");
            render_setup(&pages, &ctx, &headers, Some(b), StatusCode::BAD_REQUEST).await
        }
    }
}

/// `GET /mfa/continue?ix=`: after the recovery codes were shown, the
/// interaction goes on with the session the enrolment started.
pub(crate) async fn continue_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<MfaQuery>,
    headers: HeaderMap,
) -> Response {
    let step = match load_step(&pages, &realm, &q.ix, q.lang.as_deref(), &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    crate::pages::advance_as(&pages, step, &headers, vec![], None).await
}

async fn render_webauthn_setup(
    pages: &Pages,
    ctx: &Ctx,
    headers: &HeaderMap,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    let (ch, cookie) = crate::webauthn_pages::new_challenge(
        pages,
        &ctx.binding,
        &ctx.realm.id,
        "register",
        ctx.then.ix(),
    );
    let shell = Shell::new(
        ctx.i18n,
        headers,
        &ctx.realm.spec.display_name,
        &lang_suffix(ctx),
    );
    let nonce = shell.nonce.clone();
    let t = crate::webauthn_pages::RegisterTemplate {
        lede: ctx.i18n.t("idp-wa-setup-lede"),
        action: format!("/idp/{}/mfa/webauthn-setup", ctx.realm.spec.name.as_str()),
        ix: ctx.then.ix().to_string(),
        csrf: pages.csrf.token(&ctx.binding, "mfa-setup", ctx.then.ix()),
        options: crate::webauthn_pages::creation_json(pages, &ctx.realm, &ctx.user, &ch).await,
        error,
        cancel_href: None,
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&ctx.realm))
        .form_target(ctx.then.form_target())
        .status(status)
        .cookies(vec![cookie])
        .into_response()
}

/// `POST /mfa/webauthn`: the second factor with a security key.
pub(crate) async fn webauthn_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(form): Form<crate::webauthn_pages::AssertionForm>,
) -> Response {
    let ctx = match load(&pages, &realm, &form.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&pages, &ctx, &headers, "mfa", &form.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let attempt = Attempt::new(&ctx.realm.id, Some(&ctx.user.id), &ctx.user.username, &ip);
    let realm_name = ctx.realm.spec.name.as_str().to_string();
    if let Some(until) = pages.lockout.locked_until(&attempt).await {
        let minutes = ((until - Utc::now().timestamp()).max(60) + 59) / 60;
        let b = Banner::danger(
            ctx.i18n.t_arg("idp-locked", "minutes", minutes.to_string()),
            "idp-locked",
        );
        return render_challenge(&pages, &ctx, &headers, Some(b), StatusCode::UNAUTHORIZED).await;
    }
    let ok = match crate::webauthn_pages::take_challenge(
        &pages,
        &headers,
        &ctx.realm.id,
        "mfa",
        ctx.then.ix(),
    ) {
        Some(ch) => {
            crate::webauthn_pages::verify_assertion(&pages, &ctx.realm, &ctx.user, &ch, &form).await
        }
        None => false,
    };
    if ok {
        pages.lockout.succeeded(&attempt).await;
        pages.runtime.emit(
            IdpEvent::account(
                &realm_name,
                account_action::MFA_VERIFIED,
                Some(&ctx.user.id),
                "0",
            )
            .with_ip(Some(ip.clone()))
            .with_client(ctx.then.client_id().map(String::from))
            .with_detail("webauthn"),
        );
        let mut r = complete(&pages, ctx, &headers, &ip, "webauthn", None).await;
        if let Ok(v) =
            axum::http::HeaderValue::from_str(&crate::webauthn_pages::clear_challenge(&pages))
        {
            r.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
        return r;
    }
    pages.runtime.emit(
        IdpEvent::account(
            &realm_name,
            account_action::MFA_FAILED,
            Some(&ctx.user.id),
            "4",
        )
        .with_ip(Some(ip.clone()))
        .with_detail("webauthn"),
    );
    let b = match pages
        .lockout
        .failed(&attempt, &ctx.realm.spec.security)
        .await
    {
        Some(until) => {
            let minutes = ((until - Utc::now().timestamp()).max(60) + 59) / 60;
            Banner::danger(
                ctx.i18n.t_arg("idp-locked", "minutes", minutes.to_string()),
                "idp-locked",
            )
        }
        None => Banner::danger(ctx.i18n.t("idp-wa-failed"), "idp-error"),
    };
    render_challenge(&pages, &ctx, &headers, Some(b), StatusCode::UNAUTHORIZED).await
}

/// `POST /mfa/webauthn-setup`: enrolment of a security key during sign-in.
pub(crate) async fn webauthn_setup_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(form): Form<crate::webauthn_pages::RegisterForm>,
) -> Response {
    let ctx = match load(&pages, &realm, &form.ix, None, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&pages, &ctx, &headers, "mfa-setup", &form.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let res = match crate::webauthn_pages::take_challenge(
        &pages,
        &headers,
        &ctx.realm.id,
        "register",
        ctx.then.ix(),
    ) {
        Some(ch) => {
            crate::webauthn_pages::register(&pages, &ctx.realm, &ctx.user, &ch, &form).await
        }
        None => Err("no challenge".into()),
    };
    match res {
        Ok(label) => {
            pages.runtime.emit(
                IdpEvent::account(
                    ctx.realm.spec.name.as_str(),
                    account_action::MFA_ENROLLED,
                    Some(&ctx.user.id),
                    "0",
                )
                .with_ip(Some(ip.clone()))
                .with_detail(format!("webauthn: {label}")),
            );
            let codes = new_recovery_codes(&pages, &ctx.realm, &ctx.user.id).await;
            complete(&pages, ctx, &headers, &ip, "webauthn", Some(codes)).await
        }
        Err(e) => {
            tracing::warn!(error = %e, "idp: WebAuthn registration refused");
            let b = Banner::danger(ctx.i18n.t("idp-wa-failed"), "idp-error");
            render_webauthn_setup(&pages, &ctx, &headers, Some(b), StatusCode::BAD_REQUEST).await
        }
    }
}

pub(crate) fn routes() -> Router<Pages> {
    Router::new()
        .route(
            "/idp/{realm}/mfa",
            get(challenge_page).post(challenge_submit),
        )
        .route("/idp/{realm}/mfa/setup", get(setup_page).post(setup_submit))
        .route("/idp/{realm}/mfa/continue", get(continue_page))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_input_binds_everything() {
        let a = mac_input("r", "u", 10, Mode::Fresh, "ix");
        assert_ne!(a, mac_input("r", "u", 10, Mode::StepUp, "ix"));
        assert_ne!(a, mac_input("r2", "u", 10, Mode::Fresh, "ix"));
        assert_ne!(a, mac_input("r", "u", 11, Mode::Fresh, "ix"));
        assert_ne!(a, mac_input("r", "u", 10, Mode::Fresh, "account"));
    }
}
