//! Account self-service console, `/idp/{realm}/account` (P1.2): profile,
//! password, second factor (TOTP enrolment and removal, recovery codes),
//! active sessions with sign-out, and connected apps.
//!
//! Every page needs the realm's SSO session (else the account sign-in
//! form); every POST passes the CSRF token bound to the session (`sid`) and
//! the Origin check. Sensitive changes (password, removing the second
//! factor) ask for the current password again. Profile editing is off
//! unless the realm turns it on (`account.editProfile`).

// Handlers short-circuit with a finished `Response` as the error value.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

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
use helios_idp::store::SsoSession;
use helios_idp::user::RealmUser;
use serde::Deserialize;

use crate::i18n::I18n;
use crate::pages::{
    AppRow, Banner, CSRF_COOKIE, Page, Pages, Peer, Shell, binding_of, check_credentials,
    client_ip, cookie_name, current_session, error_page, logout_ix, realm_or_404, redirect,
    render_account_login, session_cookie_name, set_cookie,
};

/// One session row.
pub struct SessionRow {
    pub sid: String,
    pub current: bool,
    pub meta: String,
    pub device: String,
    pub strong: bool,
}

/// One second-factor row.
pub struct FactorRow {
    pub kind: String,
    pub label: String,
    pub meta: String,
}

#[derive(Template)]
#[template(path = "idp/account.html")]
struct AccountTemplate {
    shell: Shell,
    realm_name: String,
    csrf: String,
    apps_csrf: String,
    notice: Option<Banner>,
    username: String,
    full_name: String,
    given_name: String,
    family_name: String,
    email: String,
    email_verified: bool,
    edit_profile: bool,
    can_verify: bool,
    min_length: u32,
    pw_rules: String,
    mfa_available: bool,
    otp_enabled: bool,
    webauthn_enabled: bool,
    has_totp: bool,
    mfa_required: bool,
    factors: Vec<FactorRow>,
    recovery_left: usize,
    sessions: Vec<SessionRow>,
    apps: Vec<AppRow>,
    roles: Vec<String>,
    groups: Vec<String>,
}

#[derive(Template)]
#[template(path = "idp/mfa_setup.html")]
struct SetupTemplate {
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
struct CodesTemplate {
    shell: Shell,
    lede: String,
    codes: Vec<String>,
    next: String,
}

/// The signed-in account of this browser.
pub(crate) struct Me {
    pub(crate) realm: Arc<RealmRuntime>,
    pub(crate) session: SsoSession,
    pub(crate) user: RealmUser,
    pub(crate) i18n: I18n,
    pub(crate) binding: String,
    pub(crate) cookies: Vec<String>,
}

impl Me {
    pub(crate) fn csrf(&self, pages: &Pages) -> String {
        pages
            .csrf
            .token(&self.binding, "account", &logout_ix(Some(&self.session)))
    }
    fn home(&self) -> String {
        format!("/idp/{}/account", self.realm.spec.name.as_str())
    }
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct AccountQuery {
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    done: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Loads the signed-in account, or answers with the sign-in form.
pub(crate) async fn me(
    pages: &Pages,
    realm_name: &str,
    lang: Option<&str>,
    headers: &HeaderMap,
) -> Result<Me, Response> {
    let (i18n, explicit) = I18n::negotiate(lang, headers, &[]);
    let lang_cookie = explicit.then(|| i18n.cookie());
    let Some(realm) = realm_or_404(pages, realm_name) else {
        return Err(error_page(
            headers,
            None,
            i18n,
            StatusCode::NOT_FOUND,
            i18n.t("idp-error-realm"),
        ));
    };
    let signed_in = match current_session(pages, &realm, headers).await {
        Some(s) => match pages.store().get_user(&realm.id, &s.user_id).await {
            Ok(Some(u)) if !u.disabled => Some((s, u)),
            _ => None,
        },
        None => None,
    };
    let Some((session, user)) = signed_in else {
        return Err(render_account_login(
            pages,
            &realm,
            headers,
            i18n,
            lang_cookie,
            "",
            None,
            StatusCode::OK,
        )
        .await);
    };
    let (binding, new) = binding_of(pages, headers);
    let mut cookies: Vec<String> = lang_cookie.into_iter().collect();
    if new {
        cookies.push(set_cookie(
            &pages.config,
            &cookie_name(&pages.config, CSRF_COOKIE),
            &binding,
            "Strict",
            None,
        ));
    }
    Ok(Me {
        realm,
        session,
        user,
        i18n,
        binding,
        cookies,
    })
}

pub(crate) fn check(
    pages: &Pages,
    me: &Me,
    headers: &HeaderMap,
    token: &str,
) -> Result<(), Response> {
    let (_, new) = binding_of(pages, headers);
    if !new
        && crate::csrf::same_origin(headers, &pages.config.public_origin)
        && pages
            .csrf
            .verify(&me.binding, "account", &logout_ix(Some(&me.session)), token)
    {
        Ok(())
    } else {
        Err(error_page(
            headers,
            Some(&me.realm),
            me.i18n,
            StatusCode::FORBIDDEN,
            me.i18n.t("idp-csrf"),
        ))
    }
}

/// Notice keys a redirect may name (`?done=` / `?error=`).
const DONE: &[&str] = &[
    "webauthn",
    "profile",
    "password",
    "mfa-removed",
    "session",
    "sessions",
    "verify-sent",
    "verify-wait",
];
const ERRORS: &[&str] = &[
    "bad-password",
    "pw-mismatch",
    "pw-policy",
    "pw-same",
    "email",
    "email-taken",
    "locked",
];

fn device_of(ua: Option<&str>) -> String {
    let ua = ua.unwrap_or("");
    let browser = [
        ("Edg/", "Edge"),
        ("Chrome/", "Chrome"),
        ("Firefox/", "Firefox"),
        ("Safari/", "Safari"),
        ("curl/", "curl"),
        ("python", "Python"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, v)| *v)
    .unwrap_or("Browser");
    let os = [
        ("Windows", "Windows"),
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, v)| *v);
    match os {
        Some(o) => format!("{browser} · {o}"),
        None => browser.to_string(),
    }
}

async fn account_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Response {
    let me = match me(&pages, &realm, q.lang.as_deref(), &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    render(&pages, &me, &headers, &q).await
}

async fn render(pages: &Pages, me: &Me, headers: &HeaderMap, q: &AccountQuery) -> Response {
    let i = me.i18n;
    let store = pages.store();
    let r = &me.realm;
    let notice = if let Some(d) = q.done.as_deref().filter(|d| DONE.contains(d)) {
        Some(Banner::ok(
            i.t(&format!("idp-acc-done-{d}")),
            "idp-acc-notice",
        ))
    } else {
        q.error
            .as_deref()
            .filter(|e| ERRORS.contains(e))
            .map(|e| Banner::danger(i.t(&format!("idp-acc-err-{e}")), "idp-acc-error"))
    };
    let creds = store
        .list_credentials(&r.id, &me.user.id)
        .await
        .unwrap_or_default();
    let fmt = |t: chrono::DateTime<Utc>| t.format("%Y-%m-%d %H:%M UTC").to_string();
    let factors: Vec<FactorRow> = creds
        .iter()
        .filter(|c| {
            (c.kind == mfa::KIND_TOTP || c.kind == mfa::KIND_WEBAUTHN)
                && c.meta.get("pending").and_then(|v| v.as_bool()) != Some(true)
        })
        .map(|c| FactorRow {
            kind: c.kind.clone(),
            label: if c.kind == mfa::KIND_TOTP {
                i.t("idp-acc-totp")
            } else {
                c.meta
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Security key")
                    .to_string()
            },
            meta: match c.last_used_at {
                Some(u) => i.t_args(
                    "idp-acc-factor-used",
                    &[("added", fmt(c.created_at)), ("used", fmt(u))],
                ),
                None => i.t_arg("idp-acc-factor-added", "added", fmt(c.created_at)),
            },
        })
        .collect();
    let recovery_left = creds
        .iter()
        .filter(|c| c.kind == mfa::KIND_RECOVERY)
        .count();
    let mut sessions: Vec<SessionRow> = store
        .list_sessions(&r.id, Some(&me.user.id))
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.alive(r.spec.lifetimes.sso_session_idle, Utc::now()))
        .map(|s| SessionRow {
            current: s.id_hash == me.session.id_hash,
            meta: i.t_args(
                "idp-acc-session-meta",
                &[
                    ("started", fmt(s.auth_time)),
                    ("seen", fmt(s.last_seen_at)),
                    ("ip", s.ip.clone().unwrap_or_else(|| "—".into())),
                ],
            ),
            device: device_of(s.user_agent.as_deref()),
            strong: s.acr.as_deref() == Some(mfa::ACR_MFA),
            sid: s.sid,
        })
        .collect();
    sessions.sort_by_key(|s| !s.current);
    let mut apps = vec![];
    for c in store
        .list_consents(&r.id, &me.user.id)
        .await
        .unwrap_or_default()
    {
        let name = store
            .get_client(&r.id, &c.client_id)
            .await
            .ok()
            .flatten()
            .map(|x| x.name)
            .unwrap_or_else(|| c.client_id.clone());
        apps.push(AppRow {
            meta: i.t_arg(
                "idp-apps-granted",
                "date",
                c.granted_at.format("%Y-%m-%d").to_string(),
            ),
            scopes: c.scopes.join(" "),
            client_id: c.client_id,
            endpoint: c.endpoint,
            name,
        });
    }
    let roles = helios_idp::authz::effective_roles(&r.spec, &r.client_roles, &me.user);
    let min = r.spec.security.password_min_length.max(8);
    let shell = Shell::new(i, headers, &r.spec.display_name, "");
    let nonce = shell.nonce.clone();
    let t = AccountTemplate {
        realm_name: r.spec.name.as_str().to_string(),
        csrf: me.csrf(pages),
        apps_csrf: pages
            .csrf
            .token(&me.binding, "apps", &logout_ix(Some(&me.session))),
        notice,
        username: me.user.username.clone(),
        full_name: me.user.full_name(),
        given_name: me.user.given_name.clone().unwrap_or_default(),
        family_name: me.user.family_name.clone().unwrap_or_default(),
        email: me.user.email.clone().unwrap_or_default(),
        email_verified: me.user.email_verified,
        edit_profile: r.spec.account.edit_profile,
        can_verify: !me.user.email_verified
            && me.user.email.is_some()
            && pages.mail.is_some()
            && r.spec.account.verify_email,
        min_length: min,
        pw_rules: i.t_arg("idp-pw-rules", "min", min.to_string()),
        mfa_available: r.spec.security.mfa_available(),
        otp_enabled: r.spec.security.otp.enabled && r.spec.security.mfa_available(),
        webauthn_enabled: r.spec.security.webauthn.enabled && r.spec.security.mfa_available(),
        has_totp: factors.iter().any(|f| f.kind == mfa::KIND_TOTP),
        mfa_required: r.spec.security.mfa == helios_idp::realm::MfaPolicy::Required,
        factors,
        recovery_left,
        sessions,
        apps,
        roles: roles.realm.into_iter().collect(),
        groups: roles.group_paths.into_iter().collect(),
        shell,
    };
    let mut page =
        Page::new(t.render().unwrap_or_default(), nonce, Some(r)).cookies(me.cookies.clone());
    if q.error.is_some() {
        page = page.status(StatusCode::BAD_REQUEST);
    }
    page.into_response()
}

fn back(me: &Me, key: &str, ok: bool) -> Response {
    redirect(
        &format!("{}?{}={key}", me.home(), if ok { "done" } else { "error" }),
        me.cookies.clone(),
    )
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ProfileForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    given_name: String,
    #[serde(default)]
    family_name: String,
    #[serde(default)]
    email: String,
}

async fn profile_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<ProfileForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    if !me.realm.spec.account.edit_profile {
        return StatusCode::NOT_FOUND.into_response();
    }
    let opt = |s: &str| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.chars().take(100).collect::<String>())
    };
    let mut u = me.user.clone();
    u.given_name = opt(&f.given_name);
    u.family_name = opt(&f.family_name);
    let email = f.email.trim();
    let changed_email = u.email.as_deref().unwrap_or("") != email;
    if changed_email {
        if email.is_empty() {
            u.email = None;
        } else {
            if !helios_idp::mail::looks_like_address(email) {
                return back(&me, "email", false);
            }
            if let Ok(Some(other)) = pages.store().find_user_by_email(&me.realm.id, email).await
                && other.id != u.id
            {
                return back(&me, "email-taken", false);
            }
            u.email = Some(email.to_string());
        }
        u.email_verified = false;
    }
    if pages
        .store()
        .put_user(&me.realm.id, u.clone())
        .await
        .is_err()
    {
        return error_page(
            &headers,
            Some(&me.realm),
            me.i18n,
            StatusCode::SERVICE_UNAVAILABLE,
            me.i18n.t("idp-error-generic"),
        );
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    pages.runtime.emit(
        IdpEvent::account(
            me.realm.spec.name.as_str(),
            account_action::PROFILE_UPDATED,
            Some(&u.id),
            "0",
        )
        .with_ip(Some(ip.clone()))
        .with_actor("user")
        .with_detail(if changed_email {
            "e-mail changed"
        } else {
            "names"
        }),
    );
    if changed_email && u.email.is_some() && me.realm.spec.account.verify_email {
        crate::email_flows::send_verification_for(&pages, &me.realm, &u, me.i18n, &ip).await;
    }
    back(&me, "profile", true)
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct PasswordForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    current: String,
    #[serde(default)]
    new_password: String,
    #[serde(default)]
    confirm: String,
}

/// Re-checks the current password (with lockout); `Err` = the redirect.
async fn reauth(
    pages: &Pages,
    me: &Me,
    headers: &HeaderMap,
    ip: &str,
    pw: &str,
) -> Result<(), Response> {
    match check_credentials(pages, &me.realm, ip, &me.user.username, pw, None, me.i18n).await {
        Ok((u, _)) if u.id == me.user.id => Ok(()),
        Ok(_) => Err(back(me, "bad-password", false)),
        Err(b) if b.id == "idp-locked" => Err(back(me, "locked", false)),
        Err(_) => {
            let _ = headers;
            Err(back(me, "bad-password", false))
        }
    }
}

async fn password_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<PasswordForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    if f.new_password != f.confirm {
        return back(&me, "pw-mismatch", false);
    }
    if f.new_password == f.current {
        return back(&me, "pw-same", false);
    }
    if helios_idp::password::check_policy(
        me.realm.spec.security.password_min_length,
        &me.user.username,
        &f.new_password,
    )
    .is_err()
    {
        return back(&me, "pw-policy", false);
    }
    if let Err(r) = reauth(&pages, &me, &headers, &ip, &f.current).await {
        return r;
    }
    let pw = f.new_password.clone();
    let phc = match pages.hashing.clone().acquire_owned().await {
        Ok(_p) => tokio::task::spawn_blocking(move || helios_idp::password::hash(&pw))
            .await
            .ok(),
        Err(_) => None,
    };
    let stored = match phc {
        Some(h) => pages
            .store()
            .set_password_hash(&me.realm.id, &me.user.id, &h, false)
            .await
            .is_ok(),
        None => false,
    };
    if !stored {
        return error_page(
            &headers,
            Some(&me.realm),
            me.i18n,
            StatusCode::SERVICE_UNAVAILABLE,
            me.i18n.t("idp-error-generic"),
        );
    }
    // Other sessions end (a changed password should lock out whoever else
    // was signed in); this one stays.
    let n = end_other_sessions(&pages, &me).await;
    pages.runtime.emit(
        IdpEvent::account(
            me.realm.spec.name.as_str(),
            account_action::PASSWORD_CHANGED,
            Some(&me.user.id),
            "0",
        )
        .with_ip(Some(ip))
        .with_actor("user")
        .with_detail(format!("account console, {n} other session(s) ended")),
    );
    back(&me, "password", true)
}

async fn end_other_sessions(pages: &Pages, me: &Me) -> usize {
    let admin = helios_idp::admin::IdpAdmin::new(pages.runtime.clone());
    let mut n = 0;
    for s in pages
        .store()
        .list_sessions(&me.realm.id, Some(&me.user.id))
        .await
        .unwrap_or_default()
    {
        if s.id_hash != me.session.id_hash
            && s.revoked_at.is_none()
            && admin
                .revoke_session(&me.realm.id, &s.id_hash)
                .await
                .unwrap_or(false)
        {
            n += 1;
        }
    }
    if n > 0 {
        crate::backchannel::notify();
    }
    n
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct SessionForm {
    #[serde(default)]
    csrf: String,
    /// A session's `sid`, or `others`.
    #[serde(default)]
    sid: String,
}

async fn sessions_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<SessionForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let emit = |detail: String| {
        pages.runtime.emit(
            IdpEvent::account(
                me.realm.spec.name.as_str(),
                account_action::SESSION_REVOKED,
                Some(&me.user.id),
                "0",
            )
            .with_ip(Some(ip.clone()))
            .with_actor("user")
            .with_detail(detail),
        )
    };
    if f.sid == "others" {
        let n = end_other_sessions(&pages, &me).await;
        emit(format!("{n} other session(s)"));
        return back(&me, "sessions", true);
    }
    let target = pages
        .store()
        .list_sessions(&me.realm.id, Some(&me.user.id))
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|s| s.sid == f.sid && s.revoked_at.is_none());
    let Some(target) = target else {
        return back(&me, "session", true);
    };
    let admin = helios_idp::admin::IdpAdmin::new(pages.runtime.clone());
    let _ = admin.revoke_session(&me.realm.id, &target.id_hash).await;
    crate::backchannel::notify();
    emit("one session".into());
    if target.id_hash == me.session.id_hash {
        // Signed out of this browser: expire the cookie, show the sign-in.
        let cookie = set_cookie(
            &pages.config,
            &session_cookie_name(&pages.config, me.realm.spec.name.as_str()),
            "",
            "Lax",
            Some(0),
        );
        return redirect(&me.home(), vec![cookie]);
    }
    back(&me, "session", true)
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct CsrfForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    current: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    ix: String,
}

async fn totp_page(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    Query(q): Query<AccountQuery>,
    headers: HeaderMap,
) -> Response {
    let me = match me(&pages, &realm, q.lang.as_deref(), &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    render_totp(&pages, &me, &headers, None, StatusCode::OK).await
}

async fn render_totp(
    pages: &Pages,
    me: &Me,
    headers: &HeaderMap,
    error: Option<Banner>,
    status: StatusCode,
) -> Response {
    let s = &me.realm.spec.security;
    if !(s.mfa_available() && s.otp.enabled) {
        return error_page(
            headers,
            Some(&me.realm),
            me.i18n,
            StatusCode::NOT_FOUND,
            me.i18n.t("idp-mfa-unavailable"),
        );
    }
    let (_, seed) = match crate::mfa_pages::begin_totp(pages, &me.realm, &me.user.id).await {
        Ok(x) => x,
        Err(e) => {
            tracing::error!(error = e, "idp: cannot start TOTP enrolment");
            return error_page(
                headers,
                Some(&me.realm),
                me.i18n,
                StatusCode::SERVICE_UNAVAILABLE,
                me.i18n.t("idp-error-generic"),
            );
        }
    };
    let (qr, secret, uri) = crate::mfa_pages::totp_display(&me.realm, &me.user, &seed);
    let shell = Shell::new(me.i18n, headers, &me.realm.spec.display_name, "");
    let nonce = shell.nonce.clone();
    let t = SetupTemplate {
        lede: me.i18n.t("idp-mfa-setup-lede-account"),
        action: format!("{}/totp", me.home()),
        ix: String::new(),
        csrf: me.csrf(pages),
        qr,
        secret,
        uri,
        digits: s.otp.digits,
        error,
        cancel_href: Some(me.home()),
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&me.realm))
        .status(status)
        .cookies(me.cookies.clone())
        .into_response()
}

async fn totp_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let _ = &f.ix;
    let Some(codes) = crate::mfa_pages::finish_totp(&pages, &me.realm, &me.user.id, &f.code).await
    else {
        let b = Banner::danger(me.i18n.t("idp-mfa-bad-code"), "idp-error");
        return render_totp(&pages, &me, &headers, Some(b), StatusCode::BAD_REQUEST).await;
    };
    let ip = client_ip(&pages.config, &headers, peer.0);
    pages.runtime.emit(
        IdpEvent::account(
            me.realm.spec.name.as_str(),
            account_action::MFA_ENROLLED,
            Some(&me.user.id),
            "0",
        )
        .with_ip(Some(ip))
        .with_actor("user")
        .with_detail("totp"),
    );
    codes_page(&me, &headers, codes)
}

fn codes_page(me: &Me, headers: &HeaderMap, codes: Vec<String>) -> Response {
    let shell = Shell::new(me.i18n, headers, &me.realm.spec.display_name, "");
    let nonce = shell.nonce.clone();
    let t = CodesTemplate {
        lede: me.i18n.t("idp-mfa-codes-lede"),
        codes,
        next: me.home(),
        shell,
    };
    Page::new(t.render().unwrap_or_default(), nonce, Some(&me.realm))
        .cookies(me.cookies.clone())
        .into_response()
}

async fn recovery_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    if let Err(r) = reauth(&pages, &me, &headers, &ip, &f.current).await {
        return r;
    }
    if crate::mfa_pages::active_factors(&pages, &me.realm, &me.user.id)
        .await
        .is_empty()
    {
        return back(&me, "bad-password", false);
    }
    let codes = crate::mfa_pages::new_recovery_codes(&pages, &me.realm, &me.user.id).await;
    pages.runtime.emit(
        IdpEvent::account(
            me.realm.spec.name.as_str(),
            account_action::MFA_ENROLLED,
            Some(&me.user.id),
            "0",
        )
        .with_ip(Some(ip))
        .with_actor("user")
        .with_detail("new recovery codes"),
    );
    codes_page(&me, &headers, codes)
}

async fn mfa_remove(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    if let Err(r) = reauth(&pages, &me, &headers, &ip, &f.current).await {
        return r;
    }
    let n = pages
        .store()
        .delete_credentials(&me.realm.id, &me.user.id, None, None)
        .await
        .unwrap_or(0);
    pages.runtime.emit(
        IdpEvent::account(
            me.realm.spec.name.as_str(),
            account_action::MFA_REMOVED,
            Some(&me.user.id),
            "0",
        )
        .with_ip(Some(ip))
        .with_actor("user")
        .with_detail(format!("{n} credential(s)")),
    );
    back(&me, "mfa-removed", true)
}

async fn verify_submit(
    State(pages): State<Pages>,
    Path(realm): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let me = match me(&pages, &realm, None, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if let Err(r) = check(&pages, &me, &headers, &f.csrf) {
        return r;
    }
    let ip = client_ip(&pages.config, &headers, peer.0);
    let sent =
        crate::email_flows::send_verification_for(&pages, &me.realm, &me.user, me.i18n, &ip).await;
    back(&me, if sent { "verify-sent" } else { "verify-wait" }, true)
}

pub(crate) fn routes() -> Router<Pages> {
    Router::new()
        .route("/idp/{realm}/account", get(account_page))
        .route("/idp/{realm}/account/profile", post(profile_submit))
        .route("/idp/{realm}/account/password", post(password_submit))
        .route("/idp/{realm}/account/sessions", post(sessions_submit))
        .route(
            "/idp/{realm}/account/totp",
            get(totp_page).post(totp_submit),
        )
        .route("/idp/{realm}/account/recovery", post(recovery_submit))
        .route("/idp/{realm}/account/mfa/remove", post(mfa_remove))
        .route("/idp/{realm}/account/verify-email", post(verify_submit))
}

#[cfg(test)]
mod tests {
    #[test]
    fn devices() {
        assert_eq!(
            super::device_of(Some(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
            )),
            "Chrome · Windows"
        );
        assert_eq!(super::device_of(None), "Browser");
        assert_eq!(super::device_of(Some("python-requests/2.31")), "Python");
    }
}
