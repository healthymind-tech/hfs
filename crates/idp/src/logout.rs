//! OpenID Connect RP-Initiated Logout 1.0 request validation (design §8.5).
//! The hosted logout page (package I4) owns the session cookie; it calls
//! [`check_logout`] first and only redirects to the returned URI.

use serde_json::Value;
use url::Url;

use crate::error::OAuthError;
use crate::runtime::RealmRuntime;
use crate::store::IdpStore;

/// Parameters of `GET|POST /idp/{realm}/logout` (RP-Initiated Logout §2).
#[derive(Debug, Clone, Default)]
pub struct LogoutRequest {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

/// What the logout page may do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogoutPlan {
    /// The relying party (from the hint's `aud` or `client_id`).
    pub client_id: Option<String>,
    /// `sub` and `sid` of the hint: the session to end must match them.
    pub subject: Option<String>,
    pub sid: Option<String>,
    /// Where to send the user afterwards (`state` appended); only set when
    /// the URI is registered for the client (exact match).
    pub redirect: Option<String>,
    /// Whether the hint proved which RP asked (the page may skip the
    /// "do you want to sign out?" confirmation only then).
    pub hint_valid: bool,
}

/// Validates a logout request. Errors are shown on the OP's page, never
/// redirected (an unverified redirect would be an open redirector).
pub async fn check_logout(
    realm: &RealmRuntime,
    store: &dyn IdpStore,
    req: &LogoutRequest,
) -> Result<LogoutPlan, OAuthError> {
    let mut plan = LogoutPlan::default();
    if let Some(hint) = req.id_token_hint.as_deref() {
        // Expired hints are fine (§2: "the OP SHOULD accept … even if expired").
        let v = realm.verify_own(hint, None).map_err(|_| {
            OAuthError::invalid_request("id_token_hint is not an id_token of this server")
        })?;
        let aud = match v.claims.get("aud") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Array(a)) if a.len() == 1 => a[0].as_str().map(str::to_string),
            _ => None,
        };
        let aud =
            aud.ok_or_else(|| OAuthError::invalid_request("id_token_hint has no single aud"))?;
        if v.claims.get("client_id").is_some() && v.claims.get("gid").is_some() {
            // An access token is not an id_token.
            return Err(OAuthError::invalid_request(
                "id_token_hint is not an id_token",
            ));
        }
        if let Some(cid) = &req.client_id
            && *cid != aud
        {
            return Err(OAuthError::invalid_request(
                "client_id does not match id_token_hint",
            ));
        }
        plan.client_id = Some(aud);
        plan.subject = v
            .claims
            .get("sub")
            .and_then(Value::as_str)
            .map(str::to_string);
        plan.sid = v
            .claims
            .get("sid")
            .and_then(Value::as_str)
            .map(str::to_string);
        plan.hint_valid = true;
    } else {
        plan.client_id = req.client_id.clone();
    }
    if let Some(uri) = req.post_logout_redirect_uri.as_deref() {
        let Some(cid) = plan.client_id.as_deref() else {
            return Err(OAuthError::invalid_request(
                "post_logout_redirect_uri needs id_token_hint or client_id",
            ));
        };
        let client = store
            .get_client(&realm.id, cid)
            .await
            .map_err(|_| OAuthError::new(crate::OAuthErrorCode::ServerError, "store unavailable"))?
            .filter(|c| !c.disabled)
            .ok_or_else(|| OAuthError::invalid_request("unknown client"))?;
        if !client.post_logout_uri_allowed(uri) {
            return Err(OAuthError::invalid_request(
                "post_logout_redirect_uri is not registered for this client",
            ));
        }
        let mut u = Url::parse(uri).map_err(|_| OAuthError::invalid_request("bad URI"))?;
        if let Some(s) = &req.state {
            u.query_pairs_mut().append_pair("state", s);
        }
        plan.redirect = Some(u.to_string());
    }
    Ok(plan)
}

/// `events` member of a back-channel logout token (Back-Channel Logout 1.0 §2.4).
pub const BACKCHANNEL_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Lifetime of a logout token (seconds); RPs reject old `iat`s.
pub const LOGOUT_TOKEN_TTL: i64 = 120;

/// The stored part of a logout token for `client_id` (`iat`, `exp` and
/// `jti` are added at delivery by [`logout_token_claims`]). `sub` and, when
/// known, `sid` identify the session (§2.4: at least one of them).
pub fn logout_claims(issuer: &str, client_id: &str, subject: &str, sid: Option<&str>) -> Value {
    let mut v = serde_json::json!({
        "iss": issuer,
        "aud": client_id,
        "sub": subject,
        "events": { BACKCHANNEL_EVENT: {} },
    });
    if let Some(s) = sid {
        v["sid"] = Value::String(s.to_string());
    }
    v
}

/// Final claims of a logout token signed at `now` (fresh `jti`).
pub fn logout_token_claims(stored: &Value, now: chrono::DateTime<chrono::Utc>) -> Value {
    let mut v = stored.clone();
    v["iat"] = now.timestamp().into();
    v["exp"] = (now.timestamp() + LOGOUT_TOKEN_TTL).into();
    v["jti"] = crate::util::random_b64(16).into();
    if let Some(o) = v.as_object_mut() {
        // §2.4: a logout token MUST NOT contain a nonce.
        o.remove("nonce");
    }
    v
}

/// Delay before the next delivery attempt after `attempts` failed ones;
/// `None` = give up (6 attempts over about 2.5 hours).
pub fn next_retry(attempts: u32) -> Option<chrono::Duration> {
    let secs = match attempts {
        1 => 10,
        2 => 60,
        3 => 300,
        4 => 1800,
        5 => 7200,
        _ => return None,
    };
    Some(chrono::Duration::seconds(secs))
}

/// The iframe URL of a front-channel logout (Front-Channel Logout 1.0 §3):
/// `iss` and `sid` added to the registered URI.
pub fn frontchannel_url(uri: &str, issuer: &str, sid: &str) -> Option<String> {
    let mut u = Url::parse(uri).ok()?;
    u.query_pairs_mut()
        .append_pair("iss", issuer)
        .append_pair("sid", sid);
    Some(u.to_string())
}

/// What ending an SSO session triggers at the relying parties: one
/// back-channel logout per client with a `backchannel_logout_uri` that got
/// tokens in the session (queued in the outbox), and the front-channel
/// iframe URLs for the sign-out page.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SessionEndEffects {
    /// Back-channel deliveries queued (client ids).
    pub queued: Vec<String>,
    /// Front-channel logout iframe URLs.
    pub frontchannel: Vec<String>,
}

/// Queues the back-channel logouts of `session` and returns the
/// front-channel URLs (the session itself is revoked by the caller).
/// Failures are logged, never fatal: a logout must not be blocked by an RP.
pub async fn session_end_effects(
    realm: &RealmRuntime,
    store: &dyn IdpStore,
    session: &crate::store::SsoSession,
) -> SessionEndEffects {
    use chrono::Utc;
    let mut out = SessionEndEffects::default();
    let grants = match store
        .list_grants(
            &realm.id,
            &crate::store::GrantFilter {
                sso_session_id: Some(session.id_hash.clone()),
                include_revoked: true,
                limit: Some(500),
                ..Default::default()
            },
        )
        .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(error = %e, "idp: cannot list the session's grants for logout");
            return out;
        }
    };
    let mut clients: Vec<String> = grants.into_iter().map(|g| g.client_id).collect();
    clients.sort();
    clients.dedup();
    let now = Utc::now();
    for cid in clients {
        let Ok(Some(c)) = store.get_client(&realm.id, &cid).await else {
            continue;
        };
        if c.disabled {
            continue;
        }
        if let Some(uri) = &c.backchannel_logout_uri {
            let d = crate::store::LogoutDelivery {
                id: format!("bcl_{}", crate::util::random_b64(12)),
                realm_id: realm.id.clone(),
                client_id: cid.clone(),
                uri: uri.clone(),
                claims: logout_claims(realm.issuer(), &cid, &session.user_id, Some(&session.sid)),
                attempts: 0,
                created_at: now,
                next_attempt_at: now,
                last_error: None,
                delivered_at: None,
                status: "pending".into(),
            };
            match store.enqueue_logout(d).await {
                Ok(()) => out.queued.push(cid.clone()),
                Err(e) => {
                    tracing::warn!(error = %e, client = %cid, "idp: cannot queue a back-channel logout")
                }
            }
        }
        if let Some(uri) = &c.frontchannel_logout_uri
            && let Some(u) = frontchannel_url(uri, realm.issuer(), &session.sid)
        {
            out.frontchannel.push(u);
        }
    }
    out
}

#[cfg(test)]
mod p1_tests {
    use super::*;

    #[test]
    fn logout_token_shape() {
        let c = logout_claims("https://h/idp/r", "app", "u1", Some("s1"));
        let t = logout_token_claims(&c, chrono::Utc::now());
        assert_eq!(t["aud"], "app");
        assert_eq!(t["sid"], "s1");
        assert!(t["events"][BACKCHANNEL_EVENT].is_object());
        assert_eq!(
            t["exp"].as_i64().unwrap() - t["iat"].as_i64().unwrap(),
            LOGOUT_TOKEN_TTL
        );
        assert!(t.get("nonce").is_none());
        let no_sid = logout_claims("https://h/idp/r", "app", "u1", None);
        assert!(no_sid.get("sid").is_none());
        assert_eq!(next_retry(1).unwrap().num_seconds(), 10);
        assert!(next_retry(6).is_none());
        assert_eq!(
            frontchannel_url("https://rp/fc?x=1", "https://h/idp/r", "s1").unwrap(),
            "https://rp/fc?x=1&iss=https%3A%2F%2Fh%2Fidp%2Fr&sid=s1"
        );
    }
}
