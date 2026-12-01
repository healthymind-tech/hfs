//! OIDC Back-Channel Logout 1.0 delivery (P1.5).
//!
//! Ending a session queues one entry per relying party with a
//! `backchannel_logout_uri` that got tokens in it (`hfs_idp_logout_outbox`,
//! [`helios_idp::logout::session_end_effects`]). [`LogoutDispatcher`]
//! delivers them: it signs a `logout+jwt` (the realm's RS256 id_token key,
//! fresh `iat`/`jti`, 2 minute lifetime) and POSTs `logout_token=…` as a
//! form (§2.5). A 200 or 204 is delivery; anything else is retried after
//! 10 s, 1 min, 5 min, 30 min and 2 h, then given up (`failed`). Targets
//! pass the outbound SSRF guard (`HFS_OUTBOUND_ALLOW`): resolved once,
//! every address checked, the connection pinned, redirects not followed.
//!
//! Several instances may run the dispatcher; an entry can then be POSTed
//! twice, which RPs must tolerate anyway (§2.6: a repeated `jti` within
//! the token's life is the RP's replay check; we sign a fresh one per
//! attempt).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::Utc;
use helios_endpoints::OutboundPolicy;
use helios_idp::events::{IdpEvent, account_action};
use helios_idp::logout::{logout_token_claims, next_retry};
use helios_idp::runtime::IdpRuntime;
use helios_idp::store::LogoutDelivery;

fn wake() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

/// An error with its causes (e.g. the TLS reason behind "error sending
/// request"); URLs are stripped by the caller, no secrets are involved.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        out.push_str(": ");
        out.push_str(&c.to_string());
        cur = c.source();
    }
    out.chars().take(300).collect()
}

/// Wakes the dispatcher (something was queued).
pub fn notify() {
    wake().notify_one();
}

/// Delivers queued back-channel logouts.
#[derive(Clone)]
pub struct LogoutDispatcher {
    rt: Arc<IdpRuntime>,
    policy: Arc<OutboundPolicy>,
    roots: Vec<reqwest::Certificate>,
}

/// Extra trusted CA certificates (PEM file) for back-channel logout
/// targets on a private PKI: `HFS_IDP_BACKCHANNEL_CA_FILE`.
pub const CA_FILE_ENV: &str = "HFS_IDP_BACKCHANNEL_CA_FILE";

impl LogoutDispatcher {
    pub fn new(rt: Arc<IdpRuntime>, policy: Arc<OutboundPolicy>) -> Self {
        Self {
            rt,
            policy,
            roots: vec![],
        }
    }

    /// Trusts the CA certificates of a PEM bundle as well as the public roots.
    pub fn with_ca_pem(mut self, pem: &[u8]) -> Result<Self, String> {
        let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|e| e.to_string())?;
        if certs.is_empty() {
            return Err("no certificate in the PEM file".into());
        }
        self.roots.extend(certs);
        Ok(self)
    }

    /// Runs forever: on a wake-up, and at least every `every`.
    pub fn spawn(self, every: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let _ = tokio::time::timeout(every, wake().notified()).await;
                self.run_once().await;
            }
        })
    }

    /// One pass over the due entries. Returns the number delivered.
    pub async fn run_once(&self) -> usize {
        let store = self.rt.store();
        let due = match store.due_logouts(Utc::now(), 50).await {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "idp: cannot read the logout outbox");
                return 0;
            }
        };
        let mut delivered = 0;
        for d in due {
            let outcome = self.deliver(&d).await;
            let now = Utc::now();
            let attempts = d.attempts + 1;
            let realm_name = self
                .rt
                .realms()
                .into_iter()
                .find(|r| r.id == d.realm_id)
                .map(|r| r.spec.name.as_str().to_string())
                .unwrap_or_default();
            match outcome {
                Ok(()) => {
                    delivered += 1;
                    let _ = store.finish_logout(&d.id, true, None, None, now).await;
                    crate::metrics::backchannel("delivered");
                    self.rt.emit(
                        IdpEvent::account(
                            &realm_name,
                            account_action::BACKCHANNEL_LOGOUT,
                            None,
                            "0",
                        )
                        .with_client(Some(d.client_id.clone()))
                        .with_detail(format!("delivered, attempt {attempts}")),
                    );
                }
                Err(e) => {
                    let next = next_retry(attempts).map(|delay| now + delay);
                    let _ = store
                        .finish_logout(&d.id, false, next, Some(e.clone()), now)
                        .await;
                    let gave_up = next.is_none();
                    crate::metrics::backchannel(if gave_up { "failed" } else { "retry" });
                    tracing::warn!(client = %d.client_id, error = %e, attempts, gave_up, "idp: back-channel logout not delivered");
                    self.rt.emit(
                        IdpEvent::account(
                            &realm_name,
                            account_action::BACKCHANNEL_LOGOUT,
                            None,
                            if gave_up { "8" } else { "4" },
                        )
                        .with_client(Some(d.client_id.clone()))
                        .with_detail(format!("{e}, attempt {attempts}")),
                    );
                }
            }
        }
        delivered
    }

    async fn deliver(&self, d: &LogoutDelivery) -> Result<(), String> {
        let realm = self
            .rt
            .realms()
            .into_iter()
            .find(|r| r.id == d.realm_id)
            .ok_or("realm gone")?;
        let key = realm.id_token_signer().ok_or("no RS256 signing key")?;
        let claims = logout_token_claims(&d.claims, Utc::now());
        let token = key
            .sign_jws("logout+jwt", &claims)
            .map_err(|e| format!("signing: {e}"))?;
        let url = self
            .policy
            .check_fetch_url(&d.uri)
            .map_err(|e| e.to_string())?;
        let host = url.host_str().ok_or("no host")?.to_string();
        let port = url.port_or_known_default().ok_or("no port")?;
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((bare.as_str(), port)),
        )
        .await
        .map_err(|_| "DNS timeout".to_string())?
        .map_err(|e| format!("DNS: {e}"))?
        .collect();
        let first = *addrs.first().ok_or("host does not resolve")?;
        for a in &addrs {
            self.policy
                .check_ip(&bare, a.ip())
                .map_err(|e| e.to_string())?;
        }
        let mut client = reqwest::Client::builder();
        for c in &self.roots {
            client = client.add_root_certificate(c.clone());
        }
        let client = client
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(3))
            .resolve(&bare, first)
            .build()
            .map_err(|e| e.to_string())?;
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", &token)
            .finish();
        let resp = client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::CACHE_CONTROL, "no-store")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("POST failed: {}", error_chain(&e.without_url())))?;
        match resp.status().as_u16() {
            200 | 204 => Ok(()),
            s => Err(format!("HTTP {s}")),
        }
    }
}
