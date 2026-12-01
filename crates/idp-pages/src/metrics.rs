//! Prometheus metrics of the built-in authorization server (P1.7). The
//! server installs the recorder (`helios-observability`, `/metrics`); every
//! function here is a no-op without one.
//!
//! | metric | type | labels |
//! |---|---|---|
//! | `hfs_idp_logins_total` | counter | `realm`, `result` (`success`, `failure`, `locked`) |
//! | `hfs_idp_lockouts_total` | counter | `realm` |
//! | `hfs_idp_tokens_total` | counter | `realm`, `grant` (`authorization_code`, `refresh_token`, `client_credentials`) |
//! | `hfs_idp_token_failures_total` | counter | `realm`, `reason` (`client_auth`, `refresh_reuse`, `code_replay`) |
//! | `hfs_idp_mfa_total` | counter | `realm`, `result` (`verified`, `failed`, `enrolled`, `removed`, `recovery_code`) |
//! | `hfs_idp_account_events_total` | counter | `realm`, `action`, `outcome` |
//! | `hfs_idp_logouts_total` | counter | `realm` |
//! | `hfs_idp_backchannel_logouts_total` | counter | `outcome` (`delivered`, `retry`, `failed`) |
//! | `hfs_idp_request_duration_seconds` | histogram | `endpoint` (`token`, `authorize`, `userinfo`, `introspect`, `revoke`, `login`, `mfa`, `other`) |
//!
//! Realm names are the only free label; their number is bounded by the
//! administrator.

use std::sync::Arc;
use std::time::Instant;

use helios_idp::events::{IdpEvent, IdpEventSink};

pub const LOGINS: &str = "hfs_idp_logins_total";
pub const LOCKOUTS: &str = "hfs_idp_lockouts_total";
pub const TOKENS: &str = "hfs_idp_tokens_total";
pub const TOKEN_FAILURES: &str = "hfs_idp_token_failures_total";
pub const MFA: &str = "hfs_idp_mfa_total";
pub const ACCOUNT: &str = "hfs_idp_account_events_total";
pub const LOGOUTS: &str = "hfs_idp_logouts_total";
pub const BACKCHANNEL: &str = "hfs_idp_backchannel_logouts_total";
pub const DURATION: &str = "hfs_idp_request_duration_seconds";

/// Counts every event, then hands it to the inner sink (audit).
pub struct MetricsEventSink {
    inner: Arc<dyn IdpEventSink>,
}

impl MetricsEventSink {
    pub fn new(inner: Arc<dyn IdpEventSink>) -> Self {
        Self { inner }
    }
}

/// The metric updates of one event (`(name, labels)` pairs), for tests.
pub fn counters_of(e: &IdpEvent) -> Vec<(&'static str, Vec<(&'static str, String)>)> {
    match e {
        IdpEvent::LoginSucceeded { realm, .. } => {
            vec![(
                LOGINS,
                vec![("realm", realm.clone()), ("result", "success".into())],
            )]
        }
        IdpEvent::LoginFailed { realm, reason, .. } => vec![(
            LOGINS,
            vec![
                ("realm", realm.clone()),
                (
                    "result",
                    if reason.starts_with("locked") {
                        "locked"
                    } else {
                        "failure"
                    }
                    .into(),
                ),
            ],
        )],
        IdpEvent::LockedOut { realm, .. } => vec![(LOCKOUTS, vec![("realm", realm.clone())])],
        IdpEvent::TokenIssued {
            realm, grant_type, ..
        } => vec![(
            TOKENS,
            vec![("realm", realm.clone()), ("grant", grant_type.clone())],
        )],
        IdpEvent::TokenRefreshed { realm, .. } => vec![(
            TOKENS,
            vec![("realm", realm.clone()), ("grant", "refresh_token".into())],
        )],
        IdpEvent::ClientAuthFailed { realm, .. } => vec![(
            TOKEN_FAILURES,
            vec![("realm", realm.clone()), ("reason", "client_auth".into())],
        )],
        IdpEvent::RefreshReuse { realm, .. } => vec![(
            TOKEN_FAILURES,
            vec![("realm", realm.clone()), ("reason", "refresh_reuse".into())],
        )],
        IdpEvent::CodeReplay { realm, .. } => vec![(
            TOKEN_FAILURES,
            vec![("realm", realm.clone()), ("reason", "code_replay".into())],
        )],
        IdpEvent::Logout { realm, .. } => vec![(LOGOUTS, vec![("realm", realm.clone())])],
        IdpEvent::Account {
            realm,
            action,
            outcome,
            ..
        } => {
            let mut v = vec![(
                ACCOUNT,
                vec![
                    ("realm", realm.clone()),
                    ("action", action.clone()),
                    ("outcome", outcome.clone()),
                ],
            )];
            let mfa = match action.as_str() {
                "mfa-verified" => Some("verified"),
                "mfa-failed" => Some("failed"),
                "mfa-enrolled" => Some("enrolled"),
                "mfa-removed" => Some("removed"),
                "recovery-code-used" => Some("recovery_code"),
                _ => None,
            };
            if let Some(r) = mfa {
                v.push((MFA, vec![("realm", realm.clone()), ("result", r.into())]));
            }
            v
        }
        _ => vec![],
    }
}

impl IdpEventSink for MetricsEventSink {
    fn emit(&self, e: IdpEvent) {
        for (name, labels) in counters_of(&e) {
            let labels: Vec<metrics::Label> = labels
                .into_iter()
                .map(|(k, v)| metrics::Label::new(k, v))
                .collect();
            metrics::counter!(name, labels).increment(1);
        }
        self.inner.emit(e);
    }
}

/// A back-channel logout attempt's outcome.
pub fn backchannel(outcome: &'static str) {
    metrics::counter!(BACKCHANNEL, "outcome" => outcome).increment(1);
}

fn endpoint_of(path: &str) -> &'static str {
    let Some(rest) = path.strip_prefix("/idp/") else {
        return "other";
    };
    let tail = rest.split_once('/').map(|x| x.1).unwrap_or("");
    match tail {
        "token" => "token",
        "authorize" => "authorize",
        "userinfo" => "userinfo",
        "introspect" => "introspect",
        "revoke" => "revoke",
        "login" | "account/login" => "login",
        t if t.starts_with("mfa") => "mfa",
        _ => "other",
    }
}

/// Middleware: request duration of `/idp/**` by endpoint.
pub async fn layer(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let endpoint = endpoint_of(req.uri().path());
    let start = Instant::now();
    let r = next.run(req).await;
    metrics::histogram!(DURATION, "endpoint" => endpoint).record(start.elapsed().as_secs_f64());
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_map_to_counters() {
        let e = IdpEvent::LoginFailed {
            realm: "r".into(),
            reason: "locked out".into(),
            username: None,
            client_id: None,
            ip: None,
        };
        let c = counters_of(&e);
        assert_eq!(c[0].0, LOGINS);
        assert_eq!(c[0].1[1].1, "locked");
        let mfa = IdpEvent::account("r", "mfa-verified", Some("u"), "0");
        let c = counters_of(&mfa);
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].0, MFA);
        assert_eq!(endpoint_of("/idp/demo/token"), "token");
        assert_eq!(endpoint_of("/idp/demo/mfa/setup"), "mfa");
        assert_eq!(endpoint_of("/fhir"), "other");
    }

    #[test]
    fn sink_counts_with_a_recorder() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let inner = Arc::new(helios_idp::events::MemoryEventSink::default());
        let sink = MetricsEventSink::new(inner.clone());
        metrics::with_local_recorder(&recorder, || {
            sink.emit(IdpEvent::LoginSucceeded {
                realm: "demo".into(),
                user_id: "u".into(),
                client_id: None,
                amr: vec!["pwd".into()],
                ip: None,
            });
            sink.emit(IdpEvent::account("demo", "mfa-failed", Some("u"), "4"));
            backchannel("delivered");
        });
        let text = handle.render();
        assert!(
            text.contains(r#"hfs_idp_logins_total{realm="demo",result="success"} 1"#),
            "{text}"
        );
        assert!(
            text.contains(r#"hfs_idp_mfa_total{realm="demo",result="failed"} 1"#),
            "{text}"
        );
        assert!(
            text.contains(r#"hfs_idp_backchannel_logouts_total{outcome="delivered"} 1"#),
            "{text}"
        );
        assert_eq!(inner.take().len(), 2, "events reach the inner sink");
    }
}
