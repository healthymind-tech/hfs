//! Security events of the authorization server (design §10.1). The audit
//! package (I8, `helios-idp-pages`) implements [`IdpEventSink`] with BALP
//! AuditEvents; [`TracingEventSink`] logs, [`NoopEventSink`] drops.
//! Events never carry token values, secrets or assertions — only
//! identifiers (client, subject, grant id, token `jti`).
//!
//! `ip` is the client address as seen by the server (after the trusted
//! proxy), when known.

use serde::Serialize;

/// One event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum IdpEvent {
    LoginSucceeded {
        realm: String,
        user_id: String,
        client_id: Option<String>,
        amr: Vec<String>,
        ip: Option<String>,
    },
    LoginFailed {
        realm: String,
        /// Internal only (never shown): e.g. "unknown user", "bad password", "locked".
        reason: String,
        username: Option<String>,
        client_id: Option<String>,
        ip: Option<String>,
    },
    Logout {
        realm: String,
        user_id: Option<String>,
        client_id: Option<String>,
        ip: Option<String>,
    },
    ConsentGranted {
        realm: String,
        user_id: String,
        client_id: String,
        endpoint: String,
        scopes: Vec<String>,
        /// Patient in context (BALP AuthZconsent patient entity).
        patient: Option<String>,
        /// Whether the consent was stored for later requests.
        remembered: bool,
        ip: Option<String>,
    },
    ConsentDenied {
        realm: String,
        user_id: String,
        client_id: String,
        endpoint: String,
        ip: Option<String>,
    },
    LockedOut {
        realm: String,
        username: Option<String>,
        until_unix: i64,
        ip: Option<String>,
    },
    ConsentWithdrawn {
        realm: String,
        user_id: String,
        client_id: String,
        endpoint: Option<String>,
        ip: Option<String>,
    },
    /// Tokens issued at the token endpoint (authorization_code,
    /// client_credentials).
    TokenIssued {
        realm: String,
        client_id: String,
        subject: String,
        scope: String,
        aud: Vec<String>,
        gid: String,
        jti: String,
        grant_type: String,
        /// Patient in the launch context, if any.
        patient: Option<String>,
        ip: Option<String>,
    },
    /// Tokens issued from a refresh token (rotation).
    TokenRefreshed {
        realm: String,
        client_id: String,
        subject: String,
        scope: String,
        gid: String,
        jti: String,
        ip: Option<String>,
    },
    TokenRevoked {
        realm: String,
        client_id: String,
        gid: String,
        ip: Option<String>,
    },
    /// A rotated refresh token came back: family and grant revoked.
    RefreshReuse {
        realm: String,
        client_id: String,
        family: String,
        ip: Option<String>,
    },
    /// A redeemed authorization code came back: its grant was revoked.
    CodeReplay {
        realm: String,
        client_id: String,
        ip: Option<String>,
    },
    ClientAuthFailed {
        realm: String,
        client_id: Option<String>,
        /// Internal only (the client sees a generic `invalid_client`).
        reason: String,
        ip: Option<String>,
    },
    KeyRotated {
        realm: String,
        kid: String,
        /// `created`, `promoted`, `retired`, `emergency`, `imported`.
        action: String,
    },
    /// The FHIR resources a user may access changed in bulk (console
    /// resource-access editor, `/admin/idp/…/users/{user}/links`).
    UserAccessChanged {
        realm: String,
        user_id: String,
        /// Console user or API caller (`local:admin`, `oidc:…`).
        actor: String,
        /// `add`, `remove`, `replace`, `patch`, `undo`.
        action: String,
        added: usize,
        removed: usize,
        changed: usize,
        /// Entries after the change.
        total: usize,
    },
    /// Account, second-factor and session events (P1): `action` is one of
    /// [`account_action`]'s constants. `outcome` uses the AuditEvent codes
    /// (`0` success, `4` minor failure, `8` serious failure).
    Account {
        realm: String,
        action: String,
        user_id: Option<String>,
        client_id: Option<String>,
        /// `user`, `system`, or the console/API administrator.
        actor: Option<String>,
        outcome: String,
        /// Short detail (method, reason, attempt count); never a secret.
        detail: Option<String>,
        ip: Option<String>,
    },
}

/// `action` values of [`IdpEvent::Account`].
pub mod account_action {
    pub const MFA_VERIFIED: &str = "mfa-verified";
    pub const MFA_FAILED: &str = "mfa-failed";
    pub const MFA_ENROLLED: &str = "mfa-enrolled";
    pub const MFA_REMOVED: &str = "mfa-removed";
    pub const RECOVERY_CODE_USED: &str = "recovery-code-used";
    pub const PASSWORD_CHANGED: &str = "password-changed";
    pub const PASSWORD_REHASHED: &str = "password-rehashed";
    pub const RESET_REQUESTED: &str = "password-reset-requested";
    pub const PASSWORD_RESET: &str = "password-reset";
    pub const VERIFY_SENT: &str = "email-verification-sent";
    pub const EMAIL_VERIFIED: &str = "email-verified";
    pub const PROFILE_UPDATED: &str = "profile-updated";
    pub const REGISTERED: &str = "user-registered";
    pub const SESSION_REVOKED: &str = "session-revoked";
    pub const BACKCHANNEL_LOGOUT: &str = "backchannel-logout";
    pub const MAIL_FAILED: &str = "mail-failed";
    pub const ADMIN_CHANGE: &str = "admin-change";
}

impl IdpEvent {
    /// An [`IdpEvent::Account`] with the common fields.
    pub fn account(realm: &str, action: &str, user_id: Option<&str>, outcome: &str) -> Self {
        IdpEvent::Account {
            realm: realm.to_string(),
            action: action.to_string(),
            user_id: user_id.map(String::from),
            client_id: None,
            actor: None,
            outcome: outcome.to_string(),
            detail: None,
            ip: None,
        }
    }

    /// Builder helpers for [`IdpEvent::Account`] (no-ops on other events).
    pub fn with_ip(mut self, v: Option<String>) -> Self {
        if let IdpEvent::Account { ip, .. } = &mut self {
            *ip = v;
        }
        self
    }
    pub fn with_detail(mut self, v: impl Into<String>) -> Self {
        if let IdpEvent::Account { detail, .. } = &mut self {
            *detail = Some(v.into());
        }
        self
    }
    pub fn with_actor(mut self, v: impl Into<String>) -> Self {
        if let IdpEvent::Account { actor, .. } = &mut self {
            *actor = Some(v.into());
        }
        self
    }
    pub fn with_client(mut self, v: Option<String>) -> Self {
        if let IdpEvent::Account { client_id, .. } = &mut self {
            *client_id = v;
        }
        self
    }
}

/// Receives events. Synchronous and fire-and-forget: implementations
/// buffer and return; they must never block a request.
pub trait IdpEventSink: Send + Sync + 'static {
    fn emit(&self, e: IdpEvent);
}

/// Drops every event.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEventSink;

impl IdpEventSink for NoopEventSink {
    fn emit(&self, _e: IdpEvent) {}
}

/// Logs events (security alerts at `warn`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingEventSink;

impl IdpEventSink for TracingEventSink {
    fn emit(&self, e: IdpEvent) {
        let json = serde_json::to_string(&e).unwrap_or_default();
        match e {
            IdpEvent::CodeReplay { .. }
            | IdpEvent::RefreshReuse { .. }
            | IdpEvent::ClientAuthFailed { .. }
            | IdpEvent::LoginFailed { .. }
            | IdpEvent::LockedOut { .. } => {
                tracing::warn!(target: "helios_idp::events", "{json}")
            }
            IdpEvent::Account { ref outcome, .. } if outcome != "0" => {
                tracing::warn!(target: "helios_idp::events", "{json}")
            }
            _ => tracing::info!(target: "helios_idp::events", "{json}"),
        }
    }
}

/// Collects events in memory (tests).
#[derive(Debug, Default)]
pub struct MemoryEventSink(pub std::sync::Mutex<Vec<IdpEvent>>);

impl IdpEventSink for MemoryEventSink {
    fn emit(&self, e: IdpEvent) {
        self.0.lock().expect("poisoned").push(e);
    }
}

impl MemoryEventSink {
    pub fn take(&self) -> Vec<IdpEvent> {
        std::mem::take(&mut *self.0.lock().expect("poisoned"))
    }
}
