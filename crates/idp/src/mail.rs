//! E-mail of the account flows (P1.3): the message model, the [`Mailer`]
//! contract and the server-wide SMTP settings.
//!
//! The SMTP transport itself lives in `helios-idp-pages` (lettre); this
//! crate stays free of network code. A realm uses its own
//! [`crate::realm::SmtpSettings`] when set, else the server-wide
//! `HFS_IDP_SMTP_*` variables ([`ServerSmtp::from_env`]). Passwords are
//! never logged: [`ServerSmtp`] and [`SmtpTarget`] redact them in `Debug`.

use async_trait::async_trait;

use crate::realm::SmtpEncryption;

/// One outgoing message (plain text and HTML alternatives).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Where and how to send (resolved for one realm).
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpTarget {
    pub host: String,
    pub port: u16,
    pub encryption: SmtpEncryption,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: String,
    pub from_name: Option<String>,
}

impl std::fmt::Debug for SmtpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("from", &self.from)
            .finish()
    }
}

/// Sends messages. Errors are short and carry no credentials.
#[async_trait]
pub trait Mailer: Send + Sync + 'static {
    async fn send(&self, target: &SmtpTarget, email: Email) -> Result<(), String>;
}

/// Keeps messages in memory (tests).
#[derive(Default)]
pub struct MemoryMailer(pub std::sync::Mutex<Vec<(SmtpTarget, Email)>>);

#[async_trait]
impl Mailer for MemoryMailer {
    async fn send(&self, target: &SmtpTarget, email: Email) -> Result<(), String> {
        self.0
            .lock()
            .expect("poisoned")
            .push((target.clone(), email));
        Ok(())
    }
}

impl MemoryMailer {
    pub fn take(&self) -> Vec<Email> {
        std::mem::take(&mut *self.0.lock().expect("poisoned"))
            .into_iter()
            .map(|(_, e)| e)
            .collect()
    }
}

/// Server-wide SMTP settings (`HFS_IDP_SMTP_*`).
///
/// | variable | meaning |
/// |---|---|
/// | `HFS_IDP_SMTP_HOST` | relay host (unset: no server-wide SMTP) |
/// | `HFS_IDP_SMTP_PORT` | port (default 587, 465 for `tls`, 25 for `none`) |
/// | `HFS_IDP_SMTP_ENCRYPTION` | `starttls` (default), `tls`, `none` |
/// | `HFS_IDP_SMTP_USERNAME` / `HFS_IDP_SMTP_PASSWORD` | credentials |
/// | `HFS_IDP_SMTP_FROM` | sender address (required with a host) |
/// | `HFS_IDP_SMTP_FROM_NAME` | sender display name |
#[derive(Clone, PartialEq, Eq)]
pub struct ServerSmtp(pub SmtpTarget);

impl std::fmt::Debug for ServerSmtp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl ServerSmtp {
    /// Reads the variables through `get` (testable). `Ok(None)` when no
    /// host is set; `Err` on an inconsistent configuration.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let v = |k: &str| {
            get(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let Some(host) = v("HFS_IDP_SMTP_HOST") else {
            return Ok(None);
        };
        let encryption = match v("HFS_IDP_SMTP_ENCRYPTION").as_deref() {
            None | Some("starttls") => SmtpEncryption::Starttls,
            Some("tls") => SmtpEncryption::Tls,
            Some("none") => SmtpEncryption::None,
            Some(o) => {
                return Err(format!(
                    "HFS_IDP_SMTP_ENCRYPTION={o:?}: starttls, tls or none"
                ));
            }
        };
        let port = match v("HFS_IDP_SMTP_PORT") {
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| "HFS_IDP_SMTP_PORT must be 1..65535".to_string())?,
            None => match encryption {
                SmtpEncryption::Starttls => 587,
                SmtpEncryption::Tls => 465,
                SmtpEncryption::None => 25,
            },
        };
        let from = v("HFS_IDP_SMTP_FROM")
            .filter(|f| looks_like_address(f))
            .ok_or_else(|| "HFS_IDP_SMTP_FROM must be an e-mail address".to_string())?;
        Ok(Some(Self(SmtpTarget {
            host,
            port,
            encryption,
            username: v("HFS_IDP_SMTP_USERNAME"),
            password: get("HFS_IDP_SMTP_PASSWORD").filter(|p| !p.is_empty()),
            from,
            from_name: v("HFS_IDP_SMTP_FROM_NAME"),
        })))
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }
}

/// A cheap syntactic check of an e-mail address (one `@`, a dot in the
/// domain, no spaces or angle brackets, ≤ 254 bytes).
pub fn looks_like_address(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && s.len() <= 254
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';'))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Builds a message with one action link. `lines` are paragraphs before
/// the link (already localised plain text).
pub fn action_email(
    to: &str,
    subject: &str,
    greeting: &str,
    lines: &[String],
    link_label: &str,
    link: &str,
    footer: &str,
) -> Email {
    let mut text = format!("{greeting}\n\n");
    for l in lines {
        text.push_str(l);
        text.push_str("\n\n");
    }
    text.push_str(&format!("{link_label}:\n{link}\n\n{footer}\n"));
    let mut html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;line-height:1.5\"><p>{}</p>",
        esc(greeting)
    );
    for l in lines {
        html.push_str(&format!("<p>{}</p>", esc(l)));
    }
    html.push_str(&format!(
        "<p><a href=\"{}\">{}</a></p><p style=\"color:#666;font-size:90%\">{}</p></body></html>",
        esc(link),
        esc(link_label),
        esc(footer)
    ));
    Email {
        to: to.to_string(),
        subject: subject.to_string(),
        text,
        html,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_settings() {
        let none = ServerSmtp::from_lookup(|_| None).unwrap();
        assert!(none.is_none());
        let get = |k: &str| {
            match k {
                "HFS_IDP_SMTP_HOST" => Some("mail.example.org"),
                "HFS_IDP_SMTP_FROM" => Some("no-reply@example.org"),
                "HFS_IDP_SMTP_PASSWORD" => Some("hunter2"),
                "HFS_IDP_SMTP_ENCRYPTION" => Some("tls"),
                _ => None,
            }
            .map(String::from)
        };
        let s = ServerSmtp::from_lookup(get).unwrap().unwrap();
        assert_eq!(s.0.port, 465);
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(dbg.contains("[redacted]"));
        let bad = |k: &str| (k == "HFS_IDP_SMTP_HOST").then(|| "h".to_string());
        assert!(ServerSmtp::from_lookup(bad).is_err(), "FROM missing");
    }

    #[test]
    fn addresses_and_messages() {
        assert!(looks_like_address("a@b.org"));
        for bad in [
            "",
            "a",
            "a@b",
            "a@.b",
            "a b@c.org",
            "<a@b.org>",
            "a@b.org,c@d.org",
        ] {
            assert!(!looks_like_address(bad), "{bad}");
        }
        let e = action_email(
            "a@b.org",
            "Reset",
            "Hello <Al>",
            &["Line".into()],
            "Reset",
            "https://h/x?t=1&u=2",
            "Ignore",
        );
        assert!(e.html.contains("Hello &lt;Al&gt;"));
        assert!(e.html.contains("href=\"https://h/x?t=1&amp;u=2\""));
        assert!(e.text.contains("https://h/x?t=1&u=2"));
    }
}
