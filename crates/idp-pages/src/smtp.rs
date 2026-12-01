//! The SMTP [`Mailer`] (lettre) of the account e-mail flows, and the
//! resolution of a realm's SMTP target (its own server with the sealed
//! password, else the server-wide `HFS_IDP_SMTP_*`). Errors never carry
//! credentials.

use std::time::Duration;

use async_trait::async_trait;
use helios_idp::mail::{Email, Mailer, SmtpTarget};
use helios_idp::realm::SmtpEncryption;
use helios_idp::runtime::{IdpRuntime, RealmRuntime};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

/// Sends through SMTP (a new connection per message: account mail is rare).
#[derive(Debug, Default, Clone, Copy)]
pub struct SmtpMailer;

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, t: &SmtpTarget, e: Email) -> Result<(), String> {
        let builder = match t.encryption {
            SmtpEncryption::None => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(t.host.clone())
            }
            SmtpEncryption::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&t.host)
                    .map_err(|e| format!("SMTP STARTTLS setup: {e}"))?
            }
            SmtpEncryption::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&t.host)
                .map_err(|e| format!("SMTP TLS setup: {e}"))?,
        };
        let mut builder = builder.port(t.port).timeout(Some(Duration::from_secs(20)));
        if let (Some(u), Some(p)) = (&t.username, &t.password) {
            builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
        }
        let from: Mailbox = match &t.from_name {
            Some(n) => format!("{n} <{}>", t.from),
            None => t.from.clone(),
        }
        .parse()
        .map_err(|_| "invalid sender address".to_string())?;
        let to: Mailbox =
            e.to.parse()
                .map_err(|_| "invalid recipient address".to_string())?;
        let msg = Message::builder()
            .from(from)
            .to(to)
            .subject(e.subject)
            .multipart(MultiPart::alternative_plain_html(e.text, e.html))
            .map_err(|e| format!("building the message: {e}"))?;
        builder.build().send(msg).await.map(|_| ()).map_err(|e| {
            // lettre's error text names the server reply, not the password.
            format!("SMTP: {e}")
        })
    }
}

/// The SMTP target of `realm`: its own settings (password unsealed with
/// the key ring), else the server-wide ones. `None` = no mail possible.
pub fn target_for(
    rt: &IdpRuntime,
    realm: &RealmRuntime,
    server: Option<&helios_idp::mail::ServerSmtp>,
) -> Option<SmtpTarget> {
    match &realm.spec.account.smtp {
        Some(s) => {
            let password = match &s.password {
                Some(sealed) => {
                    let ring = rt.key_ring()?;
                    match ring.open(sealed, &helios_idp::realm::smtp_password_aad(&realm.id)) {
                        Ok(p) => Some(String::from_utf8_lossy(p.expose()).into_owned()),
                        Err(e) => {
                            tracing::error!(realm = %realm.spec.name.as_str(), error = %e, "idp: the realm SMTP password cannot be opened");
                            return None;
                        }
                    }
                }
                None => None,
            };
            Some(SmtpTarget {
                host: s.host.clone(),
                port: s.port,
                encryption: s.encryption,
                username: s.username.clone(),
                password,
                from: s.from.clone(),
                from_name: s
                    .from_name
                    .clone()
                    .or_else(|| Some(realm.spec.display_name.clone())),
            })
        }
        None => server.map(|s| {
            let mut t = s.0.clone();
            if t.from_name.is_none() {
                t.from_name = Some(realm.spec.display_name.clone());
            }
            t
        }),
    }
}
