//! Hosted pages of the built-in authorization server
//! (docs/design/authorization-server.md, packages I4 and I8).
//!
//! Between `/idp/{realm}/authorize` (protocol, `crates/idp-server`) and the
//! redirect back to the app sit the interactive steps a person sees: sign
//! in, pick a patient, approve the requested access. This crate serves them
//! (`/idp/{realm}/login`, `/select-patient`, `/consent`, `/logout`,
//! `/account/apps`), with the console's design system, and the controls
//! around them: CSRF ([`csrf`]), CSP and clickjacking headers
//! ([`security`]), lockout, rate limits ([`limits`]) and BALP AuditEvents
//! ([`audit`]).

pub mod account;
pub mod audit;
pub mod backchannel;
pub mod csrf;
pub mod directory;
pub mod email_flows;
pub mod i18n;
pub mod limits;
pub mod lockout;
pub mod metrics;
pub mod mfa_pages;
pub mod pages;
pub mod scopes;
pub mod security;
pub mod smtp;
pub mod webauthn_pages;

pub use pages::{MailSetup, Pages, PagesConfig, router};
