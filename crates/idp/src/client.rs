//! OAuth clients of a realm: authentication method, grant types, redirect
//! URIs, SMART launch types and the scope policy.

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::IdpError;
use crate::keys::SigningAlg;
use crate::scope::ScopePolicy;

/// How a client authenticates at the token, introspection, revocation and
/// PAR endpoints (RFC 7591 §2 `token_endpoint_auth_method`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ClientAuth {
    /// Public client (`none`): native or browser app; PKCE is its only proof.
    /// SMART `client-public`.
    None,
    /// `client_secret_basic` / `client_secret_post`. SMART
    /// `client-confidential-symmetric`. The secret is stored as an argon2id
    /// hash (never recoverable, shown once at creation).
    ClientSecret { secret_hash: String },
    /// `private_key_jwt` (RFC 7523 §2.2, SMART `client-confidential-asymmetric`,
    /// Backend Services). Keys by URL (preferred, rotatable) or inline.
    PrivateKeyJwt {
        jwks_uri: Option<String>,
        jwks: Option<serde_json::Value>,
        /// Accepted assertion algorithms; empty = `RS384 ES384` (SMART
        /// requires at least one of the two) plus `RS256 ES256`.
        algs: Vec<SigningAlg>,
    },
    /// `tls_client_auth` / `self_signed_tls_client_auth` (RFC 8705), phase 3.
    TlsClientAuth {
        subject_dn: Option<String>,
        san_uri: Option<String>,
    },
}

impl ClientAuth {
    pub fn method_name(&self) -> &'static str {
        match self {
            ClientAuth::None => "none",
            ClientAuth::ClientSecret { .. } => "client_secret_basic",
            ClientAuth::PrivateKeyJwt { .. } => "private_key_jwt",
            ClientAuth::TlsClientAuth { .. } => "tls_client_auth",
        }
    }

    pub fn is_confidential(&self) -> bool {
        !matches!(self, ClientAuth::None)
    }
}

/// Grant types (RFC 7591 §2 `grant_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GrantType {
    #[serde(rename = "authorization_code")]
    AuthorizationCode,
    #[serde(rename = "refresh_token")]
    RefreshToken,
    #[serde(rename = "client_credentials")]
    ClientCredentials,
    /// RFC 8628, phase 2.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode,
    /// RFC 8693, phase 2.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    TokenExchange,
    /// RFC 7523 §2.1 JWT bearer authorization grant, phase 3.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:jwt-bearer")]
    JwtBearer,
}

/// SMART launch types a client may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LaunchType {
    /// SMART `launch-ehr` (launch parameter from the console's EHR launcher).
    Ehr,
    /// SMART `launch-standalone`.
    Standalone,
    /// Backend Services (client_credentials, no user).
    Backend,
}

/// When a client must use PKCE (RFC 7636).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PkcePolicy {
    /// S256 PKCE on every authorization request (SMART, OAuth 2.1; the
    /// default and the only choice for public clients).
    #[default]
    Required,
    /// Legacy RP compatibility, confidential clients only and set only by an
    /// administrator: PKCE is verified when the request carries a
    /// `code_challenge`, and may be omitted otherwise (OIDC Core code flow;
    /// RFC 9700 §2.1.1 accepts `nonce` for confidential OIDC clients). `plain`
    /// stays refused; a `code_verifier` without a challenge is refused.
    IfPresent,
}

impl PkcePolicy {
    pub fn is_required(&self) -> bool {
        *self == PkcePolicy::Required
    }
}

/// A registered client (the `hfs_idp_clients.spec` JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSpec {
    pub client_id: String,
    pub name: String,
    pub auth: ClientAuth,
    pub grant_types: Vec<GrantType>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub launch_types: Vec<LaunchType>,
    pub scopes: ScopePolicy,
    /// Skip the consent screen (first-party / trusted clients only; set by
    /// an admin, never by dynamic registration).
    #[serde(default)]
    pub trusted: bool,
    /// Require DPoP-bound tokens (RFC 9449), phase 2.
    #[serde(default)]
    pub require_dpop: bool,
    /// Require PAR (RFC 9126 §6 `require_pushed_authorization_requests`), phase 2.
    #[serde(default)]
    pub require_par: bool,
    /// OIDC Back-Channel Logout 1.0: the RP's logout endpoint. When a
    /// session the client got tokens in ends, the IdP POSTs a signed
    /// `logout_token` there (outbox with retries).
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// `backchannel_logout_session_required`: the logout token carries `sid`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backchannel_logout_session_required: bool,
    /// OIDC Front-Channel Logout 1.0: loaded in an iframe of the IdP's
    /// sign-out page (with `iss` and `sid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    /// Users of this client must sign in with a second factor.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_mfa: bool,
    /// Client roles (Keycloak `resource_access.{client}.roles`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<crate::realm::RoleDef>,
    /// Access token lifetime override (seconds; capped by the realm).
    #[serde(default)]
    pub access_token_ttl_secs: Option<u32>,
    #[serde(default)]
    pub disabled: bool,
    /// PKCE policy (default `required`).
    #[serde(default, skip_serializing_if = "PkcePolicy::is_required")]
    pub pkce: PkcePolicy,
    /// Admin-only redirect URI patterns with a trailing `/*` on the path
    /// (`https://app.example.org/cb/*`): Keycloak-style compatibility for
    /// migrated clients. Exact [`ClientSpec::redirect_uris`] stay the norm.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uri_patterns: Vec<String>,
    /// The same for `post_logout_redirect_uri`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uri_patterns: Vec<String>,
    /// Registered resources ([`crate::realm::ResourceServer::identifier`])
    /// this client may obtain tokens for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// Resource identifiers added to the `aud` of every access token this
    /// client receives (Keycloak's audience mapper). Each must also be in
    /// [`ClientSpec::resources`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub included_audiences: Vec<String>,
}

impl ClientSpec {
    /// Static consistency checks (run on create/update and on DCR).
    pub fn validate(&self) -> Result<(), IdpError> {
        if self.client_id.is_empty()
            || self.client_id.len() > 128
            || !self.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(IdpError::invalid(
                "clientId",
                "1-128 visible ASCII characters",
            ));
        }
        // Empty entries never match a request (split_scopes drops them):
        // tolerated, as clients registered before this check may carry one.
        for s in self.scopes.allowed.iter().filter(|s| !s.is_empty()) {
            if let Err(e) = crate::scope_catalog::check_syntax(s) {
                return Err(IdpError::invalid(
                    "scopes",
                    format!("{s:?} is not a valid scope: {}", e.message()),
                ));
            }
        }
        let uses_code = self.grant_types.contains(&GrantType::AuthorizationCode);
        if uses_code && self.redirect_uris.is_empty() {
            return Err(IdpError::invalid(
                "redirectUris",
                "required for authorization_code",
            ));
        }
        for u in &self.redirect_uris {
            validate_redirect_uri(u)?;
        }
        for u in &self.redirect_uri_patterns {
            validate_redirect_pattern("redirectUriPatterns", u)?;
        }
        for u in &self.post_logout_redirect_uri_patterns {
            validate_redirect_pattern("postLogoutRedirectUriPatterns", u)?;
        }
        if self.pkce == PkcePolicy::IfPresent && !self.auth.is_confidential() {
            return Err(IdpError::invalid(
                "pkce",
                "public clients must always use PKCE",
            ));
        }
        for d in self.scopes.defaults.iter() {
            if let Err(e) = crate::scope_catalog::check_syntax(d) {
                return Err(IdpError::invalid(
                    "scopes.defaults",
                    format!("{d:?} is not a valid scope: {}", e.message()),
                ));
            }
            if crate::scope::grant(std::slice::from_ref(d), &self.scopes)
                .granted
                .is_empty()
            {
                return Err(IdpError::invalid(
                    "scopes.defaults",
                    format!("{d:?} is not among the allowed scopes"),
                ));
            }
        }
        for r in &self.resources {
            if r.is_empty() || r.len() > 512 || !r.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(IdpError::invalid(
                    "resources",
                    "resource identifiers are 1-512 visible ASCII characters",
                ));
            }
        }
        if let Some(a) = self.included_audiences.iter().find(|a| {
            !self
                .resources
                .iter()
                .any(|r| crate::realm::same_audience(r, a))
        }) {
            return Err(IdpError::invalid(
                "includedAudiences",
                format!("{a:?} is not among the client's resources"),
            ));
        }
        if self.grant_types.contains(&GrantType::ClientCredentials) && !self.auth.is_confidential()
        {
            return Err(IdpError::invalid(
                "grantTypes",
                "client_credentials needs a confidential client",
            ));
        }
        if self.launch_types.contains(&LaunchType::Backend)
            && !matches!(self.auth, ClientAuth::PrivateKeyJwt { .. })
        {
            return Err(IdpError::invalid(
                "auth",
                "SMART Backend Services clients SHALL use private_key_jwt",
            ));
        }
        for (field, uri) in [
            ("backchannelLogoutUri", &self.backchannel_logout_uri),
            ("frontchannelLogoutUri", &self.frontchannel_logout_uri),
        ] {
            if let Some(u) = uri {
                validate_logout_uri(field, u)?;
            }
        }
        for (i, r) in self.roles.iter().enumerate() {
            crate::realm::check_role_name(&format!("roles[{i}].name"), &r.name)?;
            if self.roles[..i].iter().any(|o| o.name == r.name) {
                return Err(IdpError::invalid(
                    &format!("roles[{i}].name"),
                    format!("role {:?} is defined twice", r.name),
                ));
            }
            for c in &r.composites {
                if c == &r.name || c == &format!("{}:{}", self.client_id, r.name) {
                    return Err(IdpError::invalid(
                        &format!("roles[{i}].composites"),
                        "a role cannot contain itself",
                    ));
                }
            }
        }
        if let ClientAuth::PrivateKeyJwt { jwks_uri, jwks, .. } = &self.auth {
            match (jwks_uri, jwks) {
                (Some(_), Some(_)) | (None, None) => {
                    return Err(IdpError::invalid("auth", "exactly one of jwksUri / jwks"));
                }
                (Some(u), None) => {
                    let url = Url::parse(u)
                        .map_err(|_| IdpError::invalid("auth.jwksUri", "not a URL"))?;
                    if url.scheme() != "https" {
                        return Err(IdpError::invalid("auth.jwksUri", "must be https"));
                    }
                }
                (None, Some(j)) => {
                    if !j.get("keys").is_some_and(|k| k.is_array()) {
                        return Err(IdpError::invalid("auth.jwks", "must be a JWK Set"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Exact redirect URI matching (RFC 9700 §4.1.3, OAuth 2.1 §2.3.1), with
    /// the single exception of the port of a loopback IP redirect for
    /// native apps (RFC 8252 §7.3).
    ///
    /// `localhost` is treated as a loopback host too (RFC 8252 §8.3 calls it
    /// NOT RECOMMENDED, but Keycloak-era dev RPs use it), and the admin-only
    /// [`ClientSpec::redirect_uri_patterns`] are tried last.
    pub fn redirect_uri_allowed(&self, presented: &str) -> bool {
        self.redirect_uris
            .iter()
            .any(|r| redirect_matches(r, presented))
            || self
                .redirect_uri_patterns
                .iter()
                .any(|p| pattern_matches(p, presented))
    }

    /// Whether `uri` is a registered post-logout redirect URI (exact, or one
    /// of the admin-only patterns).
    pub fn post_logout_uri_allowed(&self, uri: &str) -> bool {
        self.post_logout_redirect_uris.iter().any(|r| r == uri)
            || self
                .post_logout_redirect_uri_patterns
                .iter()
                .any(|p| pattern_matches(p, uri))
    }

    /// Whether the client may obtain tokens for the registered resource `id`.
    pub fn may_use_resource(&self, id: &str) -> bool {
        self.resources
            .iter()
            .any(|r| crate::realm::same_audience(r, id))
    }
}

/// A logout URI (back- or front-channel): absolute http(s), no fragment;
/// plain http only for loopback hosts.
pub fn validate_logout_uri(field: &str, u: &str) -> Result<(), IdpError> {
    let url = Url::parse(u)
        .map_err(|_| IdpError::invalid(field, format!("{u:?} is not an absolute URL")))?;
    if url.fragment().is_some() {
        return Err(IdpError::invalid(field, "must not contain a fragment"));
    }
    match url.scheme() {
        "https" => Ok(()),
        // Server-to-server: plain http is the RP's choice (Keycloak allows
        // it); a browser iframe needs https except on loopback.
        "http" if field == "backchannelLogoutUri" || is_loopback_host(&url) => Ok(()),
        _ => Err(IdpError::invalid(
            field,
            "must be https (http only for localhost)",
        )),
    }
}

fn is_loopback_ip_host(u: &Url) -> bool {
    matches!(u.host_str(), Some("127.0.0.1") | Some("[::1]"))
}

fn is_loopback_host(u: &Url) -> bool {
    is_loopback_ip_host(u) || u.host_str() == Some("localhost")
}

/// Registration-time redirect URI rules: absolute, no fragment (RFC 6749
/// §3.1.2), https — except loopback http (`127.0.0.1`, `[::1]` and
/// `localhost`, RFC 8252 §7.3/§8.3) and private-use schemes with a dot
/// (RFC 8252 §7.1) — no wildcards.
pub fn validate_redirect_uri(u: &str) -> Result<(), IdpError> {
    let url = Url::parse(u)
        .map_err(|_| IdpError::invalid("redirectUris", format!("{u:?} is not an absolute URL")))?;
    if url.fragment().is_some() {
        return Err(IdpError::invalid(
            "redirectUris",
            "must not contain a fragment",
        ));
    }
    if u.contains('*') {
        return Err(IdpError::invalid(
            "redirectUris",
            "wildcards are not allowed",
        ));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(&url) => Ok(()),
        "http" => Err(IdpError::invalid(
            "redirectUris",
            "http is only allowed for 127.0.0.1 / [::1] / localhost loopback redirects",
        )),
        s if s.contains('.') => Ok(()),
        _ => Err(IdpError::invalid(
            "redirectUris",
            "custom schemes must be reverse-domain (RFC 8252 §7.1)",
        )),
    }
}

/// Admin-only redirect URI pattern: `https://host[:port]/path/*` (or
/// `http://` on a loopback host): one `*`, last, right after a `/`; no
/// wildcard in the scheme, host or port; no query or fragment.
pub fn validate_redirect_pattern(field: &str, p: &str) -> Result<(), IdpError> {
    let Some(prefix) = p.strip_suffix('*') else {
        return Err(IdpError::invalid(field, format!("{p:?} must end with /*")));
    };
    if prefix.contains('*') || !prefix.ends_with('/') {
        return Err(IdpError::invalid(
            field,
            format!("{p:?}: the only wildcard allowed is a trailing /* on the path"),
        ));
    }
    let url = Url::parse(prefix)
        .map_err(|_| IdpError::invalid(field, format!("{p:?} is not an absolute URL")))?;
    if url.as_str() != prefix {
        return Err(IdpError::invalid(
            field,
            format!(
                "{p:?} is not in canonical form (expected {}*)",
                url.as_str()
            ),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(IdpError::invalid(
            field,
            format!("{p:?} must not contain a query, fragment or user name"),
        ));
    }
    match url.scheme() {
        "https" if url.host_str().is_some() => Ok(()),
        "http" if is_loopback_host(&url) => Ok(()),
        _ => Err(IdpError::invalid(
            field,
            format!("{p:?}: patterns must be https (or http on a loopback host)"),
        )),
    }
}

/// Whether `presented` falls under the pattern `prefix/*`. The presented
/// URI must be canonical (it serializes back to itself, so no parser
/// differential), carry no user info or fragment, and its path must not
/// contain dot segments, encoded or not.
fn pattern_matches(pattern: &str, presented: &str) -> bool {
    let Some(prefix) = pattern.strip_suffix('*') else {
        return false;
    };
    let Ok(u) = Url::parse(presented) else {
        return false;
    };
    if u.as_str() != presented
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return false;
    }
    let path = u.path().to_ascii_lowercase();
    if path.contains("/../")
        || path.contains("/./")
        || path.contains("%2e")
        || path.contains("%2f")
        || path.contains('\\')
    {
        return false;
    }
    presented.starts_with(prefix)
}

fn redirect_matches(registered: &str, presented: &str) -> bool {
    if registered == presented {
        return true;
    }
    let (Ok(r), Ok(p)) = (Url::parse(registered), Url::parse(presented)) else {
        return false;
    };
    if r.scheme() == "http" && is_loopback_host(&r) && r.port().is_none() {
        // Any port, everything else identical.
        let mut p2 = p.clone();
        if p2.set_port(None).is_err() {
            return false;
        }
        return p2.as_str() == r.as_str() && p.scheme() == "http";
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public_client() -> ClientSpec {
        ClientSpec {
            client_id: "app".into(),
            name: "App".into(),
            auth: ClientAuth::None,
            grant_types: vec![GrantType::AuthorizationCode],
            redirect_uris: vec![
                "https://app.example.org/cb".into(),
                "http://127.0.0.1/cb".into(),
                "org.example.app:/cb".into(),
            ],
            post_logout_redirect_uris: vec![],
            launch_types: vec![LaunchType::Standalone],
            scopes: ScopePolicy::default(),
            trusted: false,
            require_dpop: false,
            require_par: false,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            frontchannel_logout_uri: None,
            require_mfa: false,
            roles: vec![],
            access_token_ttl_secs: None,
            disabled: false,
            pkce: PkcePolicy::Required,
            redirect_uri_patterns: vec![],
            post_logout_redirect_uri_patterns: vec![],
            resources: vec![],
            included_audiences: vec![],
        }
    }

    #[test]
    fn exact_match_only() {
        let c = public_client();
        c.validate().unwrap();
        assert!(c.redirect_uri_allowed("https://app.example.org/cb"));
        assert!(!c.redirect_uri_allowed("https://app.example.org/cb/"));
        assert!(!c.redirect_uri_allowed("https://app.example.org/cb?x=1"));
        assert!(!c.redirect_uri_allowed("https://app.example.org.evil/cb"));
        assert!(!c.redirect_uri_allowed("https://APP.example.org/cb2"));
        assert!(c.redirect_uri_allowed("org.example.app:/cb"));
    }

    #[test]
    fn loopback_port_varies() {
        let c = public_client();
        assert!(c.redirect_uri_allowed("http://127.0.0.1:51234/cb"));
        assert!(!c.redirect_uri_allowed("http://127.0.0.1:51234/other"));
        assert!(!c.redirect_uri_allowed("https://127.0.0.1:51234/cb"));
    }

    #[test]
    fn registration_rules() {
        assert!(validate_redirect_uri("https://a.example/cb").is_ok());
        assert!(validate_redirect_uri("https://a.example/cb#x").is_err());
        assert!(validate_redirect_uri("http://a.example/cb").is_err());
        assert!(validate_redirect_uri("http://localhost/cb").is_ok());
        assert!(validate_redirect_uri("http://localhost:3000/api/auth/cb").is_ok());
        assert!(validate_redirect_uri("http://localhost.evil.example/cb").is_err());
        assert!(validate_redirect_uri("myapp:/cb").is_err());
        assert!(validate_redirect_uri("https://*.example/cb").is_err());
        assert!(validate_redirect_uri("/relative").is_err());
    }

    #[test]
    fn localhost_any_port() {
        let mut c = public_client();
        c.redirect_uris = vec!["http://localhost/callback".into()];
        c.validate().unwrap();
        assert!(c.redirect_uri_allowed("http://localhost/callback"));
        assert!(c.redirect_uri_allowed("http://localhost:8765/callback"));
        assert!(!c.redirect_uri_allowed("http://localhost:8765/callback2"));
        assert!(!c.redirect_uri_allowed("https://localhost:8765/callback"));
        assert!(!c.redirect_uri_allowed("http://127.0.0.1:8765/callback"));
        // A registered port is exact.
        c.redirect_uris = vec!["http://localhost:8765/callback".into()];
        assert!(c.redirect_uri_allowed("http://localhost:8765/callback"));
        assert!(!c.redirect_uri_allowed("http://localhost:8766/callback"));
    }

    #[test]
    fn redirect_patterns() {
        for bad in [
            "https://app.example.org/*x",
            "https://app.example.org/cb*",
            "https://*.example.org/*",
            "https://app.example.org/a/*/b/*",
            "https://app.example.org/cb/?x=1*",
            "http://app.example.org/*",
            "org.example.app:/*",
            "https://app.example.org/a/../b/*",
            "https://user@app.example.org/*",
            "https://app.example.org/cb",
        ] {
            assert!(
                validate_redirect_pattern("redirectUriPatterns", bad).is_err(),
                "{bad}"
            );
        }
        for ok in [
            "https://app.example.org/*",
            "https://app.example.org/cb/*",
            "https://app.example.org:8443/cb/*",
            "http://localhost:3000/*",
        ] {
            validate_redirect_pattern("redirectUriPatterns", ok).unwrap();
        }
        let mut c = public_client();
        c.redirect_uri_patterns = vec!["https://hfs.example.org/app/*".into()];
        c.validate().unwrap();
        assert!(c.redirect_uri_allowed("https://hfs.example.org/app/cb"));
        assert!(c.redirect_uri_allowed("https://hfs.example.org/app/a/b?x=1"));
        assert!(c.redirect_uri_allowed("https://hfs.example.org/app/"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/app"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/application"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/other/cb"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org.evil/app/cb"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org:444/app/cb"));
        assert!(!c.redirect_uri_allowed("http://hfs.example.org/app/cb"));
        assert!(!c.redirect_uri_allowed("https://evil@hfs.example.org/app/cb"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/app/cb#f"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/app/../admin"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/app/%2e%2e/admin"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/app/%2E%2E/admin"));
        assert!(!c.redirect_uri_allowed("https://hfs.example.org/app/a%2fb"));
        assert!(!c.redirect_uri_allowed("https://HFS.example.org/app/cb"));
        // Exact URIs are unaffected; post-logout patterns are separate.
        assert!(c.redirect_uri_allowed("https://app.example.org/cb"));
        assert!(!c.post_logout_uri_allowed("https://hfs.example.org/app/bye"));
        c.post_logout_redirect_uri_patterns = vec!["https://hfs.example.org/app/*".into()];
        assert!(c.post_logout_uri_allowed("https://hfs.example.org/app/bye"));
    }

    #[test]
    fn pkce_if_present_only_for_confidential() {
        let mut c = public_client();
        c.pkce = PkcePolicy::IfPresent;
        assert!(c.validate().is_err());
        c.auth = ClientAuth::ClientSecret {
            secret_hash: "$argon2id$...".into(),
        };
        c.validate().unwrap();
        // Default is required and is not serialized (old JSON stays as is).
        c.pkce = PkcePolicy::Required;
        let j = serde_json::to_value(&c).unwrap();
        assert!(j.get("pkce").is_none());
        assert!(j.get("resources").is_none());
        c.pkce = PkcePolicy::IfPresent;
        let j = serde_json::to_value(&c).unwrap();
        assert_eq!(j["pkce"], "if-present");
        let back: ClientSpec = serde_json::from_value(j).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn default_scopes_must_be_allowed() {
        let mut c = public_client();
        c.scopes.allowed = vec!["openid".into(), "user/*.rs".into(), "api.read".into()];
        c.scopes.defaults = vec!["openid".into(), "user/Patient.rs".into(), "api.read".into()];
        c.validate().unwrap();
        c.scopes.defaults.push("api.write".into());
        let e = c.validate().unwrap_err().to_string();
        assert!(e.contains("api.write"), "{e}");
    }

    #[test]
    fn included_audiences_need_the_resource() {
        let mut c = public_client();
        c.included_audiences = vec!["hfs-api".into()];
        assert!(c.validate().is_err());
        c.resources = vec!["hfs-api".into()];
        c.validate().unwrap();
        assert!(c.may_use_resource("hfs-api"));
        assert!(!c.may_use_resource("other"));
    }

    #[test]
    fn scopes_are_checked_on_save() {
        let mut c = public_client();
        c.scopes.allowed = vec![
            "openid".into(),
            "patient/Observation.rs?category=laboratory".into(),
        ];
        c.validate().unwrap();
        c.scopes.allowed.push("patient/observation.read".into());
        let e = c.validate().unwrap_err().to_string();
        assert!(e.contains("patient/observation.read"), "{e}");
    }

    #[test]
    fn backend_clients_need_private_key_jwt() {
        let mut c = public_client();
        c.grant_types = vec![GrantType::ClientCredentials];
        assert!(c.validate().is_err());
        c.launch_types = vec![LaunchType::Backend];
        c.auth = ClientAuth::ClientSecret {
            secret_hash: "$argon2id$...".into(),
        };
        assert!(c.validate().is_err());
        c.auth = ClientAuth::PrivateKeyJwt {
            jwks_uri: Some("https://app.example.org/jwks.json".into()),
            jwks: None,
            algs: vec![],
        };
        c.validate().unwrap();
        c.auth = ClientAuth::PrivateKeyJwt {
            jwks_uri: Some("http://app.example.org/jwks.json".into()),
            jwks: None,
            algs: vec![],
        };
        assert!(c.validate().is_err());
    }
}
