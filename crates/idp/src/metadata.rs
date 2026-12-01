//! Discovery documents derived from a realm spec (design §5.3):
//!
//! * `{issuer}/.well-known/openid-configuration` (OIDC Discovery §4) and
//!   `{origin}/.well-known/oauth-authorization-server/idp/{realm}`
//!   (RFC 8414 §3, path insertion) — the same JSON.
//! * `{fhir-base}/.well-known/smart-configuration` for each bound endpoint
//!   (SMART App Launch 2.2 "Conformance").

use serde_json::{Value, json};

use crate::realm::RealmSpec;

/// Realm endpoint URLs, all under the issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmUrls {
    pub issuer: String,
    pub authorization: String,
    pub token: String,
    pub jwks: String,
    pub userinfo: String,
    pub introspection: String,
    pub revocation: String,
    pub registration: String,
    pub par: String,
    pub device_authorization: String,
    pub end_session: String,
    /// Hosted account page (SMART `management_endpoint`: the user reviews
    /// and revokes app authorizations).
    pub management: String,
}

impl RealmUrls {
    pub fn new(issuer: &str) -> Self {
        let u = |p: &str| format!("{issuer}/{p}");
        Self {
            issuer: issuer.to_string(),
            authorization: u("authorize"),
            token: u("token"),
            jwks: u("jwks"),
            userinfo: u("userinfo"),
            introspection: u("introspect"),
            revocation: u("revoke"),
            registration: u("register"),
            par: u("par"),
            device_authorization: u("device_authorization"),
            end_session: u("logout"),
            management: u("account/apps"),
        }
    }
}

/// Client-assertion algorithms the token endpoint accepts (SMART asymmetric
/// auth: at least one of RS384 / ES384).
pub const CLIENT_ASSERTION_ALGS: &[&str] = &["RS384", "ES384", "RS256", "ES256", "PS256", "PS384"];

fn grant_types(r: &RealmSpec) -> Vec<&'static str> {
    let f = &r.features;
    let mut g = vec![];
    if f.launch_ehr || f.launch_standalone {
        g.push("authorization_code");
    }
    if f.offline_access || f.online_access {
        g.push("refresh_token");
    }
    if f.backend_services || !r.resources.is_empty() {
        g.push("client_credentials");
    }
    g
}

fn auth_methods(r: &RealmSpec) -> Vec<&'static str> {
    let f = &r.features;
    let mut m = vec![];
    if f.client_public {
        m.push("none");
    }
    if f.client_confidential_symmetric {
        m.push("client_secret_basic");
        m.push("client_secret_post");
    }
    if f.client_confidential_asymmetric {
        m.push("private_key_jwt");
    }
    m
}

/// The SMART `capabilities` array for this realm.
pub fn smart_capabilities(r: &RealmSpec) -> Vec<&'static str> {
    let f = &r.features;
    let mut c = vec![];
    let mut add = |on: bool, s: &'static str| {
        if on {
            c.push(s)
        }
    };
    add(f.launch_ehr, "launch-ehr");
    add(f.launch_standalone, "launch-standalone");
    add(f.launch_ehr || f.launch_standalone, "authorize-post");
    add(f.client_public, "client-public");
    add(
        f.client_confidential_symmetric,
        "client-confidential-symmetric",
    );
    add(
        f.client_confidential_asymmetric,
        "client-confidential-asymmetric",
    );
    add(f.openid_connect, "sso-openid-connect");
    add(f.context_banner, "context-banner");
    add(f.context_style, "context-style");
    add(f.launch_ehr, "context-ehr-patient");
    add(f.launch_ehr, "context-ehr-encounter");
    add(f.launch_standalone, "context-standalone-patient");
    add(f.launch_standalone, "context-standalone-encounter");
    add(f.offline_access, "permission-offline");
    add(f.online_access, "permission-online");
    add(f.permission_patient, "permission-patient");
    add(f.permission_user, "permission-user");
    add(f.permission_v1, "permission-v1");
    add(true, "permission-v2");
    c
}

/// Claims the id_token and userinfo actually emit (OIDC Discovery §3
/// `claims_supported`): keep in step with `idp-server` token.rs/userinfo.rs.
pub const CLAIMS_SUPPORTED: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "sid",
    "at_hash",
    "fhirUser",
    "name",
    "given_name",
    "family_name",
    "preferred_username",
    "email",
    "email_verified",
];

fn scopes_supported(r: &RealmSpec) -> Vec<&'static str> {
    let f = &r.features;
    let mut s = vec![];
    if f.openid_connect {
        s.extend(["openid", "fhirUser", "profile", "email"]);
    }
    if f.launch_ehr {
        s.push("launch");
    }
    if f.launch_standalone {
        s.extend(["launch/patient", "launch/encounter"]);
    }
    if f.offline_access {
        s.push("offline_access");
    }
    if f.online_access {
        s.push("online_access");
    }
    if f.permission_patient {
        s.push("patient/*.cruds");
    }
    if f.permission_user {
        s.push("user/*.cruds");
    }
    if f.backend_services {
        s.push("system/*.cruds");
    }
    s
}

/// OIDC Discovery / RFC 8414 metadata.
pub fn authorization_server_metadata(r: &RealmSpec, urls: &RealmUrls) -> Value {
    let f = &r.features;
    let mut m = json!({
        "issuer": urls.issuer,
        "authorization_endpoint": urls.authorization,
        "token_endpoint": urls.token,
        "jwks_uri": urls.jwks,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "form_post"],
        "grant_types_supported": grant_types(r),
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": auth_methods(r),
        "token_endpoint_auth_signing_alg_values_supported": CLIENT_ASSERTION_ALGS,
        "scopes_supported": as_scopes_supported(r),
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claims_supported": CLAIMS_SUPPORTED,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false,
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        // RFC 9207: `iss` in every authorization response (mix-up defence).
        "authorization_response_iss_parameter_supported": true,
        "ui_locales_supported": ["en", "zh-TW"],
    });
    let o = m.as_object_mut().expect("object");
    if f.openid_connect {
        o.insert("userinfo_endpoint".into(), json!(urls.userinfo));
        o.insert("end_session_endpoint".into(), json!(urls.end_session));
        o.insert("frontchannel_logout_supported".into(), json!(true));
        o.insert("frontchannel_logout_session_supported".into(), json!(true));
        o.insert("backchannel_logout_supported".into(), json!(true));
        o.insert("backchannel_logout_session_supported".into(), json!(true));
        o.insert(
            "acr_values_supported".into(),
            json!(crate::mfa::ACR_VALUES),
        );
    }
    if f.introspection {
        o.insert("introspection_endpoint".into(), json!(urls.introspection));
        o.insert(
            "introspection_endpoint_auth_methods_supported".into(),
            json!(auth_methods(r)),
        );
    }
    if f.revocation {
        o.insert("revocation_endpoint".into(), json!(urls.revocation));
        o.insert(
            "revocation_endpoint_auth_methods_supported".into(),
            json!(auth_methods(r)),
        );
    }
    // Registration, PAR, DPoP, device authorization and token exchange
    // have no routes yet; `RealmSpec::validate` refuses their flags, and
    // nothing is advertised for them here either (discovery must not point
    // at a 404).
    m
}

/// SMART configuration for one bound FHIR endpoint.
pub fn smart_configuration(r: &RealmSpec, urls: &RealmUrls) -> Value {
    let f = &r.features;
    let mut m = json!({
        "issuer": urls.issuer,
        "jwks_uri": urls.jwks,
        "authorization_endpoint": urls.authorization,
        "token_endpoint": urls.token,
        "grant_types_supported": grant_types(r),
        "token_endpoint_auth_methods_supported": auth_methods(r),
        "token_endpoint_auth_signing_alg_values_supported": CLIENT_ASSERTION_ALGS,
        "scopes_supported": scopes_supported(r),
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "capabilities": smart_capabilities(r),
        "management_endpoint": urls.management,
    });
    let o = m.as_object_mut().expect("object");
    if f.introspection {
        o.insert("introspection_endpoint".into(), json!(urls.introspection));
    }
    if f.revocation {
        o.insert("revocation_endpoint".into(), json!(urls.revocation));
    }
    if f.openid_connect {
        o.insert("userinfo_endpoint".into(), json!(urls.userinfo));
    }
    m
}

/// `scopes_supported` of the authorization server metadata: the SMART set
/// plus the scopes of the registered resources (custom API scopes).
fn as_scopes_supported(r: &RealmSpec) -> Vec<String> {
    let mut s: Vec<String> = scopes_supported(r).into_iter().map(String::from).collect();
    for res in &r.resources {
        for sc in &res.scopes {
            if !s.contains(sc) {
                s.push(sc.clone());
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::RealmName;

    fn realm() -> RealmSpec {
        RealmSpec::new(RealmName::parse("patients").unwrap(), "Patients")
    }

    #[test]
    fn smart_required_fields() {
        let r = realm();
        let urls = RealmUrls::new("https://h/idp/patients");
        let s = smart_configuration(&r, &urls);
        for k in [
            "grant_types_supported",
            "token_endpoint",
            "capabilities",
            "code_challenge_methods_supported",
            "issuer",
            "jwks_uri",
            "authorization_endpoint",
        ] {
            assert!(s.get(k).is_some(), "{k}");
        }
        assert_eq!(s["code_challenge_methods_supported"], json!(["S256"]));
        let caps: Vec<&str> = s["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for c in [
            "launch-ehr",
            "launch-standalone",
            "client-public",
            "client-confidential-symmetric",
            "client-confidential-asymmetric",
            "sso-openid-connect",
            "context-ehr-patient",
            "context-standalone-patient",
            "permission-offline",
            "permission-patient",
            "permission-user",
            "permission-v1",
            "permission-v2",
            "authorize-post",
        ] {
            assert!(caps.contains(&c), "{c}");
        }
        assert!(!caps.contains(&"permission-online"));
        let algs = s["token_endpoint_auth_signing_alg_values_supported"]
            .as_array()
            .unwrap();
        assert!(algs.contains(&json!("RS384")) && algs.contains(&json!("ES384")));
    }

    #[test]
    fn as_metadata_follows_features() {
        let mut r = realm();
        let urls = RealmUrls::new("https://h/idp/patients");
        let m = authorization_server_metadata(&r, &urls);
        assert_eq!(m["issuer"], "https://h/idp/patients");
        assert!(m.get("registration_endpoint").is_none());
        assert!(m.get("pushed_authorization_request_endpoint").is_none());
        assert_eq!(m["authorization_response_iss_parameter_supported"], true);
        assert!(
            m["grant_types_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("client_credentials"))
        );
        // Phase-2 flags (refused by validate) are never advertised.
        r.features.par = true;
        r.features.dpop = true;
        r.features.device_authorization = true;
        r.features.token_exchange = true;
        r.features.dynamic_registration = crate::realm::DcrPolicy::InitialAccessToken;
        r.features.backend_services = false;
        let m = authorization_server_metadata(&r, &urls);
        for k in [
            "pushed_authorization_request_endpoint",
            "registration_endpoint",
            "device_authorization_endpoint",
            "dpop_signing_alg_values_supported",
        ] {
            assert!(m.get(k).is_none(), "{k}");
        }
        let gts = m["grant_types_supported"].as_array().unwrap().clone();
        assert!(!gts.contains(&json!("client_credentials")));
        assert!(!gts.iter().any(|g| g.as_str().unwrap().starts_with("urn:")));
        assert!(
            smart_configuration(&r, &urls)
                .get("registration_endpoint")
                .is_none()
        );
        // A registered resource enables client_credentials and adds its scopes.
        r.resources.push(crate::realm::ResourceServer {
            name: "API".into(),
            identifier: "https://api.example.org".into(),
            scopes: vec!["api.read".into(), "system/*.rs".into()],
            access_token_ttl_secs: None,
        });
        let m = authorization_server_metadata(&r, &urls);
        assert!(
            m["grant_types_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("client_credentials"))
        );
        let sc = m["scopes_supported"].as_array().unwrap();
        assert!(sc.contains(&json!("api.read")));
        // SMART configuration does not list API scopes.
        let smart = smart_configuration(&r, &urls);
        assert!(
            !smart["scopes_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("api.read"))
        );
    }

    #[test]
    fn claims_supported_are_the_emitted_ones() {
        let m = authorization_server_metadata(&realm(), &RealmUrls::new("https://h/idp/p"));
        let c: Vec<&str> = m["claims_supported"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for k in [
            "preferred_username",
            "given_name",
            "family_name",
            "email_verified",
            "name",
        ] {
            assert!(c.contains(&k), "{k}");
        }
        assert!(c.contains(&"acr"), "acr is emitted since P1");
    }
}
