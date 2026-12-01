//! End users of a realm and their links to FHIR resources (design §8.1).

use serde::{Deserialize, Serialize};

/// What kind of person a user is (drives consent wording, the patient
/// picker and which `fhirUser` resource type is linked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UserKind {
    Patient,
    Practitioner,
    RelatedPerson,
    /// Staff/admin without a FHIR resource.
    Staff,
}

/// A link from a realm user to a FHIR resource on one bound endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FhirLink {
    /// Endpoint name.
    pub endpoint: String,
    /// `Patient/123`, `Practitioner/abc`, `PractitionerRole/…`,
    /// `RelatedPerson/…`, `Person/…`.
    pub reference: String,
    /// The link that becomes `fhirUser` on this endpoint.
    pub is_fhir_user: bool,
    /// Patients this user may pick (proxy / caregiver access): ids on the
    /// endpoint. A Patient user implicitly has its own id.
    #[serde(default)]
    pub accessible_patients: Vec<String>,
}

/// A realm user (`hfs_idp_users`; password/TOTP/WebAuthn credentials are in
/// `hfs_idp_credentials`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealmUser {
    pub id: String,
    pub username: String,
    pub kind: UserKind,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    #[serde(default)]
    pub links: Vec<FhirLink>,
    /// Subject at an upstream IdP or the console (`console:{id}`).
    pub external_subject: Option<String>,
    pub disabled: bool,
    /// OIDC `given_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    /// OIDC `family_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    /// Roles, groups and attributes (P1; flattened into the user JSON).
    #[serde(flatten)]
    pub authz: UserAuthz,
}

/// A user's directly assigned roles and groups, and free attributes (for
/// attribute claim mappers). Stored in `hfs_idp_users.profile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserAuthz {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub realm_roles: Vec<String>,
    /// client id -> role names.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub client_roles: std::collections::BTreeMap<String, Vec<String>>,
    /// Group names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Attribute name -> values (Keycloak user attributes).
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub attributes: std::collections::BTreeMap<String, Vec<String>>,
}

impl UserAuthz {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn non_blank(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl RealmUser {
    /// OIDC `name`: the display name, else "given family", else the
    /// username.
    pub fn full_name(&self) -> String {
        if let Some(d) = non_blank(&self.display_name) {
            return d.to_string();
        }
        let parts: Vec<&str> = [non_blank(&self.given_name), non_blank(&self.family_name)]
            .into_iter()
            .flatten()
            .collect();
        if parts.is_empty() {
            self.username.clone()
        } else {
            parts.join(" ")
        }
    }

    /// The `fhirUser` claim for a token whose `aud` is `endpoint`, as an
    /// absolute URL (SMART: "the URL of a FHIR resource").
    pub fn fhir_user(&self, endpoint: &str, endpoint_base_url: &str) -> Option<String> {
        self.links
            .iter()
            .find(|l| l.endpoint == endpoint && l.is_fhir_user)
            .map(|l| {
                format!(
                    "{}/{}",
                    endpoint_base_url.trim_end_matches('/'),
                    l.reference
                )
            })
    }

    /// Patient ids the user may select in the standalone patient picker.
    pub fn selectable_patients(&self, endpoint: &str) -> Vec<String> {
        let mut out = vec![];
        for l in self.links.iter().filter(|l| l.endpoint == endpoint) {
            if let Some(id) = l.reference.strip_prefix("Patient/") {
                out.push(id.to_string());
            }
            out.extend(l.accessible_patients.iter().cloned());
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fhir_user_and_picker() {
        let u = RealmUser {
            id: "u1".into(),
            username: "alice".into(),
            kind: UserKind::Patient,
            display_name: None,
            email: None,
            email_verified: false,
            links: vec![
                FhirLink {
                    endpoint: "clinic".into(),
                    reference: "Patient/p1".into(),
                    is_fhir_user: true,
                    accessible_patients: vec!["child1".into()],
                },
                FhirLink {
                    endpoint: "other".into(),
                    reference: "Patient/x".into(),
                    is_fhir_user: true,
                    accessible_patients: vec![],
                },
            ],
            external_subject: None,
            disabled: false,
            given_name: None,
            family_name: None,
            authz: Default::default(),
        };
        assert_eq!(
            u.fhir_user("clinic", "https://h/fhir/clinic/").as_deref(),
            Some("https://h/fhir/clinic/Patient/p1")
        );
        assert_eq!(u.selectable_patients("clinic"), vec!["child1", "p1"]);
        assert!(u.fhir_user("nope", "https://h").is_none());
        assert_eq!(u.full_name(), "alice");
        let mut u2 = u.clone();
        u2.given_name = Some("Alice".into());
        u2.family_name = Some("Example".into());
        assert_eq!(u2.full_name(), "Alice Example");
        u2.display_name = Some("Dr. A".into());
        assert_eq!(u2.full_name(), "Dr. A");
        // Names are optional in JSON and not written when absent.
        let j = serde_json::to_value(&u).unwrap();
        assert!(j.get("givenName").is_none());
        let back: RealmUser = serde_json::from_value(j).unwrap();
        assert_eq!(back, u);
    }
}
