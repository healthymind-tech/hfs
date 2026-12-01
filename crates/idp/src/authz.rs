//! Roles, groups and claim mappers (P1.4): what a generic app authorizes on.
//!
//! * **Realm roles** ([`crate::realm::RealmSpec::roles`]) and **client roles**
//!   ([`crate::client::ClientSpec::roles`]); a role may be **composite**
//!   (holding it grants its `composites`: realm role names or
//!   `client-id:role`).
//! * **Groups** ([`crate::realm::RealmSpec::groups`]) form a tree; a member
//!   holds the roles of the group and of every ancestor.
//! * A user's direct assignments are in [`crate::user::UserAuthz`].
//!
//! [`effective_roles`] resolves all of that; [`ClaimMapper`]s then decide
//! which claims appear in the access token, the id_token and userinfo. No
//! mapper, no claim: a realm without mappers issues the same tokens as
//! before P1. [`keycloak_mappers`] are the presets that give migrated apps
//! Keycloak's shapes (`realm_access.roles`, `resource_access.{client}.roles`,
//! `groups`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::IdpError;
use crate::realm::{RealmSpec, RoleDef};
use crate::user::RealmUser;

/// A user's resolved roles and groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveRoles {
    pub realm: BTreeSet<String>,
    /// client id -> roles.
    pub client: BTreeMap<String, BTreeSet<String>>,
    /// Group names the user is a direct member of, plus ancestors.
    pub groups: BTreeSet<String>,
    /// `/parent/child` paths of the user's direct groups.
    pub group_paths: BTreeSet<String>,
}

/// Client roles of the realm's clients (client id -> definitions).
pub type ClientRoleDefs = BTreeMap<String, Vec<RoleDef>>;

fn split_client_role(s: &str) -> Option<(&str, &str)> {
    let (c, r) = s.rsplit_once(':')?;
    (!c.is_empty() && !r.is_empty()).then_some((c, r))
}

/// Resolves `user`'s roles: direct assignments, group roles (with
/// ancestors), then composites, transitively. Only roles that are defined
/// count (an assignment to a deleted role is ignored).
pub fn effective_roles(
    realm: &RealmSpec,
    clients: &ClientRoleDefs,
    user: &RealmUser,
) -> EffectiveRoles {
    let mut out = EffectiveRoles::default();
    let a = &user.authz;
    // Work list of role references: ("", name) realm, (client, name) client.
    let mut todo: Vec<(String, String)> = vec![];
    for r in &a.realm_roles {
        todo.push((String::new(), r.clone()));
    }
    for (c, rs) in &a.client_roles {
        for r in rs {
            todo.push((c.clone(), r.clone()));
        }
    }
    for g in &a.groups {
        if realm.group(g).is_none() {
            continue;
        }
        out.group_paths.insert(realm.group_path(g));
        let mut cur = Some(g.clone());
        let mut guard = 0;
        while let Some(name) = cur {
            guard += 1;
            if guard > 64 {
                break;
            }
            let Some(def) = realm.group(&name) else { break };
            if !out.groups.insert(name.clone()) {
                break;
            }
            for r in &def.realm_roles {
                todo.push((String::new(), r.clone()));
            }
            for r in &def.client_roles {
                if let Some((c, n)) = split_client_role(r) {
                    todo.push((c.to_string(), n.to_string()));
                }
            }
            cur = def.parent.clone();
        }
    }
    while let Some((client, name)) = todo.pop() {
        let def = if client.is_empty() {
            realm.role(&name)
        } else {
            clients
                .get(&client)
                .and_then(|defs| defs.iter().find(|d| d.name == name))
        };
        let Some(def) = def else { continue };
        let fresh = if client.is_empty() {
            out.realm.insert(name.clone())
        } else {
            out.client
                .entry(client.clone())
                .or_default()
                .insert(name.clone())
        };
        if !fresh {
            continue;
        }
        for c in &def.composites {
            match split_client_role(c) {
                Some((cc, n)) => todo.push((cc.to_string(), n.to_string())),
                // A bare name in a client role is a role of the same client;
                // in a realm role it is a realm role.
                None => todo.push((client.clone(), c.clone())),
            }
        }
    }
    out
}

/// Refuses composite cycles among realm roles (client composites can only
/// be checked with the clients; [`effective_roles`] tolerates cycles).
pub fn check_composite_cycles(realm: &RealmSpec) -> Result<(), IdpError> {
    fn visit<'a>(
        realm: &'a RealmSpec,
        name: &'a str,
        path: &mut Vec<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Result<(), IdpError> {
        if done.contains(name) {
            return Ok(());
        }
        if path.contains(&name) {
            return Err(IdpError::invalid(
                "roles",
                format!("composite roles form a cycle through {name:?}"),
            ));
        }
        path.push(name);
        if let Some(r) = realm.role(name) {
            for c in r.composites.iter().filter(|c| !c.contains(':')) {
                visit(realm, c, path, done)?;
            }
        }
        path.pop();
        done.insert(name);
        Ok(())
    }
    let mut done = BTreeSet::new();
    for r in &realm.roles {
        visit(realm, &r.name, &mut vec![], &mut done)?;
    }
    Ok(())
}

/// What a mapper puts in a claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum MapperKind {
    /// The user's effective realm roles (array).
    RealmRoles {
        /// Optional prefix added to every role name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    /// Effective client roles (array). `claim` may contain `${client_id}`,
    /// replaced per client (Keycloak: `resource_access.${client_id}.roles`).
    ClientRoles {
        /// Only this client's roles; `None` = every client's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    /// Group membership (array of names, or `/a/b` paths).
    Groups {
        #[serde(default)]
        full_path: bool,
    },
    /// A user attribute ([`crate::user::UserAuthz::attributes`]).
    UserAttribute {
        attribute: String,
        /// Emit an array (all values) instead of the first value.
        #[serde(default)]
        multivalued: bool,
    },
    /// A fixed value.
    Hardcoded { value: Value },
    /// A user property: `username`, `email`, `kind`, `id`.
    UserProperty { property: String },
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// One claim mapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimMapper {
    /// Unique name (console).
    pub name: String,
    /// Claim name; dots make nested objects (`realm_access.roles`), `\.`
    /// is a literal dot.
    pub claim: String,
    #[serde(flatten)]
    pub kind: MapperKind,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub access_token: bool,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub id_token: bool,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub userinfo: bool,
    /// Only tokens issued to these clients (empty = every client).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
}

/// Claims a mapper may never set (protocol, SMART and HFS claims).
pub const RESERVED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "at_hash",
    "c_hash",
    "sid",
    "scope",
    "client_id",
    "gid",
    "cnf",
    "typ",
    "fhirUser",
    "patient",
    "encounter",
    "fhirContext",
    "need_patient_banner",
    "smart_style_url",
    "tenant",
    "tenant_id",
    "events",
];

/// Where claims are being written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    AccessToken,
    IdToken,
    Userinfo,
}

fn path_of(claim: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut chars = claim.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'.') => {
                cur.push('.');
                chars.next();
            }
            '.' => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

impl ClaimMapper {
    pub fn validate(&self, field: &str) -> Result<(), IdpError> {
        let name = self.name.trim();
        if name.is_empty() || name.len() > 100 || name != self.name {
            return Err(IdpError::invalid(
                &format!("{field}.name"),
                "1-100 characters, no surrounding spaces",
            ));
        }
        let path = path_of(&self.claim);
        if self.claim.is_empty()
            || self.claim.len() > 200
            || path.iter().any(|p| p.is_empty())
            || self.claim.chars().any(|c| c.is_control() || c == ' ')
        {
            return Err(IdpError::invalid(
                &format!("{field}.claim"),
                "a claim name such as roles or realm_access.roles",
            ));
        }
        if RESERVED_CLAIMS.contains(&path[0].as_str()) {
            return Err(IdpError::invalid(
                &format!("{field}.claim"),
                format!("{:?} is a protocol claim and cannot be mapped", path[0]),
            ));
        }
        let templated = self.claim.contains("${client_id}");
        match &self.kind {
            MapperKind::ClientRoles { .. } => {}
            _ if templated => {
                return Err(IdpError::invalid(
                    &format!("{field}.claim"),
                    "${client_id} is only allowed in client-roles mappers",
                ));
            }
            MapperKind::UserAttribute { attribute, .. } if attribute.trim().is_empty() => {
                return Err(IdpError::invalid(
                    &format!("{field}.attribute"),
                    "an attribute name",
                ));
            }
            MapperKind::UserProperty { property }
                if !matches!(property.as_str(), "username" | "email" | "kind" | "id") =>
            {
                return Err(IdpError::invalid(
                    &format!("{field}.property"),
                    "username, email, kind or id",
                ));
            }
            _ => {}
        }
        if !(self.access_token || self.id_token || self.userinfo) {
            return Err(IdpError::invalid(
                field,
                "enable at least one of accessToken, idToken, userinfo",
            ));
        }
        Ok(())
    }

    fn applies(&self, target: Target, client_id: &str) -> bool {
        let on = match target {
            Target::AccessToken => self.access_token,
            Target::IdToken => self.id_token,
            Target::Userinfo => self.userinfo,
        };
        on && (self.clients.is_empty() || self.clients.iter().any(|c| c == client_id))
    }
}

fn prefixed(prefix: &Option<String>, roles: &BTreeSet<String>) -> Value {
    Value::Array(
        roles
            .iter()
            .map(|r| Value::String(format!("{}{r}", prefix.as_deref().unwrap_or(""))))
            .collect(),
    )
}

/// Sets `value` at the dotted `path` of `m` (merging into existing objects;
/// arrays from two mappers at the same path are merged without duplicates).
fn put(m: &mut Map<String, Value>, path: &[String], value: Value) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut cur = m;
    for p in parents {
        let e = cur
            .entry(p.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if !e.is_object() {
            *e = Value::Object(Map::new());
        }
        cur = e.as_object_mut().expect("object");
    }
    match (cur.get_mut(last), value) {
        (Some(Value::Array(have)), Value::Array(add)) => {
            for v in add {
                if !have.contains(&v) {
                    have.push(v);
                }
            }
        }
        (_, v) => {
            cur.insert(last.clone(), v);
        }
    }
}

/// The claims `mappers` produce for `user` in `target` for `client_id`.
/// Reserved claims are never produced (validation refuses them too).
pub fn mapped_claims(
    mappers: &[ClaimMapper],
    target: Target,
    client_id: &str,
    user: &RealmUser,
    roles: &EffectiveRoles,
) -> Map<String, Value> {
    let mut out = Map::new();
    for m in mappers.iter().filter(|m| m.applies(target, client_id)) {
        let path = path_of(&m.claim);
        if path.is_empty() || RESERVED_CLAIMS.contains(&path[0].as_str()) {
            continue;
        }
        match &m.kind {
            MapperKind::RealmRoles { prefix } => {
                put(&mut out, &path, prefixed(prefix, &roles.realm));
            }
            MapperKind::ClientRoles {
                client_id: only,
                prefix,
            } => {
                for (c, rs) in &roles.client {
                    if only.as_ref().is_some_and(|o| o != c) || rs.is_empty() {
                        continue;
                    }
                    let p: Vec<String> = path
                        .iter()
                        .map(|seg| seg.replace("${client_id}", c))
                        .collect();
                    put(&mut out, &p, prefixed(prefix, rs));
                }
            }
            MapperKind::Groups { full_path } => {
                let set = if *full_path {
                    &roles.group_paths
                } else {
                    &roles.groups
                };
                put(
                    &mut out,
                    &path,
                    Value::Array(set.iter().cloned().map(Value::String).collect()),
                );
            }
            MapperKind::UserAttribute {
                attribute,
                multivalued,
            } => {
                if let Some(vals) = user.authz.attributes.get(attribute) {
                    let v = if *multivalued {
                        Value::Array(vals.iter().cloned().map(Value::String).collect())
                    } else if let Some(first) = vals.first() {
                        Value::String(first.clone())
                    } else {
                        continue;
                    };
                    put(&mut out, &path, v);
                }
            }
            MapperKind::Hardcoded { value } => put(&mut out, &path, value.clone()),
            MapperKind::UserProperty { property } => {
                let v = match property.as_str() {
                    "username" => Some(user.username.clone()),
                    "email" => user.email.clone(),
                    "id" => Some(user.id.clone()),
                    "kind" => serde_json::to_value(user.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from)),
                    _ => None,
                };
                if let Some(v) = v {
                    put(&mut out, &path, Value::String(v));
                }
            }
        }
    }
    out
}

/// Merges mapped claims into a claim set without touching what is there.
pub fn merge_into(claims: &mut Map<String, Value>, mapped: Map<String, Value>) {
    for (k, v) in mapped {
        if RESERVED_CLAIMS.contains(&k.as_str()) {
            continue;
        }
        match (claims.get_mut(&k), v) {
            (Some(Value::Object(have)), Value::Object(add)) => {
                for (k2, v2) in add {
                    have.entry(k2).or_insert(v2);
                }
            }
            (Some(_), _) => {}
            (None, v) => {
                claims.insert(k, v);
            }
        }
    }
}

/// Keycloak-compatible presets: `realm_access.roles`,
/// `resource_access.${client_id}.roles` and `groups` in the access token,
/// the id_token and userinfo.
pub fn keycloak_mappers() -> Vec<ClaimMapper> {
    let m = |name: &str, claim: &str, kind: MapperKind| ClaimMapper {
        name: name.to_string(),
        claim: claim.to_string(),
        kind,
        access_token: true,
        id_token: true,
        userinfo: true,
        clients: vec![],
    };
    vec![
        m(
            "realm roles",
            "realm_access.roles",
            MapperKind::RealmRoles { prefix: None },
        ),
        m(
            "client roles",
            "resource_access.${client_id}.roles",
            MapperKind::ClientRoles {
                client_id: None,
                prefix: None,
            },
        ),
        m("groups", "groups", MapperKind::Groups { full_path: false }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::{GroupDef, RealmName};
    use crate::user::{UserAuthz, UserKind};

    fn role(n: &str, composites: &[&str]) -> RoleDef {
        RoleDef {
            name: n.into(),
            description: None,
            composites: composites.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn group(n: &str, parent: Option<&str>, realm: &[&str], client: &[&str]) -> GroupDef {
        GroupDef {
            name: n.into(),
            parent: parent.map(String::from),
            realm_roles: realm.iter().map(|s| s.to_string()).collect(),
            client_roles: client.iter().map(|s| s.to_string()).collect(),
            description: None,
        }
    }

    fn realm() -> RealmSpec {
        let mut r = RealmSpec::new(RealmName::parse("r").unwrap(), "R");
        r.roles = vec![
            role("admin", &["editor", "grafana:Admin"]),
            role("editor", &["viewer"]),
            role("viewer", &[]),
            role("nurse", &[]),
        ];
        r.groups = vec![
            group("staff", None, &["viewer"], &[]),
            group("ward-a", Some("staff"), &["nurse"], &["grafana:Viewer"]),
        ];
        r
    }

    fn clients() -> ClientRoleDefs {
        let mut c = ClientRoleDefs::new();
        c.insert(
            "grafana".into(),
            vec![
                role("Admin", &["Editor"]),
                role("Editor", &[]),
                role("Viewer", &[]),
            ],
        );
        c
    }

    fn user(authz: UserAuthz) -> RealmUser {
        RealmUser {
            id: "u1".into(),
            username: "alice".into(),
            kind: UserKind::Staff,
            display_name: None,
            email: Some("alice@example.org".into()),
            email_verified: true,
            links: vec![],
            external_subject: None,
            disabled: false,
            given_name: None,
            family_name: None,
            authz,
        }
    }

    #[test]
    fn composites_groups_and_ancestors() {
        let r = realm();
        r.validate().unwrap();
        let u = user(UserAuthz {
            realm_roles: vec!["admin".into(), "ghost".into()],
            groups: vec!["ward-a".into()],
            ..Default::default()
        });
        let e = effective_roles(&r, &clients(), &u);
        assert_eq!(
            e.realm.iter().map(String::as_str).collect::<Vec<_>>(),
            ["admin", "editor", "nurse", "viewer"]
        );
        assert_eq!(
            e.client["grafana"]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["Admin", "Editor", "Viewer"]
        );
        assert_eq!(
            e.groups.iter().map(String::as_str).collect::<Vec<_>>(),
            ["staff", "ward-a"]
        );
        assert_eq!(e.group_paths.iter().next().unwrap(), "/staff/ward-a");
    }

    #[test]
    fn keycloak_shapes() {
        let r = realm();
        let u = user(UserAuthz {
            realm_roles: vec!["viewer".into()],
            client_roles: [("grafana".to_string(), vec!["Editor".to_string()])].into(),
            groups: vec!["staff".into()],
            attributes: [(
                "dept".to_string(),
                vec!["icu".to_string(), "er".to_string()],
            )]
            .into(),
        });
        let e = effective_roles(&r, &clients(), &u);
        let mut mappers = keycloak_mappers();
        mappers.push(ClaimMapper {
            name: "dept".into(),
            claim: "department".into(),
            kind: MapperKind::UserAttribute {
                attribute: "dept".into(),
                multivalued: false,
            },
            access_token: true,
            id_token: false,
            userinfo: true,
            clients: vec![],
        });
        let at = mapped_claims(&mappers, Target::AccessToken, "app", &u, &e);
        let v = Value::Object(at);
        assert_eq!(v["realm_access"]["roles"], serde_json::json!(["viewer"]));
        assert_eq!(
            v["resource_access"]["grafana"]["roles"],
            serde_json::json!(["Editor"])
        );
        assert_eq!(v["groups"], serde_json::json!(["staff"]));
        assert_eq!(v["department"], "icu");
        let id = Value::Object(mapped_claims(&mappers, Target::IdToken, "app", &u, &e));
        assert!(id.get("department").is_none());
        // No mappers: no claims.
        assert!(mapped_claims(&[], Target::AccessToken, "app", &u, &e).is_empty());
    }

    #[test]
    fn mapper_validation_and_reserved() {
        let mut m = keycloak_mappers().remove(0);
        m.validate("m").unwrap();
        m.claim = "sub".into();
        assert!(m.validate("m").is_err());
        m.claim = "a..b".into();
        assert!(m.validate("m").is_err());
        m.claim = "x.${client_id}".into();
        assert!(m.validate("m").is_err(), "template only for client roles");
        let mut c = Map::new();
        c.insert("sub".into(), Value::String("u1".into()));
        let mut mapped = Map::new();
        mapped.insert("sub".into(), Value::String("evil".into()));
        mapped.insert("roles".into(), serde_json::json!(["a"]));
        merge_into(&mut c, mapped);
        assert_eq!(c["sub"], "u1");
        assert_eq!(c["roles"], serde_json::json!(["a"]));
        assert_eq!(path_of(r"a\.b.c"), vec!["a.b".to_string(), "c".to_string()]);
    }

    #[test]
    fn realm_validation_of_roles_and_groups() {
        let mut r = realm();
        r.roles.push(role("viewer", &[]));
        assert!(r.validate().is_err(), "duplicate");
        let mut r = realm();
        r.roles[2].composites = vec!["admin".into()];
        assert!(r.validate().is_err(), "cycle admin>editor>viewer>admin");
        let mut r = realm();
        r.groups[0].parent = Some("ward-a".into());
        assert!(r.validate().is_err(), "group cycle");
        let mut r = realm();
        r.groups.push(group("x", Some("nope"), &[], &[]));
        assert!(r.validate().is_err());
        let mut r = realm();
        r.account.default_roles = vec!["nope".into()];
        assert!(r.validate().is_err());
        let mut r = realm();
        r.roles.push(role("a/b", &[]));
        assert!(r.validate().is_err());
    }
}
