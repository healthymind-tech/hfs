//! Per-endpoint search-parameter catalog for the Resources search builder.
//!
//! The builder's parameter suggestions used to come from the endpoint's
//! *stored* `SearchParameter` resources alone. Startup seeding writes the spec
//! parameters into the default tenant only, so every named endpoint (its own
//! tenant) listed nothing and the field offered no suggestions, although the
//! endpoint searches every parameter its CapabilityStatement advertises.
//!
//! The catalog is now composed per endpoint from, in order of authority:
//!
//! 1. the endpoint's own CapabilityStatement, `rest.resource[type].searchParam`
//!    — what this endpoint actually searches (base, IG and custom parameters);
//! 2. the SearchParameter resources stored on the endpoint (custom ones);
//! 3. the FHIR spec bundle of the version — only to enrich (targets,
//!    expression, modifiers, comparators, components), or as the list itself
//!    when neither of the above answered;
//! 4. the common resource-level parameters (`_id`, `_lastUpdated`, `_tag`,
//!    `_profile`, `_security`, `_source`, `_has`), always offered.
//!
//! Token parameters also carry the ValueSet their element is bound to,
//! resolved from the parameter's FHIRPath expression through the resource's
//! core StructureDefinition ([`resolve_binding`]), so the value control can
//! offer the expansion.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use helios_fhir::FhirVersion;
use helios_fhir::search::SearchParameterDefinition;
use helios_fhir_validator::SchemaResolver;
use helios_fhir_validator::editor::{Step, schema_at};
use serde_json::Value;

/// One component of a composite parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogComponent {
    pub code: String,
    pub param_type: String,
}

/// A ValueSet binding of a token parameter's element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogBinding {
    pub value_set: String,
    pub strength: String,
}

/// One searchable parameter of a resource type on one endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogParam {
    pub code: String,
    pub param_type: String,
    pub description: String,
    pub targets: Vec<String>,
    pub modifiers: Vec<String>,
    pub comparators: Vec<String>,
    pub components: Vec<CatalogComponent>,
    pub binding: Option<CatalogBinding>,
    pub expression: String,
}

/// The common resource-level parameters every type answers, with the type
/// and a short description used when no definition describes them.
const COMMON: &[(&str, &str, &str)] = &[
    ("_id", "token", "Logical id of this artifact"),
    (
        "_lastUpdated",
        "date",
        "When the resource version last changed",
    ),
    ("_tag", "token", "Tags applied to this resource"),
    (
        "_profile",
        "uri",
        "Profiles this resource claims to conform to",
    ),
    (
        "_security",
        "token",
        "Security labels applied to this resource",
    ),
    ("_source", "uri", "Identifies where the resource comes from"),
    (
        "_has",
        "special",
        "Reverse chaining: match resources referenced by another resource type",
    ),
];

/// Builds the catalog of `resource_type`. `capability` is the endpoint's
/// CapabilityStatement (when it answered), `stored` the endpoint's stored
/// SearchParameters, `spec` the spec bundle's definitions of the version.
pub(crate) fn build_catalog(
    version: FhirVersion,
    resource_type: &str,
    capability: Option<&Value>,
    stored: &[Arc<SearchParameterDefinition>],
    spec: &[Arc<SearchParameterDefinition>],
) -> Vec<CatalogParam> {
    let by_url: HashMap<&str, &SearchParameterDefinition> = spec
        .iter()
        .chain(stored.iter())
        .map(|d| (d.url.as_str(), d.as_ref()))
        .collect();
    let by_code = |code: &str| -> Option<&SearchParameterDefinition> {
        stored
            .iter()
            .chain(spec.iter())
            .find(|d| d.code == code && d.applies_to(resource_type))
            .map(|d| d.as_ref())
    };

    let mut out: Vec<CatalogParam> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |param: CatalogParam, out: &mut Vec<CatalogParam>| {
        if !param.code.is_empty() && seen.insert(param.code.clone()) {
            out.push(param);
        }
    };

    let listed = capability.and_then(|c| capability_params(c, resource_type));
    let have_capability = listed.is_some();
    for entry in listed.unwrap_or_default() {
        let def = entry
            .definition
            .as_deref()
            .and_then(|url| by_url.get(url.split('|').next().unwrap_or(url)).copied())
            .filter(|d| d.code == entry.name || d.applies_to(resource_type))
            .or_else(|| by_code(&entry.name));
        let mut param = match def {
            Some(d) => from_definition(version, resource_type, d, &by_url),
            None => CatalogParam {
                code: entry.name.clone(),
                param_type: entry.param_type.clone(),
                description: String::new(),
                targets: Vec::new(),
                modifiers: Vec::new(),
                comparators: Vec::new(),
                components: Vec::new(),
                binding: None,
                expression: String::new(),
            },
        };
        // The endpoint's own statement wins for the name, type and text.
        param.code = entry.name;
        if !entry.param_type.is_empty() {
            param.param_type = entry.param_type;
        }
        if let Some(doc) = entry.documentation.filter(|d| !d.trim().is_empty()) {
            param.description = doc;
        }
        push(param, &mut out);
    }

    // Parameters stored on the endpoint (custom/IG); the spec bundle stands
    // in only when the endpoint answered with neither list.
    let stored_applying: Vec<&SearchParameterDefinition> = stored
        .iter()
        .filter(|d| d.applies_to(resource_type))
        .map(|d| d.as_ref())
        .collect();
    for d in &stored_applying {
        push(
            from_definition(version, resource_type, d, &by_url),
            &mut out,
        );
    }
    if !have_capability && stored_applying.is_empty() {
        for d in spec.iter().filter(|d| d.applies_to(resource_type)) {
            push(
                from_definition(version, resource_type, d, &by_url),
                &mut out,
            );
        }
    }

    for (code, ptype, text) in COMMON {
        let param = by_code(code)
            .map(|d| from_definition(version, resource_type, d, &by_url))
            .unwrap_or_else(|| CatalogParam {
                code: (*code).to_string(),
                param_type: (*ptype).to_string(),
                description: (*text).to_string(),
                targets: Vec::new(),
                modifiers: Vec::new(),
                comparators: Vec::new(),
                components: Vec::new(),
                binding: None,
                expression: String::new(),
            });
        push(param, &mut out);
    }

    for param in &mut out {
        param.description = clean_description(&param.description, resource_type);
    }
    out.sort_by(|a, b| a.code.cmp(&b.code));
    out
}

/// A spec description as one plain line for `resource_type`: the shared
/// "Multiple Resources:" form keeps only this type's bullet, and Markdown
/// links keep only their text (`[Patient](patient.html)` → `Patient`).
pub(crate) fn clean_description(text: &str, resource_type: &str) -> String {
    let text = text.trim();
    let mut chosen = text.to_string();
    if text.starts_with("Multiple Resources") {
        let marker = format!("[{resource_type}]");
        let bullets: Vec<&str> = text.split("* ").skip(1).map(str::trim).collect();
        if let Some(line) = bullets.iter().find(|b| b.starts_with(&marker)) {
            chosen = line
                .split_once("):")
                .map(|(_, rest)| rest.trim().to_string())
                .unwrap_or_else(|| line.to_string());
        }
    }
    // Markdown links: keep the link text.
    let mut out = String::with_capacity(chosen.len());
    let mut rest = chosen.as_str();
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        match after
            .find("](")
            .and_then(|mid| after[mid..].find(')').map(|end| (mid, mid + end)))
        {
            Some((mid, end)) => {
                out.push_str(&rest[..open]);
                out.push_str(&after[..mid]);
                rest = &after[end + 1..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// One `rest.resource.searchParam` entry of a CapabilityStatement.
struct CapabilityParam {
    name: String,
    param_type: String,
    definition: Option<String>,
    documentation: Option<String>,
}

/// The search parameters the statement lists for `resource_type`, or `None`
/// when the statement does not describe that type at all (a statement that
/// lists the type with no parameters is an honest empty list).
fn capability_params(statement: &Value, resource_type: &str) -> Option<Vec<CapabilityParam>> {
    let rest = statement.get("rest")?.as_array()?;
    let server = rest
        .iter()
        .find(|r| r.get("mode").and_then(Value::as_str) == Some("server"))
        .or_else(|| rest.first())?;
    let resource = server
        .get("resource")?
        .as_array()?
        .iter()
        .find(|r| r.get("type").and_then(Value::as_str) == Some(resource_type))?;
    let mut params: Vec<CapabilityParam> = resource
        .get("searchParam")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(capability_param).collect())
        .unwrap_or_default();
    // Server-wide parameters (`rest.searchParam`) apply to every type.
    if let Some(common) = server.get("searchParam").and_then(Value::as_array) {
        params.extend(common.iter().filter_map(capability_param));
    }
    Some(params)
}

fn capability_param(item: &Value) -> Option<CapabilityParam> {
    let text = |key: &str| item.get(key).and_then(Value::as_str).map(str::to_string);
    Some(CapabilityParam {
        name: text("name")?,
        param_type: text("type").unwrap_or_default(),
        definition: text("definition"),
        documentation: text("documentation"),
    })
}

fn from_definition(
    version: FhirVersion,
    resource_type: &str,
    def: &SearchParameterDefinition,
    by_url: &HashMap<&str, &SearchParameterDefinition>,
) -> CatalogParam {
    let param_type = def.param_type.to_string();
    let binding = (param_type == "token")
        .then(|| resolve_binding(version, resource_type, &def.expression))
        .flatten();
    let components = def
        .component
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|c| {
            let comp = by_url.get(c.definition.as_str())?;
            Some(CatalogComponent {
                code: comp.code.clone(),
                param_type: comp.param_type.to_string(),
            })
        })
        .collect();
    CatalogParam {
        code: def.code.clone(),
        param_type,
        description: def.description.clone().unwrap_or_default(),
        targets: def.target.clone().unwrap_or_default(),
        modifiers: def.modifier.clone().unwrap_or_default(),
        comparators: def.comparator.clone().unwrap_or_default(),
        components,
        binding,
        expression: def.expression.clone(),
    }
}

/// The element paths of `resource_type` a FHIRPath search expression
/// selects, as field names: `Patient.gender` → `["gender"]`,
/// `Condition.clinicalStatus` → `["clinicalStatus"]`,
/// `(Observation.value as CodeableConcept)` → `["value"]`. Unions keep only
/// the alternatives on this type; anything after a function call, a `where`
/// filter or a type cast is dropped (the element it starts from is what
/// carries the binding).
pub(crate) fn expression_paths(resource_type: &str, expression: &str) -> Vec<Vec<String>> {
    let prefix = format!("{resource_type}.");
    let mut paths = Vec::new();
    for alternative in split_union(expression) {
        let mut text = alternative.trim();
        while let Some(inner) = text.strip_prefix('(') {
            text = inner.trim_start();
        }
        let Some(rest) = text.strip_prefix(&prefix) else {
            continue;
        };
        let mut steps = Vec::new();
        for segment in rest.split('.') {
            let name: String = segment
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let tail = &segment[name.len()..];
            if name.is_empty() || STOP_WORDS.contains(&name.as_str()) || tail.starts_with('(') {
                break;
            }
            steps.push(name);
            if !tail.is_empty() {
                // `value as CodeableConcept)`, `gender)`: the path ends here.
                break;
            }
        }
        if !steps.is_empty() && !paths.contains(&steps) {
            paths.push(steps);
        }
    }
    paths
}

/// FHIRPath functions and filters that end an element path.
const STOP_WORDS: &[&str] = &[
    "where",
    "exists",
    "ofType",
    "as",
    "resolve",
    "first",
    "extension",
];

/// Splits on top-level `|` (not inside parentheses or quotes).
fn split_union(expression: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut quoted, mut start) = (0i32, false, 0usize);
    for (i, c) in expression.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth -= 1,
            '|' if !quoted && depth == 0 => {
                parts.push(&expression[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&expression[start..]);
    parts
}

/// The ValueSet binding of the element a token parameter searches, from the
/// resource's core StructureDefinition. The first path that resolves to a
/// bound element wins.
pub(crate) fn resolve_binding(
    version: FhirVersion,
    resource_type: &str,
    expression: &str,
) -> Option<CatalogBinding> {
    let registry = helios_fhir_validator::packs::core_registry(version);
    resolve_binding_in(registry.as_ref(), resource_type, expression)
}

pub(crate) fn resolve_binding_in(
    resolver: &dyn SchemaResolver,
    resource_type: &str,
    expression: &str,
) -> Option<CatalogBinding> {
    expression_paths(resource_type, expression)
        .into_iter()
        .find_map(|steps| {
            let path: Vec<Step> = steps.iter().cloned().map(Step::Field).collect();
            let schema = schema_at(resolver, resource_type, &path).or_else(|| {
                // A choice element is declared as `name[x]`.
                let mut choice = path.clone();
                if let Some(Step::Field(last)) = choice.last_mut() {
                    last.push_str("[x]");
                }
                schema_at(resolver, resource_type, &choice)
            })?;
            let binding = schema.binding.as_ref()?;
            Some(CatalogBinding {
                value_set: binding
                    .value_set
                    .split('|')
                    .next()
                    .unwrap_or(&binding.value_set)
                    .to_string(),
                strength: binding.strength.clone().unwrap_or_default(),
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_fhir::search::SearchParameterLoader;
    use serde_json::json;

    fn version() -> FhirVersion {
        crate::search_params::enabled_versions()[0]
    }

    fn data_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")
    }

    fn spec() -> Vec<Arc<SearchParameterDefinition>> {
        let loader = SearchParameterLoader::new(version());
        loader
            .load_spec_resources(&data_dir())
            .expect("spec bundle loads")
            .iter()
            .filter_map(|r| loader.parse_resource(r).ok())
            .map(Arc::new)
            .collect()
    }

    fn codes(list: &[CatalogParam]) -> Vec<&str> {
        list.iter().map(|p| p.code.as_str()).collect()
    }

    fn statement(params: Value) -> Value {
        json!({
            "resourceType": "CapabilityStatement",
            "rest": [{"mode": "server", "resource": [
                {"type": "Patient", "searchParam": params}
            ]}]
        })
    }

    #[test]
    fn an_endpoint_with_no_stored_parameters_lists_its_capability() {
        // The named-endpoint case: nothing stored, the statement lists params.
        let spec = spec();
        let cap = statement(json!([
            {"name": "gender", "type": "token",
             "definition": "http://hl7.org/fhir/SearchParameter/individual-gender",
             "documentation": "Gender of the patient"},
            {"name": "general-practitioner", "type": "reference",
             "definition": "http://hl7.org/fhir/SearchParameter/Patient-general-practitioner"},
            {"name": "birthdate", "type": "date"}
        ]));
        let list = build_catalog(version(), "Patient", Some(&cap), &[], &spec);
        let got = codes(&list);
        for code in [
            "gender",
            "general-practitioner",
            "birthdate",
            "_id",
            "_lastUpdated",
            "_tag",
            "_profile",
            "_has",
        ] {
            assert!(got.contains(&code), "{code} offered: {got:?}");
        }
        // The capability decides the list: spec-only params are not added.
        assert!(!got.contains(&"family"), "{got:?}");
        let gender = list.iter().find(|p| p.code == "gender").unwrap();
        assert_eq!(gender.param_type, "token");
        assert_eq!(gender.description, "Gender of the patient");
        let gp = list
            .iter()
            .find(|p| p.code == "general-practitioner")
            .unwrap();
        assert!(
            gp.targets.iter().any(|t| t == "Practitioner"),
            "{:?}",
            gp.targets
        );
        let birth = list.iter().find(|p| p.code == "birthdate").unwrap();
        assert!(
            !birth.description.is_empty(),
            "enriched from the spec by code"
        );
        assert_eq!(list.iter().filter(|p| p.code == "_id").count(), 1);
    }

    #[test]
    fn stored_custom_parameters_join_the_capability_list() {
        let loader = SearchParameterLoader::new(version());
        let custom = loader
            .parse_resource(&json!({
                "resourceType": "SearchParameter",
                "url": "http://example.org/SearchParameter/patient-nickname",
                "name": "nickname", "status": "active", "code": "nickname",
                "base": ["Patient"], "type": "string",
                "description": "A custom nickname",
                "expression": "Patient.name.where(use='nickname').given"
            }))
            .expect("custom parses");
        let cap = statement(json!([{"name": "gender", "type": "token"}]));
        let list = build_catalog(
            version(),
            "Patient",
            Some(&cap),
            &[Arc::new(custom)],
            &spec(),
        );
        let nick = list
            .iter()
            .find(|p| p.code == "nickname")
            .expect("custom listed");
        assert_eq!(nick.param_type, "string");
        assert_eq!(nick.description, "A custom nickname");
    }

    #[test]
    fn without_capability_or_storage_the_spec_answers() {
        let list = build_catalog(version(), "Patient", None, &[], &spec());
        let got = codes(&list);
        assert!(
            got.contains(&"family") && got.contains(&"gender"),
            "{got:?}"
        );
    }

    #[test]
    fn each_endpoint_gets_its_own_list() {
        let spec = spec();
        let a = statement(json!([{"name": "gender", "type": "token"}]));
        let b = statement(json!([{"name": "name", "type": "string"}]));
        let la = build_catalog(version(), "Patient", Some(&a), &[], &spec);
        let lb = build_catalog(version(), "Patient", Some(&b), &[], &spec);
        assert!(codes(&la).contains(&"gender") && !codes(&la).contains(&"name"));
        assert!(codes(&lb).contains(&"name") && !codes(&lb).contains(&"gender"));
    }

    #[test]
    fn descriptions_are_one_plain_line_for_the_type() {
        let shared = "Multiple Resources: \n\n* [Patient](patient.html): Gender of the patient\n* [Person](person.html): The gender of the person\n";
        assert_eq!(
            clean_description(shared, "Patient"),
            "Gender of the patient"
        );
        assert_eq!(
            clean_description(shared, "Person"),
            "The gender of the person"
        );
        assert_eq!(
            clean_description("Who the [Patient](patient.html) is", "Patient"),
            "Who the Patient is"
        );
        assert_eq!(clean_description("plain", "Patient"), "plain");
    }

    #[test]
    fn expression_paths_handle_unions_casts_and_filters() {
        assert_eq!(
            expression_paths("Patient", "Patient.gender"),
            vec![vec!["gender"]]
        );
        assert_eq!(
            expression_paths("Patient", "Patient.gender | Practitioner.gender"),
            vec![vec!["gender"]]
        );
        assert_eq!(
            expression_paths("Observation", "(Observation.value as CodeableConcept)"),
            vec![vec!["value"]]
        );
        assert_eq!(
            expression_paths("Patient", "Patient.name.where(use='nickname').given"),
            vec![vec!["name"]]
        );
        assert_eq!(
            expression_paths(
                "Patient",
                "Patient.deceased.exists() and Patient.deceased != false"
            ),
            vec![vec!["deceased"]]
        );
        assert!(expression_paths("Patient", "Observation.code").is_empty());
    }

    #[test]
    fn bindings_resolve_through_the_structure_definition() {
        let v = version();
        let gender = resolve_binding(v, "Patient", "Patient.gender").expect("gender bound");
        assert!(
            gender.value_set.ends_with("/administrative-gender"),
            "{gender:?}"
        );
        assert_eq!(gender.strength, "required");
        let status = resolve_binding(v, "Condition", "Condition.clinicalStatus")
            .expect("clinical-status bound");
        assert!(
            status.value_set.contains("condition-clinical"),
            "{status:?}"
        );
        let obs = resolve_binding(v, "Observation", "Observation.status").expect("status bound");
        assert!(obs.value_set.contains("observation-status"), "{obs:?}");
        assert!(resolve_binding(v, "Patient", "Patient.identifier").is_none());
    }

    #[test]
    fn catalog_carries_binding_and_components() {
        let spec = spec();
        let list = build_catalog(version(), "Patient", None, &[], &spec);
        let gender = list.iter().find(|p| p.code == "gender").unwrap();
        assert!(
            gender
                .binding
                .as_ref()
                .unwrap()
                .value_set
                .ends_with("administrative-gender")
        );
        let obs = build_catalog(version(), "Observation", None, &[], &spec);
        let cvq = obs
            .iter()
            .find(|p| p.code == "code-value-quantity")
            .expect("composite listed");
        assert_eq!(cvq.param_type, "composite");
        let comps: Vec<(&str, &str)> = cvq
            .components
            .iter()
            .map(|c| (c.code.as_str(), c.param_type.as_str()))
            .collect();
        assert_eq!(
            comps,
            vec![("code", "token"), ("value-quantity", "quantity")]
        );
        let date = obs.iter().find(|p| p.code == "date").unwrap();
        assert!(date.comparators.is_empty() || date.comparators.iter().any(|c| c == "ge"));
    }
}
