//! The guided form's typed mutations (hm/editor-smart-inputs).
//!
//! `helios_fhir_validator::editor` owns the structural operations the editor
//! has always had (add, remove, choose a `value[x]` arm, attach an extension,
//! set a primitive). The typed controls need a few more, each one mutation of
//! the posted document like the others:
//!
//! - **set** on a path that does not exist yet (a ghost row's field) creates
//!   it, and a decimal keeps the spelling the user typed;
//! - **code** writes a chosen code into a `code`, `Coding` or
//!   `CodeableConcept` (system + code + display together);
//! - **codes** rebuilds a repeating coded element from a multi-select, in the
//!   chosen order, keeping every existing item it was not told to drop
//!   byte-for-byte (extensions, `text`, extra codings ride along);
//! - **quantity** sets a Quantity's value and UCUM unit in step;
//! - **reference** sets a Reference's `reference` and `display`;
//! - **move** reorders a repeating element.
//!
//! Every operation keeps an extended primitive's `_name` sibling array aligned
//! with its value array, and re-keys the lossless number spellings
//! ([`Lexemes`]) when items shift.

use helios_fhir_validator::{SchemaResolver, Step, editor};
use serde_json::{Map, Value};

use crate::editor_json::Lexemes;

/// The node at `path`, mutable.
fn node_mut<'a>(document: &'a mut Value, path: &[Step]) -> Option<&'a mut Value> {
    let mut current = document;
    for step in path {
        current = match step {
            Step::Field(name) => current.get_mut(name)?,
            Step::Index(index) => current.get_mut(*index)?,
        };
    }
    Some(current)
}

/// Creates whatever is missing along `path` (objects for fields, an array
/// item only when it would be the next index) and returns the node, `Null`
/// when it was just created. `None` when the path runs through a primitive or
/// skips array indices.
fn ensure<'a>(document: &'a mut Value, path: &[Step]) -> Option<&'a mut Value> {
    let mut current = document;
    for (position, step) in path.iter().enumerate() {
        let next_is_index = matches!(path.get(position + 1), Some(Step::Index(_)));
        let fresh = || {
            if next_is_index {
                Value::Array(Vec::new())
            } else {
                Value::Null
            }
        };
        current = match step {
            Step::Field(name) => {
                if current.is_null() {
                    *current = Value::Object(Map::new());
                }
                let object = current.as_object_mut()?;
                object.entry(name.clone()).or_insert_with(fresh)
            }
            Step::Index(index) => {
                if current.is_null() {
                    *current = Value::Array(Vec::new());
                }
                let array = current.as_array_mut()?;
                if *index == array.len() {
                    array.push(fresh());
                }
                array.get_mut(*index)?
            }
        };
    }
    Some(current)
}

/// Removes the node at `path` if it is an empty object (a Coding left with
/// nothing in it), walking up so no `{}` or `[]` is left behind.
fn prune(document: &mut Value, path: &[Step], lexemes: &mut Lexemes) {
    let empty = match editor::node_at(document, path) {
        Some(Value::Object(map)) => map.is_empty(),
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Null) => true,
        _ => false,
    };
    if empty && !path.is_empty() {
        remove(document, path, lexemes);
        if let Some((_, parent)) = path.split_last() {
            prune(document, parent, lexemes);
        }
    }
}

/// The FHIR type declared at `path`.
fn declared_type(
    resolver: &dyn SchemaResolver,
    root: &str,
    document: &Value,
    path: &[Step],
) -> Option<String> {
    editor::schema_at_in(resolver, root, Some(document), path).and_then(|s| s.type_.clone())
}

/// Sets a primitive, creating it (and any missing parent object) when the
/// path does not exist yet. An empty value removes the element. A decimal's
/// spelling is kept (`1.50` stays `1.50`).
pub(crate) fn set(
    resolver: &dyn SchemaResolver,
    root: &str,
    document: &mut Value,
    path: &[Step],
    raw: &str,
    lexemes: &mut Lexemes,
) -> bool {
    let key = editor::path_to_string(path);
    if raw.is_empty() {
        lexemes.forget_below(&key);
        return remove(document, path, lexemes);
    }
    if editor::node_at(document, path).is_none() {
        // Create the slot first so the shared setter coerces by the declared
        // type exactly as it does for an existing field.
        match ensure(document, path) {
            Some(slot) => *slot = Value::String(String::new()),
            None => return false,
        }
    }
    let changed = editor::set_value(resolver, root, document, path, raw);
    if let Some(node @ Value::Number(_)) = node_mut(document, path) {
        // The shared setter goes through f64; take the user's own spelling
        // instead (a build with serde_json's `arbitrary_precision` keeps it
        // in the value, any other build through the recorded lexeme).
        if let Ok(Value::Number(exact)) = serde_json::from_str::<Value>(raw.trim()) {
            *node = Value::Number(exact);
        }
        lexemes.record(&key, raw.trim());
    } else {
        lexemes.forget_below(&key);
    }
    changed
}

/// Removes the node at `path`, keeping an extended primitive array's `_name`
/// sibling aligned and re-keying number spellings.
pub(crate) fn remove(document: &mut Value, path: &[Step], lexemes: &mut Lexemes) -> bool {
    let key = editor::path_to_string(path);
    if let Some((Step::Index(index), parent)) = path.split_last()
        && let Some((Step::Field(name), owner)) = parent.split_last()
    {
        let underscore = format!("_{name}");
        if let Some(Value::Object(object)) = node_mut(document, owner)
            && let Some(Value::Array(shadow)) = object.get_mut(&underscore)
        {
            if *index < shadow.len() {
                shadow.remove(*index);
            }
            if shadow.iter().all(Value::is_null) {
                object.remove(&underscore);
            }
        }
        let removed = editor::remove_at(document, path);
        if removed {
            lexemes.removed_item(&editor::path_to_string(parent), *index);
        }
        return removed;
    }
    lexemes.forget_below(&key);
    editor::remove_at(document, path)
}

/// Moves the array item at `path` to index `to` of the same array.
pub(crate) fn move_item(
    document: &mut Value,
    path: &[Step],
    to: usize,
    lexemes: &mut Lexemes,
) -> bool {
    let Some((Step::Index(from), parent)) = path.split_last() else {
        return false;
    };
    let from = *from;
    let Some(Value::Array(items)) = node_mut(document, parent) else {
        return false;
    };
    if from >= items.len() || to >= items.len() || from == to {
        return false;
    }
    let item = items.remove(from);
    items.insert(to, item);
    if let Some((Step::Field(name), owner)) = parent.split_last()
        && let Some(Value::Object(object)) = node_mut(document, owner)
        && let Some(Value::Array(shadow)) = object.get_mut(&format!("_{name}"))
    {
        while shadow.len() <= from.max(to) {
            shadow.push(Value::Null);
        }
        let item = shadow.remove(from);
        shadow.insert(to, item);
        while shadow.last().is_some_and(Value::is_null) {
            shadow.pop();
        }
    }
    lexemes.moved_item(&editor::path_to_string(parent), from, to);
    true
}

/// Writes `system`/`code`/`display` into a Coding object, keeping every
/// other key (`version`, `userSelected`, extensions). Empty values remove
/// their key.
fn write_coding(coding: &mut Map<String, Value>, system: &str, code: &str, display: &str) {
    for (key, value) in [("system", system), ("code", code), ("display", display)] {
        if value.is_empty() {
            coding.remove(key);
        } else {
            coding.insert(key.to_string(), Value::String(value.to_string()));
        }
    }
}

/// Writes a chosen code at `path` — a `code` primitive, a `Coding`, or a
/// `CodeableConcept` (its first coding; further codings and `text` are kept).
/// An empty `code` clears the coded value; an emptied Coding/CodeableConcept
/// is removed rather than left as `{}`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_code(
    resolver: &dyn SchemaResolver,
    root: &str,
    document: &mut Value,
    path: &[Step],
    system: &str,
    code: &str,
    display: &str,
    lexemes: &mut Lexemes,
) -> bool {
    let type_name = declared_type(resolver, root, document, path).unwrap_or_default();
    match type_name.as_str() {
        "Coding" | "CodeableConcept" => {
            let Some(node) = ensure(document, path) else {
                return false;
            };
            if node.is_null() {
                *node = Value::Object(Map::new());
            }
            let Some(object) = node.as_object_mut() else {
                return false;
            };
            if type_name == "Coding" {
                write_coding(object, system, code, display);
            } else if code.is_empty() {
                if let Some(Value::Array(codings)) = object.get_mut("coding")
                    && !codings.is_empty()
                {
                    codings.remove(0);
                }
                if object
                    .get("coding")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
                {
                    object.remove("coding");
                }
            } else {
                let codings = object
                    .entry("coding")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !codings.is_array() {
                    *codings = Value::Array(Vec::new());
                }
                let array = codings.as_array_mut().expect("array");
                if array.is_empty() {
                    array.push(Value::Object(Map::new()));
                }
                if let Some(first) = array[0].as_object_mut() {
                    write_coding(first, system, code, display);
                }
            }
            prune(document, path, lexemes);
            true
        }
        _ => set(resolver, root, document, path, code, lexemes),
    }
}

/// One entry of a multi-select's ordered result.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct CodesItem {
    /// An existing item of the array, kept as it is.
    #[serde(default)]
    pub index: Option<usize>,
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub display: String,
}

/// Rebuilds the repeating coded element at `path` (the array itself, which
/// may not exist yet) from a multi-select's ordered `items`: existing items
/// named by index are kept untouched, new ones are built as the element's
/// type demands, anything not listed is dropped. An empty result removes the
/// element.
pub(crate) fn set_codes(
    resolver: &dyn SchemaResolver,
    root: &str,
    document: &mut Value,
    path: &[Step],
    items: &[CodesItem],
    lexemes: &mut Lexemes,
) -> bool {
    let type_name = declared_type(resolver, root, document, path).unwrap_or_default();
    let existing: Vec<Value> = editor::node_at(document, path)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let shadow: Option<Vec<Value>> = match path.split_last() {
        Some((Step::Field(name), owner)) => editor::node_at(document, owner)
            .and_then(|o| o.get(format!("_{name}")))
            .and_then(Value::as_array)
            .cloned(),
        _ => None,
    };
    let mut rebuilt = Vec::new();
    let mut new_shadow = Vec::new();
    let mut origin: Vec<Option<usize>> = Vec::new();
    for item in items {
        if let Some(index) = item.index {
            if let Some(value) = existing.get(index) {
                rebuilt.push(value.clone());
                new_shadow.push(
                    shadow
                        .as_ref()
                        .and_then(|s| s.get(index))
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                origin.push(Some(index));
            }
            continue;
        }
        if item.code.is_empty() {
            continue;
        }
        let mut coding = Map::new();
        write_coding(&mut coding, &item.system, &item.code, &item.display);
        let value = match type_name.as_str() {
            "Coding" => Value::Object(coding),
            "CodeableConcept" => {
                let mut concept = Map::new();
                concept.insert("coding".into(), Value::Array(vec![Value::Object(coding)]));
                Value::Object(concept)
            }
            _ => Value::String(item.code.clone()),
        };
        rebuilt.push(value);
        new_shadow.push(Value::Null);
        origin.push(None);
    }

    let key = editor::path_to_string(path);
    lexemes.remap_items(&key, |old| origin.iter().position(|o| *o == Some(old)));

    if rebuilt.is_empty() {
        return remove(document, path, lexemes) || existing.is_empty();
    }
    let Some(slot) = ensure(document, path) else {
        return false;
    };
    *slot = Value::Array(rebuilt);
    if let Some((Step::Field(name), owner)) = path.split_last()
        && let Some(Value::Object(object)) = node_mut(document, owner)
    {
        let underscore = format!("_{name}");
        while new_shadow.last().is_some_and(Value::is_null) {
            new_shadow.pop();
        }
        if new_shadow.is_empty() {
            object.remove(&underscore);
        } else {
            object.insert(underscore, Value::Array(new_shadow));
        }
    }
    true
}

/// Sets a Quantity's value (spelling kept) and unit. A UCUM pick sets
/// `system`/`code` with the unit; a free-text unit clears them, so the coded
/// unit never disagrees with the human one. Empty `value_raw` removes the
/// value; every other key (`comparator`, extensions) is kept.
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_quantity(
    resolver: &dyn SchemaResolver,
    root: &str,
    document: &mut Value,
    path: &[Step],
    value_raw: &str,
    unit: &str,
    system: &str,
    code: &str,
    lexemes: &mut Lexemes,
) -> bool {
    let mut value_path = path.to_vec();
    value_path.push(Step::Field("value".into()));
    if editor::node_at(document, path).is_none() && value_raw.is_empty() && unit.is_empty() {
        return false;
    }
    set(
        resolver,
        root,
        document,
        &value_path,
        value_raw.trim(),
        lexemes,
    );
    let Some(node) = ensure(document, path) else {
        return false;
    };
    if node.is_null() {
        *node = Value::Object(Map::new());
    }
    let Some(object) = node.as_object_mut() else {
        return false;
    };
    let coded = !code.is_empty();
    for (key, text) in [
        ("unit", unit),
        ("system", if coded { system } else { "" }),
        ("code", if coded { code } else { "" }),
    ] {
        if text.is_empty() {
            object.remove(key);
        } else {
            object.insert(key.to_string(), Value::String(text.to_string()));
        }
    }
    prune(document, path, lexemes);
    true
}

/// Sets a Reference's `reference` and `display` (empty removes each); other
/// keys (`type`, `identifier`, extensions) are kept.
pub(crate) fn set_reference(
    document: &mut Value,
    path: &[Step],
    reference: &str,
    display: &str,
    lexemes: &mut Lexemes,
) -> bool {
    let Some(node) = ensure(document, path) else {
        return false;
    };
    if node.is_null() {
        *node = Value::Object(Map::new());
    }
    let Some(object) = node.as_object_mut() else {
        return false;
    };
    for (key, text) in [("reference", reference), ("display", display)] {
        if text.is_empty() {
            object.remove(key);
        } else {
            object.insert(key.to_string(), Value::String(text.to_string()));
        }
    }
    prune(document, path, lexemes);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_fhir::FhirVersion;
    use serde_json::json;
    use std::sync::Arc;

    fn core() -> Arc<helios_fhir_validator::SchemaRegistry> {
        helios_fhir_validator::packs::core_registry(FhirVersion::R4)
    }

    fn p(text: &str) -> Vec<Step> {
        editor::path_from_string(text)
    }

    #[test]
    fn set_creates_a_missing_field_and_keeps_decimal_spelling() {
        let registry = core();
        let mut doc =
            json!({"resourceType": "Observation", "status": "final", "code": {"text": "x"}});
        let mut lex = Lexemes::default();
        assert!(set(
            &*registry,
            "Observation",
            &mut doc,
            &p("valueQuantity.value"),
            "1.50",
            &mut lex
        ));
        assert_eq!(doc["valueQuantity"]["value"].as_f64(), Some(1.5));
        assert_eq!(
            crate::editor_json::to_string(&doc, &lex),
            r#"{"resourceType":"Observation","status":"final","code":{"text":"x"},"valueQuantity":{"value":1.50}}"#
        );
        // A repeating primitive's ghost writes its first item.
        let mut doc = json!({"resourceType": "Patient", "name": [{"family": "X"}]});
        assert!(set(
            &*registry,
            "Patient",
            &mut doc,
            &p("name.0.given.0"),
            "Ann",
            &mut lex
        ));
        assert_eq!(doc["name"][0]["given"], json!(["Ann"]));
        // Integers become numbers, dates stay strings.
        assert!(set(
            &*registry,
            "Patient",
            &mut doc,
            &p("multipleBirthInteger"),
            "2",
            &mut lex
        ));
        assert_eq!(doc["multipleBirthInteger"], json!(2));
        assert!(set(
            &*registry,
            "Patient",
            &mut doc,
            &p("birthDate"),
            "1974",
            &mut lex
        ));
        assert_eq!(doc["birthDate"], json!("1974"));
    }

    #[test]
    fn set_code_fills_coding_and_concept_and_keeps_the_rest() {
        let registry = core();
        let mut lex = Lexemes::default();
        let mut doc = json!({"resourceType": "Observation", "status": "final", "code": {"text": "x"},
            "interpretation": [{"text": "keep", "coding": [{"system": "s", "code": "c", "extension": [{"url": "u", "valueString": "v"}]}, {"system": "other", "code": "o"}]}]});
        let sys = "http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation";
        assert!(set_code(
            &*registry,
            "Observation",
            &mut doc,
            &p("interpretation.0"),
            sys,
            "H",
            "High",
            &mut lex
        ));
        let concept = &doc["interpretation"][0];
        assert_eq!(concept["text"], "keep");
        assert_eq!(
            concept["coding"][0],
            json!({"system": sys, "code": "H", "extension": [{"url": "u", "valueString": "v"}], "display": "High"})
        );
        assert_eq!(concept["coding"][1]["code"], "o");

        // A missing CodeableConcept is created.
        let mut doc = json!({"resourceType": "Condition", "subject": {"reference": "Patient/1"}});
        let cs = "http://terminology.hl7.org/CodeSystem/condition-clinical";
        assert!(set_code(
            &*registry,
            "Condition",
            &mut doc,
            &p("clinicalStatus"),
            cs,
            "active",
            "Active",
            &mut lex
        ));
        assert_eq!(
            doc["clinicalStatus"],
            json!({"coding": [{"system": cs, "code": "active", "display": "Active"}]})
        );
        // Clearing it removes the emptied concept entirely.
        assert!(set_code(
            &*registry,
            "Condition",
            &mut doc,
            &p("clinicalStatus"),
            "",
            "",
            "",
            &mut lex
        ));
        assert!(doc.get("clinicalStatus").is_none());

        // A code primitive takes the bare code.
        let mut doc = json!({"resourceType": "Patient"});
        assert!(set_code(
            &*registry,
            "Patient",
            &mut doc,
            &p("gender"),
            "http://hl7.org/fhir/administrative-gender",
            "female",
            "Female",
            &mut lex
        ));
        assert_eq!(doc["gender"], "female");
    }

    #[test]
    fn set_codes_keeps_existing_items_reorders_and_aligns_the_shadow_array() {
        let registry = core();
        let mut lex = Lexemes::default();
        let mut doc = json!({"resourceType": "Observation", "status": "final", "code": {"text": "x"},
        "category": [
            {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/observation-category", "code": "laboratory"}], "text": "lab"},
            {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/observation-category", "code": "survey"}]}
        ]});
        let items = vec![
            CodesItem {
                index: Some(1),
                system: String::new(),
                code: String::new(),
                display: String::new(),
            },
            CodesItem {
                index: None,
                system: "http://terminology.hl7.org/CodeSystem/observation-category".into(),
                code: "vital-signs".into(),
                display: "Vital Signs".into(),
            },
        ];
        assert!(set_codes(
            &*registry,
            "Observation",
            &mut doc,
            &p("category"),
            &items,
            &mut lex
        ));
        let category = doc["category"].as_array().unwrap();
        assert_eq!(category.len(), 2);
        assert_eq!(category[0]["coding"][0]["code"], "survey");
        assert_eq!(category[1]["coding"][0]["code"], "vital-signs");
        assert_eq!(category[1]["coding"][0]["display"], "Vital Signs");

        // A repeating `code` primitive with an extended item keeps `_x` aligned.
        let mut doc = json!({"resourceType": "Questionnaire", "status": "draft",
            "subjectType": ["Patient", "Group"], "_subjectType": [null, {"extension": [{"url": "u", "valueString": "g"}]}]});
        let items = vec![
            CodesItem {
                index: Some(1),
                system: String::new(),
                code: String::new(),
                display: String::new(),
            },
            CodesItem {
                index: None,
                system: String::new(),
                code: "Device".into(),
                display: String::new(),
            },
        ];
        assert!(set_codes(
            &*registry,
            "Questionnaire",
            &mut doc,
            &p("subjectType"),
            &items,
            &mut lex
        ));
        assert_eq!(doc["subjectType"], json!(["Group", "Device"]));
        assert_eq!(
            doc["_subjectType"],
            json!([{"extension": [{"url": "u", "valueString": "g"}]}])
        );

        // Empty removes the element; a missing one is created.
        assert!(set_codes(
            &*registry,
            "Questionnaire",
            &mut doc,
            &p("subjectType"),
            &[],
            &mut lex
        ));
        assert!(doc.get("subjectType").is_none() && doc.get("_subjectType").is_none());
        let items = vec![CodesItem {
            index: None,
            system: String::new(),
            code: "Patient".into(),
            display: String::new(),
        }];
        assert!(set_codes(
            &*registry,
            "Questionnaire",
            &mut doc,
            &p("subjectType"),
            &items,
            &mut lex
        ));
        assert_eq!(doc["subjectType"], json!(["Patient"]));
    }

    #[test]
    fn quantity_reference_move_and_remove() {
        let registry = core();
        let mut lex = Lexemes::default();
        let mut doc = json!({"resourceType": "Observation", "status": "final", "code": {"text": "x"},
            "valueQuantity": {"value": 1, "comparator": "<", "unit": "x", "system": "s", "code": "c"}});
        assert!(set_quantity(
            &*registry,
            "Observation",
            &mut doc,
            &p("valueQuantity"),
            "2.50",
            "mmHg",
            "http://unitsofmeasure.org",
            "mm[Hg]",
            &mut lex
        ));
        assert_eq!(
            crate::editor_json::to_string(&doc["valueQuantity"], &{
                let mut l = Lexemes::default();
                l.record("value", "2.50");
                l
            }),
            r#"{"value":2.50,"comparator":"<","unit":"mmHg","system":"http://unitsofmeasure.org","code":"mm[Hg]"}"#
        );
        assert!(set_quantity(
            &*registry,
            "Observation",
            &mut doc,
            &p("valueQuantity"),
            "2.50",
            "tabs",
            "",
            "",
            &mut lex
        ));
        assert!(
            doc["valueQuantity"].get("system").is_none()
                && doc["valueQuantity"].get("code").is_none()
        );

        assert!(set_reference(
            &mut doc,
            &p("subject"),
            "Patient/7",
            "Ann",
            &mut lex
        ));
        assert_eq!(
            doc["subject"],
            json!({"reference": "Patient/7", "display": "Ann"})
        );

        let mut doc = json!({"resourceType": "Patient", "name": [{"given": ["a", "b", "c"], "_given": [null, {"id": "x"}]}]});
        assert!(move_item(&mut doc, &p("name.0.given.1"), 0, &mut lex));
        assert_eq!(doc["name"][0]["given"], json!(["b", "a", "c"]));
        assert_eq!(doc["name"][0]["_given"], json!([{"id": "x"}]));
        assert!(remove(&mut doc, &p("name.0.given.0"), &mut lex));
        assert_eq!(doc["name"][0]["given"], json!(["a", "c"]));
        assert!(doc["name"][0].get("_given").is_none());
    }
}
