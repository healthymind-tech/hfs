//! The optional CQL engine sidecar (`HFS_CQL_ENGINE_URL`) that compiles CQL
//! to ELM for libraries published without `application/elm+json`, and the
//! bounded in-memory cache of what it compiled.
//!
//! The engine URL comes only from configuration — never from a request —
//! and the client follows no redirects, so a page can never make this
//! process fetch an arbitrary address.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Per-request timeout of an engine call.
pub(crate) const ENGINE_TIMEOUT: Duration = Duration::from_secs(10);
/// Compiled libraries kept in memory.
const CACHE_ENTRIES: usize = 64;
/// ELM larger than this (serialized) is not cached.
const CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

static ENGINE_URL: RwLock<Option<String>> = RwLock::new(None);

/// Installs the engine base URL (`HFS_CQL_ENGINE_URL`); `None` or an empty
/// string turns compilation off. Only absolute `http`/`https` URLs without
/// credentials, query or fragment are accepted.
pub fn set_cql_engine_url(url: Option<&str>) -> Result<(), String> {
    let parsed = match url.map(str::trim).filter(|u| !u.is_empty()) {
        None => None,
        Some(raw) => {
            let u = reqwest::Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
            if !matches!(u.scheme(), "http" | "https") {
                return Err("the CQL engine URL must be http or https".into());
            }
            if !u.username().is_empty() || u.password().is_some() {
                return Err("the CQL engine URL must not carry credentials".into());
            }
            if u.query().is_some() || u.fragment().is_some() {
                return Err("the CQL engine URL must not carry a query or fragment".into());
            }
            Some(u.as_str().trim_end_matches('/').to_string())
        }
    };
    *ENGINE_URL
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = parsed;
    Ok(())
}

/// The configured engine base URL.
pub(crate) fn engine_url() -> Option<String> {
    ENGINE_URL
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(ENGINE_TIMEOUT)
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default()
    })
}

/// What the engine produced for the main library.
#[derive(Debug)]
pub(crate) struct Compiled {
    pub(crate) elm: Value,
    /// Compile errors and warnings of the main library, as text.
    pub(crate) errors: Vec<String>,
    /// Includes that could not be found on the endpoint.
    pub(crate) missing: Vec<String>,
}

/// Cache key: tenant, FHIR version, library url, version and the SHA-256 of
/// its CQL. Included libraries are not part of the key: a change to an
/// include alone shows after the entry is evicted or the process restarts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub(crate) tenant: String,
    pub(crate) fhir_version: String,
    pub(crate) url: String,
    pub(crate) version: String,
    pub(crate) hash: String,
}

/// Hex SHA-256 of `text`.
pub(crate) fn content_hash(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

struct Lru {
    map: HashMap<CacheKey, (Arc<Compiled>, u64)>,
    tick: u64,
}

fn cache() -> &'static Mutex<Lru> {
    static CACHE: OnceLock<Mutex<Lru>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(Lru {
            map: HashMap::new(),
            tick: 0,
        })
    })
}

pub(crate) fn cached(key: &CacheKey) -> Option<Arc<Compiled>> {
    let mut lru = cache().lock().unwrap_or_else(|p| p.into_inner());
    lru.tick += 1;
    let tick = lru.tick;
    let entry = lru.map.get_mut(key)?;
    entry.1 = tick;
    Some(entry.0.clone())
}

pub(crate) fn store(key: CacheKey, compiled: Arc<Compiled>, size: usize) {
    if size > CACHE_MAX_BYTES {
        return;
    }
    let mut lru = cache().lock().unwrap_or_else(|p| p.into_inner());
    lru.tick += 1;
    let tick = lru.tick;
    if lru.map.len() >= CACHE_ENTRIES
        && !lru.map.contains_key(&key)
        && let Some(oldest) = lru
            .map
            .iter()
            .min_by_key(|(_, (_, t))| *t)
            .map(|(k, _)| k.clone())
    {
        lru.map.remove(&oldest);
    }
    lru.map.insert(key, (compiled, tick));
}

#[cfg(test)]
pub(crate) fn cache_len() -> usize {
    cache().lock().unwrap_or_else(|p| p.into_inner()).map.len()
}

/// Compiles `libraries` (`(name, cql)`, the main one first) with
/// `POST {engine}/compile-all` and returns the main library's ELM and its
/// diagnostics. Annotations and locators are requested; an engine that
/// ignores the options still answers.
pub(crate) async fn compile(
    engine: &str,
    libraries: &[(String, String)],
    main: &str,
) -> Result<(Value, Vec<String>), String> {
    let body = json!({
        "libraries": libraries
            .iter()
            .map(|(name, cql)| json!({"name": name, "cql": cql}))
            .collect::<Vec<_>>(),
        "options": {"annotations": true, "locators": true},
    });
    let url = format!("{engine}/compile-all");
    let response = client().post(&url).json(&body).send().await.map_err(|e| {
        if e.is_timeout() {
            format!(
                "the CQL engine did not answer within {} s",
                ENGINE_TIMEOUT.as_secs()
            )
        } else {
            "the CQL engine could not be reached".to_string()
        }
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("the CQL engine answered {status}"));
    }
    let out: Value = response
        .json()
        .await
        .map_err(|_| "the CQL engine answered with something other than JSON".to_string())?;
    parse_compile_all(&out, main)
}

/// The main library's ELM and diagnostics out of a `/compile-all` answer.
pub(crate) fn parse_compile_all(out: &Value, main: &str) -> Result<(Value, Vec<String>), String> {
    let errors = out
        .get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| {
            e.get("library")
                .and_then(Value::as_str)
                .is_none_or(|l| l == main)
        })
        .filter_map(|e| {
            let msg = e.get("message").and_then(Value::as_str)?;
            let sev = e.get("severity").and_then(Value::as_str).unwrap_or("ERROR");
            Some(match e.get("locator").and_then(Value::as_str) {
                Some(loc) => format!("{sev} {loc}: {msg}"),
                None => format!("{sev}: {msg}"),
            })
        })
        .take(50)
        .collect();
    let elm = out
        .get("libraries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|l| l.get("name").and_then(Value::as_str) == Some(main))
        .and_then(|l| l.get("elm"))
        .filter(|e| e.get("library").is_some())
        .cloned()
        .ok_or_else(|| "the CQL engine returned no ELM for this library".to_string())?;
    Ok((elm, errors))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_url_accepts_only_plain_http_urls() {
        assert!(set_cql_engine_url(Some("ftp://x")).is_err());
        assert!(set_cql_engine_url(Some("http://u:p@x")).is_err());
        assert!(set_cql_engine_url(Some("http://x/?a=1")).is_err());
        assert!(set_cql_engine_url(Some("not a url")).is_err());
    }

    #[test]
    fn compile_all_answers_parse() {
        let out = json!({
            "errors": [
                {"library": "Main", "severity": "ERROR", "message": "bad", "locator": "[3:1, 3:4]"},
                {"library": "Other", "severity": "ERROR", "message": "ignored"}
            ],
            "libraries": [
                {"name": "Other", "elm": {"library": {}}},
                {"name": "Main", "elm": {"library": {"identifier": {"id": "Main"}}}}
            ]
        });
        let (elm, errors) = parse_compile_all(&out, "Main").unwrap();
        assert_eq!(elm["library"]["identifier"]["id"], "Main");
        assert_eq!(errors, vec!["ERROR [3:1, 3:4]: bad".to_string()]);
        assert!(parse_compile_all(&json!({"libraries": []}), "Main").is_err());
    }

    #[test]
    fn cache_is_bounded_and_keyed_by_content() {
        let key = |i: usize| CacheKey {
            tenant: "t".into(),
            fhir_version: "R4".into(),
            url: format!("http://x/Library/{i}"),
            version: String::new(),
            hash: content_hash(&i.to_string()),
        };
        for i in 0..(CACHE_ENTRIES + 10) {
            store(
                key(i),
                Arc::new(Compiled {
                    elm: json!({}),
                    errors: vec![],
                    missing: vec![],
                }),
                10,
            );
        }
        assert!(cache_len() <= CACHE_ENTRIES);
        assert!(cached(&key(CACHE_ENTRIES + 9)).is_some());
        assert!(cached(&key(0)).is_none());
        let mut other = key(CACHE_ENTRIES + 9);
        other.hash = content_hash("changed");
        assert!(cached(&other).is_none());
    }
}
