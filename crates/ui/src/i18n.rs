//! Locale negotiation and Fluent catalog lookup for the web UI.
//!
//! One locale is negotiated per request and carried in request extensions as
//! [`RequestLocale`]; templates resolve catalog keys against it through the
//! [`I18n`] helper. The policy is the one ratified in `crates/ui/docs/multi-language.md`:
//! explicit `?lang=` override (persisted in the `hfs_lang` cookie by the
//! language switcher) → cookie → `Accept-Language` (RFC 4647 Lookup) → `en`.
//!
//! Catalogs live in `locales/<locale>/main.ftl` at the workspace root (reached
//! through this crate's `locales` symlink so `cargo publish` packages them) and are
//! embedded at compile time — no runtime file or CDN dependency, matching the
//! asset stance of this crate. `en` is the source locale and the final
//! fallback: a key missing from a translation renders its English string,
//! never a blank or a crash.

use axum::{
    extract::{FromRequestParts, Request},
    http::{HeaderMap, Uri, header, request::Parts},
    middleware::Next,
    response::Response,
};
use fluent_templates::{Loader, fluent_bundle::FluentValue};
use helios_ui_chrome::number::{UiDecimal, UiNumber};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use unic_langid::{LanguageIdentifier, langid};

#[cfg(not(helios_workspace_locales))]
fluent_templates::static_loader! {
    static LOCALES = {
        locales: "locales",
        fallback_language: "en",
        // The UI renders whole localized sentences into an LTR document; the
        // Unicode bidi isolation marks Fluent adds around placeables by
        // default would only show up as garbage in tests and diffs. Numeric
        // placeables are grouped the locale's way (`70,048` / `70.048`).
        customise: |bundle| {
            bundle.set_use_isolating(false);
            bundle.set_formatter(Some(helios_ui_chrome::number::fluent_formatter));
        },
    };
}

// Same loader against the workspace-root catalogs, for checkouts where the
// `locales` symlink did not materialize as a directory (Windows without
// `core.symlinks`, #1257). `build.rs` sets the cfg.
#[cfg(helios_workspace_locales)]
fluent_templates::static_loader! {
    static LOCALES = {
        locales: "../../locales",
        fallback_language: "en",
        // The UI renders whole localized sentences into an LTR document; the
        // Unicode bidi isolation marks Fluent adds around placeables by
        // default would only show up as garbage in tests and diffs. Numeric
        // placeables are grouped the locale's way (`70,048` / `70.048`).
        customise: |bundle| {
            bundle.set_use_isolating(false);
            bundle.set_formatter(Some(helios_ui_chrome::number::fluent_formatter));
        },
    };
}

static EN: LanguageIdentifier = langid!("en");
static ES: LanguageIdentifier = langid!("es");
static DE: LanguageIdentifier = langid!("de");
static ZH_HANT: LanguageIdentifier = langid!("zh-Hant");

/// Locales the UI can render, in switcher order. `en` first: it is the
/// source locale and the default.
static SUPPORTED: [&LanguageIdentifier; 4] = [&EN, &ES, &DE, &ZH_HANT];

/// Language ranges that name a supported locale under another tag, matched
/// (lower-cased) after the exact set at every truncation step of
/// [`match_supported`]. Traditional Chinese is tagged `zh-TW` by most
/// browsers and `zh-Hant`/`zh-Hant-TW` by the rest; a bare `zh` has no
/// script to go on and lands on the only Chinese catalog we ship.
const ALIASES: [(&str, &LanguageIdentifier); 4] = [
    ("zh-tw", &ZH_HANT),
    ("zh-hk", &ZH_HANT),
    ("zh-mo", &ZH_HANT),
    ("zh", &ZH_HANT),
];

/// Name of the cookie the language switcher sets via `?lang=` — shared with
/// the HTS console (`helios_ui_chrome::LANG_COOKIE`), so one choice follows
/// the operator across both products.
const LANG_COOKIE: &str = helios_ui_chrome::LANG_COOKIE;

/// The locale negotiated for the current request.
///
/// Inserted into request extensions by [`negotiate_locale`]; handlers take it
/// as an (infallible) extractor. Defaults to `en` when the middleware is not
/// installed, so templates always have a locale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestLocale(&'static LanguageIdentifier);

impl Default for RequestLocale {
    fn default() -> Self {
        RequestLocale(&EN)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RequestLocale {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<RequestLocale>()
            .copied()
            .unwrap_or_default())
    }
}

tokio::task_local! {
    /// The request's locale for code that has no extractor at hand (shared
    /// guards such as `idp::console()` that return an error response).
    static CURRENT_LOCALE: RequestLocale;
}

impl RequestLocale {
    /// The locale of the request being handled ([`negotiate_locale`] sets
    /// it); `en` outside a request.
    pub fn current() -> Self {
        CURRENT_LOCALE.try_with(|l| *l).unwrap_or_default()
    }
}

/// Middleware: negotiate the request locale once and expose it in request
/// extensions. When the choice came from an explicit `?lang=` (the language
/// switcher), persist it in the `hfs_lang` cookie so it survives navigation.
pub async fn negotiate_locale(mut request: Request, next: Next) -> Response {
    let (locale, explicit) = negotiate(request.uri(), request.headers());
    request.extensions_mut().insert(RequestLocale(locale));

    let mut response = CURRENT_LOCALE
        .scope(RequestLocale(locale), next.run(request))
        .await;
    // The body varies with the negotiated inputs; without this a shared cache
    // could hand one user's language to another.
    response.headers_mut().append(
        header::VARY,
        header::HeaderValue::from_static("Accept-Language, Cookie"),
    );
    if explicit {
        let cookie = format!("{LANG_COOKIE}={locale}; Path=/; Max-Age=31536000; SameSite=Lax");
        if let Ok(value) = cookie.parse() {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Resolve the locale for a request. Returns the locale and whether it came
/// from an explicit `?lang=` override (which the caller persists in a cookie).
fn negotiate(uri: &Uri, headers: &HeaderMap) -> (&'static LanguageIdentifier, bool) {
    if let Some(locale) = query_lang(uri).as_deref().and_then(match_supported) {
        return (locale, true);
    }
    let locale = cookie_lang(headers)
        .and_then(|tag| match_supported(&tag))
        .or_else(|| accept_language(headers))
        .unwrap_or(&EN);
    (locale, false)
}

/// `lang` value from the query string, if any.
fn query_lang(uri: &Uri) -> Option<String> {
    uri.query()?
        .split('&')
        .find_map(|pair| pair.strip_prefix("lang=").map(str::to_owned))
}

/// `hfs_lang` cookie value, if any.
fn cookie_lang(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            pair.trim()
                .strip_prefix(LANG_COOKIE)?
                .strip_prefix('=')
                .map(str::to_owned)
        })
}

/// Best supported locale for the `Accept-Language` header, if any: ranges in
/// descending quality order, each matched per RFC 4647 §3.4 Lookup.
fn accept_language(headers: &HeaderMap) -> Option<&'static LanguageIdentifier> {
    let header = headers.get(header::ACCEPT_LANGUAGE)?.to_str().ok()?;
    let mut ranges: Vec<(&str, f32)> = header
        .split(',')
        .filter_map(|part| {
            let mut pieces = part.trim().split(';');
            let tag = pieces.next()?.trim();
            if tag.is_empty() || tag == "*" {
                return None;
            }
            let q = pieces
                .find_map(|p| p.trim().strip_prefix("q="))
                .and_then(|q| q.parse().ok())
                .unwrap_or(1.0);
            Some((tag, q))
        })
        .collect();
    // Stable sort: equal-quality ranges keep the client's order.
    ranges.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    ranges.iter().find_map(|(tag, _)| match_supported(tag))
}

/// RFC 4647 §3.4 Lookup of one language range against the supported set:
/// try the full tag, then progressively truncate subtags (`de-CH-1996` →
/// `de-CH` → `de`; `zh-Hant-TW` → `zh-Hant`). Each step also consults
/// [`ALIASES`], so `zh-TW` lands on `zh-Hant` instead of falling through.
fn match_supported(tag: &str) -> Option<&'static LanguageIdentifier> {
    let tag = tag.trim().to_ascii_lowercase();
    let mut range = tag.as_str();
    loop {
        if let Some(locale) = SUPPORTED
            .iter()
            .find(|supported| supported.to_string().eq_ignore_ascii_case(range))
        {
            return Some(locale);
        }
        if let Some((_, locale)) = ALIASES.iter().find(|(alias, _)| *alias == range) {
            return Some(locale);
        }
        let idx = range.rfind('-')?;
        range = &range[..idx];
    }
}

/// Template-side catalog access, bound to the request's negotiated locale.
///
/// Templates hold keys, never English text: `{{ i18n.t("nav-dashboard") }}`.
/// Values are interpolated as Fluent placeables (escaped by Askama on
/// output), never spliced into markup.
#[derive(Clone, Copy)]
pub struct I18n {
    locale: &'static LanguageIdentifier,
}

impl I18n {
    pub fn new(locale: RequestLocale) -> Self {
        I18n { locale: locale.0 }
    }

    /// The source locale (`en`): the global search also matches the
    /// English label of every entry, so English terms work in any locale.
    pub(crate) fn english() -> Self {
        I18n { locale: &EN }
    }

    /// Whether the active locale is the source locale.
    pub(crate) fn is_english(&self) -> bool {
        *self.locale == EN
    }

    /// Constructor from a raw tag, for rendering templates in a specific
    /// locale without building a request (tests, and the design gallery's
    /// side-by-side locale section).
    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        match_supported(tag).map(|locale| I18n { locale })
    }

    /// BCP 47 tag of the active locale — for `<html lang>` and the switcher.
    pub fn lang(&self) -> String {
        self.locale.to_string()
    }

    /// An integer the way this locale writes it: `70,048` in English,
    /// `70.048` in German, `1234` but `12.345` in Spanish — the same rule the
    /// browser applies to the figures page scripts write
    /// (`assets/number.js`), and the one numeric message placeables already
    /// follow. For counts and totals only; identifiers (HTTP statuses, line
    /// numbers, version ids, years) are printed as they are.
    pub fn num(&self, n: impl UiNumber) -> String {
        helios_ui_chrome::number::integer(n.ui_number(), &self.lang())
    }

    /// A decimal rounded to `fraction_digits` places, with this locale's
    /// grouping and decimal separator (`97.3` / `97,3`).
    pub fn dec(&self, x: impl UiDecimal, fraction_digits: usize) -> String {
        helios_ui_chrome::number::decimal(x.ui_decimal(), fraction_digits, &self.lang())
    }

    /// Look up a message. Missing keys fall back to `en` (the loader's
    /// fallback language); an unknown key renders the key itself rather
    /// than crashing or blanking the page.
    pub fn t(&self, key: &str) -> String {
        LOCALES
            .try_lookup(self.locale, key)
            .map(glue_separators)
            .unwrap_or_else(|| key.to_owned())
    }

    /// [`Self::t_args`], or `None` when no catalog defines `key` (optional
    /// messages such as a Verify step's "how to fix").
    pub(crate) fn t_args_opt(&self, key: &str, args: &BTreeMap<String, String>) -> Option<String> {
        // Looked up *with* the arguments: a message with placeables does not
        // resolve through the argument-less lookup.
        let args: HashMap<Cow<'static, str>, FluentValue<'static>> = args
            .iter()
            .map(|(name, value)| {
                (
                    Cow::Owned(name.clone()),
                    FluentValue::String(Cow::Owned(value.clone())),
                )
            })
            .collect();
        LOCALES
            .try_lookup_with_args(self.locale, key, &args)
            .map(glue_separators)
    }

    /// Look up a message with one named placeable, e.g.
    /// `t_arg("status-last-checked", "timestamp", status.checked_at)`.
    pub fn t_arg(&self, key: &str, name: &str, value: impl Into<FluentValue<'static>>) -> String {
        let args: HashMap<Cow<'static, str>, FluentValue<'static>> =
            HashMap::from([(Cow::Owned(name.to_owned()), value.into())]);
        LOCALES
            .try_lookup_with_args(self.locale, key, &args)
            .map(glue_separators)
            .unwrap_or_else(|| key.to_owned())
    }

    /// Look up a message with two named placeables, e.g. the View
    /// Definitions "run" meta (#752):
    /// `t_arg2("vd-results-meta", "rows", rows.to_string(), "ms", ms.to_string())`.
    /// `crates/hts-ui/src/i18n.rs` carries the identical method for its own
    /// catalog lookups.
    pub fn t_arg2(
        &self,
        key: &str,
        name1: &str,
        value1: impl Into<FluentValue<'static>>,
        name2: &str,
        value2: impl Into<FluentValue<'static>>,
    ) -> String {
        let args: HashMap<Cow<'static, str>, FluentValue<'static>> = HashMap::from([
            (Cow::Owned(name1.to_owned()), value1.into()),
            (Cow::Owned(name2.to_owned()), value2.into()),
        ]);
        LOCALES
            .try_lookup_with_args(self.locale, key, &args)
            .map(glue_separators)
            .unwrap_or_else(|| key.to_owned())
    }

    /// Three named placeables — the shape a message needs when one value
    /// selects the plural form and another carries its localized rendering
    /// (`{ $errors -> [one] … *[other] { $count } … }`, #1125).
    ///
    /// Three `(name, value)` pairs are six parameters by construction, like
    /// [`Self::t_arg2`] above; they are not an argument list that wants
    /// grouping into a struct.
    #[allow(clippy::too_many_arguments)]
    pub fn t_arg3(
        &self,
        key: &str,
        name1: &str,
        value1: impl Into<FluentValue<'static>>,
        name2: &str,
        value2: impl Into<FluentValue<'static>>,
        name3: &str,
        value3: impl Into<FluentValue<'static>>,
    ) -> String {
        let args: HashMap<Cow<'static, str>, FluentValue<'static>> = HashMap::from([
            (Cow::Owned(name1.to_owned()), value1.into()),
            (Cow::Owned(name2.to_owned()), value2.into()),
            (Cow::Owned(name3.to_owned()), value3.into()),
        ]);
        LOCALES
            .try_lookup_with_args(self.locale, key, &args)
            .map(glue_separators)
            .unwrap_or_else(|| key.to_owned())
    }

    /// Look up a message with an arbitrary, named-at-runtime set of string
    /// placeables — `t_arg`/`t_arg2` above cover the fixed 1- and 2-argument
    /// call sites everywhere else in this crate, but the ViewDefinition lint
    /// catalog (`vd-lint-*`) interpolates a different argument set per
    /// `helios_sof::lint::DiagnosticCode`, carried as exactly this shape
    /// (`Diagnostic::args`) by the lint itself. Every value is interpolated
    /// as a Fluent string placeable, matching the lint's own args contract:
    /// technical values (keys, expressions, FHIRPath detail) are never
    /// further localized, only spliced into the surrounding sentence
    /// `main.ftl` provides.
    pub fn t_args(&self, key: &str, args: &BTreeMap<String, String>) -> String {
        let args: HashMap<Cow<'static, str>, FluentValue<'static>> = args
            .iter()
            .map(|(name, value)| {
                (
                    Cow::Owned(name.clone()),
                    FluentValue::String(Cow::Owned(value.clone())),
                )
            })
            .collect();
        LOCALES
            .try_lookup_with_args(self.locale, key, &args)
            .map(glue_separators)
            .unwrap_or_else(|| key.to_owned())
    }
}

/// Binds every " · " separator in a message to both of its neighbours with
/// no-break spaces, so a wrapped line never starts or ends with a lone "·":
/// the line breaks at some other space inside the items instead. Messages
/// such as `vd-results-meta` ("{ $rows } rows · { $ms } ms") and the tile
/// subtitles run in narrow cards and table cells.
pub(crate) fn glue_separators(message: String) -> String {
    if message.contains(" · ") {
        message.replace(" · ", "\u{a0}·\u{a0}")
    } else {
        message
    }
}

/// Lets the shared chrome partials resolve catalog keys against this request's
/// locale (#799).
///
/// A forwarding shim, not an adapter: the shared markup needs only the
/// *intersection* of the two products' `I18n` surfaces — a locale tag and a
/// message lookup — and both this type and `helios_hts_ui::I18n` already spell
/// those exactly that way. Nothing is translated, renamed or defaulted here, so
/// the trait cannot become a place where the two implementations quietly
/// diverge. HFS-only methods (`t_arg`, `t_arg2`) deliberately stay off the trait: they
/// are page-level vocabulary, and widening the shared contract to fit them
/// would force HTS to grow methods its own templates never call.
/// `crates/hts-ui/src/i18n.rs` carries the identical shim.
impl helios_ui_chrome::ChromeLabels for I18n {
    fn lang(&self) -> String {
        I18n::lang(self)
    }

    fn t(&self, key: &str) -> String {
        I18n::t(self, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    /// A "·" separator in a message is bound to both neighbours, so it can
    /// neither start nor end a wrapped line (hm/fix-clipped-menus).
    #[test]
    fn separators_in_messages_never_wrap_alone() {
        let i18n = I18n::new(RequestLocale::default());
        let meta = i18n.t_arg2("vd-results-meta", "rows", "3", "ms", "12");
        assert!(!meta.contains(" · "), "{meta:?}");
        assert!(meta.contains("\u{a0}·\u{a0}"), "{meta:?}");
        let plain = i18n.t("ui-combobox-footer-more");
        assert!(!plain.contains(" · "), "{plain:?}");
        assert_eq!(
            glue_separators("a · b · c".into()),
            "a\u{a0}·\u{a0}b\u{a0}·\u{a0}c"
        );
        assert_eq!(glue_separators("no separator".into()), "no separator");
    }

    fn headers(pairs: &[(header::HeaderName, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(name.clone(), HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn optional_messages_with_placeables_resolve_in_every_locale() {
        let mut args = BTreeMap::new();
        args.insert("stated".to_string(), "https://a".to_string());
        args.insert("entered".to_string(), "https://b".to_string());
        let zh = I18n::from_tag("zh-Hant").expect("zh-Hant");
        let text = zh
            .t_args_opt("verify-issuer-mismatch", &args)
            .expect("message with placeables resolves");
        assert!(
            text.contains("https://a")
                && text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
            "{text}"
        );
        assert!(zh.t_args_opt("verify-no-such-message", &args).is_none());
    }

    #[test]
    fn default_locale_is_english() {
        let (locale, explicit) = negotiate(&Uri::from_static("/ui"), &HeaderMap::new());
        assert_eq!(locale, &EN);
        assert!(!explicit);
    }

    #[test]
    fn accept_language_is_matched_by_rfc4647_lookup() {
        let map = headers(&[(header::ACCEPT_LANGUAGE, "de-DE, de;q=0.9, en;q=0.7")]);
        let (locale, _) = negotiate(&Uri::from_static("/ui"), &map);
        assert_eq!(locale, &DE, "de-DE must truncate to supported de");
    }

    #[test]
    fn traditional_chinese_tags_all_negotiate_zh_hant() {
        // Browsers send `zh-TW` (region, no script), `zh-Hant`/`zh-Hant-TW`
        // (script), or a bare `zh`: every one must reach the one Chinese
        // catalog, and the rendered tag stays the canonical `zh-Hant`.
        for header in [
            "zh-TW",
            "zh-Hant",
            "zh-Hant-TW",
            "zh",
            "zh-HK,en;q=0.5",
            "ZH-tw",
        ] {
            let map = headers(&[(header::ACCEPT_LANGUAGE, header)]);
            let (locale, _) = negotiate(&Uri::from_static("/ui"), &map);
            assert_eq!(locale, &ZH_HANT, "{header} must negotiate zh-Hant");
            assert_eq!(locale.to_string(), "zh-Hant");
        }
        // `?lang=` and the cookie accept the same spellings.
        let (locale, explicit) = negotiate(&Uri::from_static("/ui?lang=zh-TW"), &HeaderMap::new());
        assert_eq!(locale, &ZH_HANT);
        assert!(explicit);
        let map = headers(&[(header::COOKIE, "hfs_lang=zh-Hant")]);
        let (locale, _) = negotiate(&Uri::from_static("/ui"), &map);
        assert_eq!(locale, &ZH_HANT);
    }

    #[test]
    fn zh_hant_catalog_renders_and_falls_back_to_english() {
        let zh = I18n { locale: &ZH_HANT };
        assert_eq!(zh.t("nav-resources"), "資源");
        assert_eq!(zh.t("language-zh-hant"), "繁體中文");
        assert_eq!(zh.t_arg("resource-count", "count", 1_200), "1,200筆資源");
        // An unknown key still degrades to the key, through the `en` fallback.
        assert_eq!(zh.t("no-such-key"), "no-such-key");
    }

    #[test]
    fn accept_language_honors_quality_order() {
        let map = headers(&[(header::ACCEPT_LANGUAGE, "fr;q=0.9, es;q=0.8, en;q=0.1")]);
        let (locale, _) = negotiate(&Uri::from_static("/ui"), &map);
        assert_eq!(locale, &ES, "unsupported fr must fall through to es");
    }

    #[test]
    fn cookie_beats_accept_language() {
        let map = headers(&[
            (header::COOKIE, "session=abc; hfs_lang=es"),
            (header::ACCEPT_LANGUAGE, "de"),
        ]);
        let (locale, explicit) = negotiate(&Uri::from_static("/ui"), &map);
        assert_eq!(locale, &ES);
        assert!(!explicit, "a cookie is a saved choice, not a new override");
    }

    #[test]
    fn query_override_beats_everything_and_is_explicit() {
        let map = headers(&[
            (header::COOKIE, "hfs_lang=es"),
            (header::ACCEPT_LANGUAGE, "de"),
        ]);
        let (locale, explicit) = negotiate(&Uri::from_static("/ui/status?lang=de"), &map);
        assert_eq!(locale, &DE);
        assert!(explicit);
    }

    #[test]
    fn unsupported_values_fall_through() {
        let map = headers(&[
            (header::COOKIE, "hfs_lang=klingon"),
            (header::ACCEPT_LANGUAGE, "pt-BR, xx"),
        ]);
        let (locale, explicit) = negotiate(&Uri::from_static("/ui?lang=fr"), &map);
        assert_eq!(locale, &EN, "nothing supported anywhere → en default");
        assert!(!explicit, "an unsupported ?lang= must not set a cookie");
    }

    #[test]
    fn catalog_lookup_translates_and_falls_back() {
        let es = I18n { locale: &ES };
        assert_eq!(es.t("nav-resources"), "Recursos");
        let de = I18n { locale: &DE };
        assert_eq!(de.t("nav-signout"), "Abmelden");
        // Unknown keys render the key, never a blank.
        assert_eq!(de.t("no-such-key"), "no-such-key");
    }

    #[test]
    fn placeables_interpolate_per_locale() {
        let en = I18n { locale: &EN };
        assert_eq!(en.t_arg("health-uptime", "duration", "3d"), "Uptime: 3d");
        let de = I18n { locale: &DE };
        assert_eq!(
            de.t_arg("health-uptime", "duration", "3d"),
            "Betriebszeit: 3d"
        );
    }

    #[test]
    fn t_args_interpolates_a_variable_named_argument_set() {
        let en = I18n { locale: &EN };
        let mut args = BTreeMap::new();
        args.insert("key".to_string(), "columns".to_string());
        assert_eq!(
            en.t_args("vd-lint-unknown-key", &args),
            r#"Unknown key "columns""#
        );
    }

    #[test]
    fn t_args_selector_falls_back_only_when_the_variable_is_present_but_unmatched() {
        // `fluent-templates`' selector lookup behaves differently depending
        // on *how* `$variant` is missing: entirely absent from the args map
        // fails the whole lookup (falls back to the raw key, same as an
        // unknown key), but present with a value that matches no declared
        // variant renders the `*[other]` arm normally. `sql_view_definitions_lint`
        // in `crates/ui/src/lib.rs` relies on exactly this: it always adds
        // an empty `variant` before rendering `vd-lint-missing-required`/
        // `vd-lint-wrong-type` for a diagnostic whose own `args` (the
        // generic `key`/`expected`+`found` shape) never sets one.
        let mut absent = BTreeMap::new();
        absent.insert("key".to_string(), "select".to_string());
        let en = I18n { locale: &EN };
        assert_eq!(
            en.t_args("vd-lint-missing-required", &absent),
            "vd-lint-missing-required",
            "an entirely absent selector variable degrades to the raw key"
        );

        let mut present_but_unmatched = absent.clone();
        present_but_unmatched.insert("variant".to_string(), String::new());
        assert_eq!(
            en.t_args("vd-lint-missing-required", &present_but_unmatched),
            r#"Missing required key "select""#
        );
    }

    #[test]
    fn t_args_selects_on_variant_per_locale() {
        let mut args = BTreeMap::new();
        args.insert("variant".to_string(), "missing".to_string());
        let en = I18n { locale: &EN };
        assert_eq!(
            en.t_args("vd-lint-missing-required", &args),
            "A constant must set exactly one value"
        );
        let es = I18n { locale: &ES };
        assert_eq!(
            es.t_args("vd-lint-missing-required", &args),
            "Una constante debe establecer exactamente un valor"
        );
    }

    /// #821: every `helios_sof::lint::DiagnosticCode` variant must have a
    /// matching `vd-lint-<code>` key in `en` (the same test in
    /// `helios-sof`'s own `lint::tests` pins the wire strings this list
    /// mirrors; `catalogs_share_the_same_key_set` above already proves
    /// `es`/`de` carry the same key set as `en`).
    #[test]
    fn every_diagnostic_code_has_a_vd_lint_catalog_key_in_en() {
        use helios_sof::lint::DiagnosticCode;
        let codes = [
            DiagnosticCode::NotAViewDefinition,
            DiagnosticCode::UnknownKey,
            DiagnosticCode::MissingRequired,
            DiagnosticCode::WrongType,
            DiagnosticCode::EmptyRequired,
            DiagnosticCode::DuplicateColumnName,
            DiagnosticCode::MultipleIterationDirectives,
            DiagnosticCode::SelectWithoutOutput,
            DiagnosticCode::FhirPathSyntax,
            DiagnosticCode::UndeclaredConstant,
            DiagnosticCode::UnknownResourceType,
        ];
        // A stand-in value for every placeable any `vd-lint-*` message might
        // interpolate — `t_args`, not the argument-free `t`, since most of
        // these messages have no rendering at all without their args (a
        // selector on a variable that isn't there fails the lookup
        // entirely, rather than falling back to a partial string): this
        // test only wants to know the key exists and produces *some*
        // rendered sentence, not what any specific argument set says.
        let placeholder_args: BTreeMap<String, String> = [
            "found",
            "key",
            "suggestion",
            "expected",
            "name",
            "variant",
            "keys",
            "detail",
        ]
        .into_iter()
        .map(|arg| (arg.to_string(), "x".to_string()))
        .collect();
        let en = I18n { locale: &EN };
        for code in codes {
            let wire = match serde_json::to_value(code).unwrap() {
                serde_json::Value::String(wire) => wire,
                other => panic!("{code:?} did not serialize to a string: {other:?}"),
            };
            let key = format!("vd-lint-{wire}");
            assert_ne!(
                en.t_args(&key, &placeholder_args),
                key,
                "missing catalog key `{key}`"
            );
        }
    }

    #[test]
    fn two_placeables_interpolate_per_locale() {
        let en = I18n { locale: &EN };
        assert_eq!(
            en.t_arg2("vd-results-meta", "rows", "3", "ms", "12"),
            "3 rows\u{a0}·\u{a0}12 ms"
        );
        let de = I18n { locale: &DE };
        assert_eq!(
            de.t_arg2("vd-results-meta", "rows", "0", "ms", "5"),
            "0 Zeilen\u{a0}·\u{a0}5 ms"
        );
    }

    #[test]
    fn numeric_placeables_group_per_locale() {
        let en = I18n { locale: &EN };
        let de = I18n { locale: &DE };
        let es = I18n { locale: &ES };
        assert_eq!(
            en.t_arg("sp-total", "count", 70_048u64),
            "70,048 parameters"
        );
        assert_eq!(de.t_arg("sp-total", "count", 70_048u64), "70.048 Parameter");
        assert_eq!(
            es.t_arg("sp-total", "count", 1_234u64).split(' ').next(),
            Some("1234")
        );
        // Grouping leaves the plural selection on the raw number.
        assert_eq!(
            en.t_arg("history-metadata-hidden", "count", 1usize),
            "1 metadata change hidden"
        );
        assert_eq!(
            en.t_arg("history-metadata-hidden", "count", 1_200usize),
            "1,200 metadata changes hidden"
        );
        // Identifiers travel as strings and are never grouped.
        assert_eq!(
            en.t_arg(
                "status-last-checked",
                "timestamp",
                1_759_312_345u64.to_string()
            ),
            "Last checked: 1759312345"
        );
    }

    #[test]
    fn num_and_dec_format_per_locale() {
        let en = I18n { locale: &EN };
        let de = I18n { locale: &DE };
        let es = I18n { locale: &ES };
        assert_eq!(en.num(70_048u64), "70,048");
        assert_eq!(de.num(70_048usize), "70.048");
        assert_eq!(es.num(1_234u32), "1234");
        assert_eq!(es.num(12_345i64), "12.345");
        assert_eq!(en.dec(97.26, 1), "97.3");
        assert_eq!(de.dec(97.26, 1), "97,3");
    }

    #[test]
    fn search_elapsed_interpolates_in_all_locales() {
        for (locale, expected) in [
            (&EN, "2 seconds elapsed"),
            (&ES, "2 segundos transcurridos"),
            (&DE, "2 Sekunden vergangen"),
        ] {
            assert_eq!(
                I18n { locale }.t_arg("queries-search-elapsed", "seconds", "2"),
                expected
            );
        }
    }

    #[test]
    fn plural_categories_select_per_cldr() {
        let en = I18n { locale: &EN };
        assert_eq!(en.t_arg("resource-count", "count", 1), "1 resource");
        assert_eq!(en.t_arg("resource-count", "count", 2), "2 resources");
        let de = I18n { locale: &DE };
        assert_eq!(de.t_arg("resource-count", "count", 1), "1 Ressource");
        assert_eq!(de.t_arg("resource-count", "count", 5), "5 Ressourcen");
    }

    #[test]
    fn export_summaries_and_file_counts_pluralize_numeric_arguments_in_every_locale() {
        for (locale, exports, files, running) in [
            (
                &EN,
                ["0 exports", "1 export", "2 exports"],
                ["0 files", "1 file", "2 files"],
                "running",
            ),
            (
                &ES,
                ["0 exportaciones", "1 exportación", "2 exportaciones"],
                ["0 archivos", "1 archivo", "2 archivos"],
                "en curso",
            ),
            (
                &DE,
                ["0 Exporte", "1 Export", "2 Exporte"],
                ["0 Dateien", "1 Datei", "2 Dateien"],
                "laufend",
            ),
        ] {
            let i18n = I18n { locale };
            for count in 0..=2usize {
                for key in ["bulk-export-summary-count", "sql-export-summary-count"] {
                    assert_eq!(
                        i18n.t_arg2(key, "count", count, "running", count),
                        format!("{}\u{a0}·\u{a0}{count} {running}", exports[count])
                    );
                }
                for key in ["bulk-export-files-count", "sql-export-files-count"] {
                    assert_eq!(i18n.t_arg(key, "count", count), files[count]);
                }
            }
        }
    }

    /// `en` is the source of truth: every locale must carry every catalog
    /// file `en` has, define exactly the same message and term set in it, and
    /// keep each message's Fluent structure (locales/README.md). A missing
    /// file or key would silently render English inside a translated page,
    /// so CI fails on it here.
    #[test]
    fn catalogs_share_the_same_key_set() {
        use fluent_syntax::ast::{
            CallArguments, Entry, Expression, InlineExpression, Pattern, PatternElement,
        };
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};

        /// Variables, message/term references and whether a selector is used.
        #[derive(Default, Debug)]
        struct Shape {
            vars: BTreeSet<String>,
            refs: BTreeSet<String>,
            select: bool,
        }

        fn walk_args(args: &CallArguments<String>, shape: &mut Shape) {
            for arg in &args.positional {
                walk_inline(arg, shape);
            }
            for named in &args.named {
                walk_inline(&named.value, shape);
            }
        }
        fn walk_inline(expr: &InlineExpression<String>, shape: &mut Shape) {
            match expr {
                InlineExpression::VariableReference { id } => {
                    shape.vars.insert(id.name.clone());
                }
                InlineExpression::MessageReference { id, attribute } => {
                    let name = match attribute {
                        Some(a) => format!("{}.{}", id.name, a.name),
                        None => id.name.clone(),
                    };
                    shape.refs.insert(name);
                }
                InlineExpression::TermReference { id, arguments, .. } => {
                    shape.refs.insert(format!("-{}", id.name));
                    if let Some(args) = arguments {
                        walk_args(args, shape);
                    }
                }
                InlineExpression::FunctionReference { arguments, .. } => {
                    walk_args(arguments, shape)
                }
                InlineExpression::Placeable { expression } => walk_expr(expression, shape),
                InlineExpression::StringLiteral { .. } | InlineExpression::NumberLiteral { .. } => {
                }
            }
        }
        fn walk_expr(expr: &Expression<String>, shape: &mut Shape) {
            match expr {
                Expression::Select { selector, variants } => {
                    shape.select = true;
                    walk_inline(selector, shape);
                    for variant in variants {
                        walk_pattern(&variant.value, shape);
                    }
                }
                Expression::Inline(inline) => walk_inline(inline, shape),
            }
        }
        fn walk_pattern(pattern: &Pattern<String>, shape: &mut Shape) {
            for element in &pattern.elements {
                if let PatternElement::Placeable { expression } = element {
                    walk_expr(expression, shape);
                }
            }
        }
        fn shape_of(pattern: Option<&Pattern<String>>) -> Option<Shape> {
            pattern.map(|p| {
                let mut shape = Shape::default();
                walk_pattern(p, &mut shape);
                shape
            })
        }

        /// Entry id → (value shape, attribute name → attribute shape).
        type Catalog = BTreeMap<String, (Option<Shape>, BTreeMap<String, Shape>)>;

        let root: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../locales");
        let files_of = |locale: &str| -> BTreeSet<String> {
            std::fs::read_dir(root.join(locale))
                .unwrap_or_else(|e| panic!("read locales/{locale}: {e}"))
                .filter_map(|entry| {
                    let name = entry.ok()?.file_name().into_string().ok()?;
                    name.ends_with(".ftl").then_some(name)
                })
                .collect()
        };
        let catalog_of = |locale: &str, file: &str| -> Catalog {
            let path = root.join(locale).join(file);
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let resource = fluent_syntax::parser::parse(source)
                .unwrap_or_else(|(_, errors)| panic!("{locale}/{file}: {errors:?}"));
            let mut catalog = Catalog::new();
            for entry in &resource.body {
                let (id, value, attributes) = match entry {
                    Entry::Message(m) => (m.id.name.clone(), m.value.as_ref(), &m.attributes),
                    Entry::Term(t) => (format!("-{}", t.id.name), Some(&t.value), &t.attributes),
                    _ => continue,
                };
                let attrs = attributes
                    .iter()
                    .map(|a| (a.id.name.clone(), shape_of(Some(&a.value)).unwrap()))
                    .collect();
                let previous = catalog.insert(id.clone(), (shape_of(value), attrs));
                assert!(
                    previous.is_none(),
                    "{locale}/{file}: `{id}` is defined twice"
                );
            }
            catalog
        };

        let en_files = files_of("en");
        assert!(en_files.contains("main.ftl"));
        let mut problems = Vec::new();
        for locale in ["es", "de", "zh-Hant"] {
            // Chinese does not inflect for number, so zh-Hant may drop a
            // plural selector and the count it selects on; es and de must
            // keep every variable and every selector en has.
            let strict = locale != "zh-Hant";
            let files = files_of(locale);
            for file in files.difference(&en_files) {
                problems.push(format!("{locale}/{file} has no en counterpart"));
            }
            for file in &en_files {
                if !files.contains(file) {
                    problems.push(format!("{locale}/{file} is missing (en/{file} exists)"));
                    continue;
                }
                let en = catalog_of("en", file);
                let tr = catalog_of(locale, file);
                for id in en.keys().filter(|id| !tr.contains_key(*id)) {
                    problems.push(format!("{locale}/{file}: missing `{id}`"));
                }
                for id in tr.keys().filter(|id| !en.contains_key(*id)) {
                    problems.push(format!("{locale}/{file}: `{id}` is not in en"));
                }
                for (id, (en_value, en_attrs)) in &en {
                    let Some((tr_value, tr_attrs)) = tr.get(id) else {
                        continue;
                    };
                    if en_attrs.keys().ne(tr_attrs.keys()) {
                        problems.push(format!(
                            "{locale}/{file}: `{id}` attributes {:?} differ from en {:?}",
                            tr_attrs.keys().collect::<Vec<_>>(),
                            en_attrs.keys().collect::<Vec<_>>()
                        ));
                    }
                    let mut parts = vec![(String::new(), en_value.as_ref(), tr_value.as_ref())];
                    for (name, shape) in en_attrs {
                        parts.push((format!(".{name}"), Some(shape), tr_attrs.get(name)));
                    }
                    for (part, en_shape, tr_shape) in parts {
                        let (en_shape, tr_shape) = match (en_shape, tr_shape) {
                            (Some(e), Some(t)) => (e, t),
                            (None, None) => continue,
                            (e, _) => {
                                problems.push(format!(
                                    "{locale}/{file}: `{id}{part}` value presence differs from en \
                                     (en has a value: {})",
                                    e.is_some()
                                ));
                                continue;
                            }
                        };
                        let vars_ok = if strict {
                            en_shape.vars == tr_shape.vars
                        } else {
                            tr_shape.vars.is_subset(&en_shape.vars)
                        };
                        if !vars_ok {
                            problems.push(format!(
                                "{locale}/{file}: `{id}{part}` variables {:?} vs en {:?}",
                                tr_shape.vars, en_shape.vars
                            ));
                        }
                        if !tr_shape.refs.is_subset(&en_shape.refs)
                            || (strict && tr_shape.refs != en_shape.refs)
                        {
                            problems.push(format!(
                                "{locale}/{file}: `{id}{part}` references {:?} vs en {:?}",
                                tr_shape.refs, en_shape.refs
                            ));
                        }
                        // A translation may add a selector (e.g. Spanish
                        // agreement on an en-invariant count), never drop one.
                        if strict && en_shape.select && !tr_shape.select {
                            problems.push(format!(
                                "{locale}/{file}: `{id}{part}` drops the selector en uses"
                            ));
                        }
                    }
                }
            }
        }
        assert!(
            problems.is_empty(),
            "{} catalog parity problem(s):\n{}",
            problems.len(),
            problems.join("\n")
        );
    }

    /// Every resource-access key the templates and the handler use exists.
    #[test]
    fn resource_access_keys_resolve() {
        for locale in ["en", "zh-Hant", "de", "es"] {
            let i18n = I18n::new(RequestLocale(Box::leak(Box::new(
                locale.parse::<LanguageIdentifier>().unwrap(),
            ))));
            for key in [
                "idpa-title",
                "idpa-kind-fhiruser",
                "idpa-status-missing",
                "idpa-issue-bad-reference",
                "idpa-issue-kind-mismatch",
                "idpa-issue-no-endpoint",
                "idpa-gender-female",
            ] {
                assert_ne!(i18n.t(key), key, "{locale}: {key}");
            }
            let range = i18n.t_arg3("idpa-range", "from", 26, "to", 50, "count", 101);
            assert!(
                range.contains("26") && range.contains("50") && range.contains("101"),
                "{range}"
            );
        }
    }
}
