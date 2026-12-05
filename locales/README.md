# `locales/` — UI message catalogs

This directory holds the **translatable strings for the HFS user interface**,
one subdirectory per locale, in [Project Fluent](https://projectfluent.org/)
(`.ftl`) format.

```
locales/
├── en/*.ftl      ← SOURCE locale (canonical key set) — edit here first
├── es/*.ftl      ← Spanish
├── de/*.ftl      ← German
└── zh-Hant/*.ftl ← Traditional Chinese (Taiwan); also negotiated for zh-TW, zh-Hant-TW and bare zh
```

Each locale carries the same set of files (`main.ftl`, `manager.ftl`,
`idp-console.ftl`, `console-auth.ftl`, `terminology.ftl`, …). `crates/ui` and
`crates/hts-ui` both reach this directory through their `locales` symlink.

## Rules of the road

- **English (`en`) is the source of truth.** Add or rename a key in
  `en/main.ftl` first; every other locale must define the same key set.
- **Missing keys fall back** through the negotiated chain to `en` (see the
  full policy in [`crates/ui/docs/multi-language.md`](../crates/ui/docs/multi-language.md)). A
  missing translation degrades to English, never to a raw key or a blank.
- **Translations are data, not code.** No HTML, no logic, no string
  concatenation in templates — put the whole sentence in the catalog and
  interpolate values with Fluent placeables (`{ $var }`).
- **Pluralization uses CLDR categories** via Fluent selectors (`[one]`,
  `*[other]`, …). Do not build `"1 result(s)"` by hand.
- **Keep keys stable and semantic** (`nav-dashboard`, not `label_17`).
- **Parity is enforced by CI.** `catalogs_share_the_same_key_set` in
  `crates/ui/src/i18n.rs` fails when any locale lacks a file or key that `en`
  has (or has one `en` lacks), when a message's attributes differ, or when a
  translation uses a variable or message/term reference `en` does not supply.
  `es` and `de` must also keep exactly the `en` variables and every selector
  `en` has (they may add one, e.g. for Spanish agreement); `zh-Hant` may drop
  plural selectors and unused variables, since Chinese does not inflect for
  number. `crates/hts-ui/tests/locales.rs` checks the same file and key parity
  from the terminology console's side.

## Style and glossary (es, de)

Address the reader formally: German **Sie** (never *du*), Spanish **usted**
(*Seleccione*, *su*, never *tú*/*tu*). Keep labels short — German UI labels
should be the established short form (`Löschen`, not `Jetzt löschen`), because
buttons, tabs and table headers are sized for English. Keep `{ $placeables }`,
`%js-tokens%`, markup and FHIR operation names (`$expand`, `$validate`)
verbatim. FHIR resource type names (`Patient`, `Bundle`, `CodeSystem`,
`ValueSet`, `ConceptMap`, `CapabilityStatement`, `AuditEvent`,
`ViewDefinition`, …), element names, search-parameter names, and standard
names (SMART on FHIR, OAuth, OpenID Connect, PKCE, JWKS, JWT, IG) stay in
English. German compounds with an English or acronym part take a hyphen
(`Token-Endpunkt`, `IG-Pakete`, `Client-ID`).

| English | Deutsch (de) | Español (es) |
| --- | --- | --- |
| endpoint (FHIR endpoint) | Endpunkt | endpoint (m.) |
| tenant | Mandant | tenant (m.) |
| authorization server | Autorisierungsserver | servidor de autorización |
| realm (built-in IdP) | Realm | realm (m.) |
| identity provider | Identitätsanbieter | proveedor de identidad |
| app / client | App / Client | aplicación / cliente |
| client ID / client secret | Client-ID / Client-Secret | ID de cliente / secreto de cliente |
| scope (OAuth) | Scope | scope (m.) |
| scope (extent, e.g. history scope) | Bereich / Umfang | alcance |
| access token / refresh token | Zugriffstoken / Aktualisierungstoken | token de acceso / token de actualización |
| token endpoint | Token-Endpunkt | endpoint de token |
| issuer | Aussteller | emisor |
| audience (aud) | Audience | audiencia |
| claim | Claim | claim (m.) |
| break-glass (emergency admin) | Notfall- (Notfallzugang) | emergencia (acceso de emergencia) |
| signing key | Signaturschlüssel | clave de firma |
| redirect URI | Weiterleitungs-URI | URI de redirección |
| consent | Zustimmung | consentimiento |
| session | Sitzung | sesión |
| grant (noun) | Berechtigung | concesión |
| user / role / group | Benutzer / Rolle / Gruppe | usuario / rol / grupo |
| account | Konto | cuenta |
| password | Passwort | contraseña |
| sign in / sign out | Anmelden / Abmelden | Iniciar sesión / Cerrar sesión |
| console | Konsole | consola |
| settings | Einstellungen | Configuración |
| console settings | Konsoleneinstellungen | Configuración de la consola |
| overview / dashboard | Übersicht | Resumen / Panel |
| endpoint home | Endpunkt-Startseite | Inicio del endpoint |
| resource | Ressource | recurso |
| resource type | Ressourcentyp | tipo de recurso |
| IG package | IG-Paket | paquete IG |
| profile / extension | Profil / Extension | perfil / extensión |
| validation / validator | Validierung / Validator | validación / validador |
| validation scan | Validierungslauf | análisis de validación |
| terminology (service) | Terminologie(dienst) | (servicio de) terminología |
| code system / value set / concept map | Codesystem / Value Set / Konzeptzuordnung | sistema de códigos / value set / mapa de conceptos |
| subscription | Abonnement | suscripción |
| history / version | Verlauf / Version | historial / versión |
| config history | Konfigurationsverlauf | historial de configuración |
| audit trail / audit log | Audit-Protokoll | registro de auditoría |
| job | Auftrag | trabajo |
| sync / sync job | Synchronisierung / Sync-Auftrag | sincronización / sincronización (labels), trabajo de sincronización (prose) |
| bulk export / bulk import | Massenexport / Massenimport | exportación masiva / importación masiva |
| upload / download | Hochladen / Herunterladen | Subir / Descargar |
| enabled / disabled | Aktiviert / Deaktiviert | Habilitado / Deshabilitado |
| enable / disable | Aktivieren / Deaktivieren | Habilitar / Deshabilitar |
| save / cancel / delete | Speichern / Abbrechen / Löschen | Guardar / Cancelar / Eliminar |
| duplicate (verb) | Duplizieren | Duplicar |
| browse data | Daten durchsuchen | Explorar datos |
| search | Suche (noun) / Suchen (verb) | Búsqueda / Buscar |
| verify / check | Prüfen | Comprobar / Verificar |
| warning / error | Warnung / Fehler | advertencia / error |
| about (nav) | Info | Acerca de |
| viewer / editor / admin (role labels in prose) | Betrachter / Bearbeiter / Administrator | lector / editor / administrador |

## Adding a language

1. Copy `en/` to a new locale directory (e.g. `fr/`).
2. Translate every value; leave keys and placeables untouched.
3. Register the locale in the UI's supported-locale list and add it to the
   language switcher (`language-*` keys).

See [`crates/ui/docs/multi-language.md`](../crates/ui/docs/multi-language.md) for how these
catalogs are loaded, how locale negotiation works end to end, and how UI
localization relates to FHIR content and terminology (SNOMED) localization.
