# "Configure, then verify" reports (crates/auth/src/verify.rs).
# Gebietsschema: Deutsch (de)
# Every step carries a code: `verify-{code}` is the message, `verify-{code}-fix`
# says how to fix it. Keep keys in step with zh-Hant/verify.ftl.

## Step titles

verify-step-mode = Authentifizierungsmodus
verify-step-input = Eingabeformat
verify-step-outbound = Ausgehende Richtlinie
verify-step-connect = Verbindung
verify-step-discovery = Discovery-Dokument
verify-step-issuer = Aussteller
verify-step-jwks-url = JWKS-URL
verify-step-jwks = Signaturschlüssel (JWKS)
verify-step-algorithms = Algorithmen
verify-step-smart = SMART-Funktionen
verify-step-audience = Audience
verify-step-audience-shared = Audience mit anderen Endpunkten geteilt
verify-step-token = Token
verify-step-metadata = CapabilityStatement
verify-step-lookup = Code-Lookup
verify-step-expand = Value-Set-Expansion
verify-step-latency = Antwortzeit
verify-step-counts = Ressourcenanzahl
verify-step-write = Schreibberechtigung
verify-step-incremental = Inkrementelle Sync

## Shared

verify-skipped-after-failure = Nicht geprüft: Schritt { $after } ist zuvor fehlgeschlagen.
verify-skipped-after-failure-fix = Beheben Sie diesen Schritt und prüfen Sie erneut.

verify-mode-off = Die Authentifizierung ist ausgeschaltet: Es werden keine Anmeldedaten benötigt und Tokens werden ignoriert.
verify-token-mode-off = Das Token wurde nicht geprüft, da die Authentifizierung ausgeschaltet ist.

verify-input-ok = Alle URLs sind korrekt formatiert.
verify-input-required = { $field } ist erforderlich.
verify-input-required-fix = Füllen Sie { $field } aus.
verify-input-not-url = „{ $value }“ ist keine Webadresse.
verify-input-not-url-fix = Geben Sie eine vollständige URL ein, die mit https:// beginnt, zum Beispiel https://idp.example.org/realms/fhir.
verify-input-plain-http = { $field } verwendet unverschlüsseltes http: Schlüssel und Tokens werden unverschlüsselt übertragen.
verify-input-plain-http-fix = Verwenden Sie https, sofern der Server es anbietet.

verify-outbound-trusted = Vom Betreiber festgelegt: Die ausgehende Richtlinie gilt nicht.
verify-outbound-ok = Die ausgehende Richtlinie erlaubt { $hosts }.
verify-outbound-blocked = Die ausgehende Richtlinie erlaubt keine Verbindungen zu { $host }.
verify-outbound-blocked-fix = Fügen Sie { $host } zu HFS_OUTBOUND_ALLOW hinzu und starten Sie den Server neu, oder verwenden Sie eine öffentliche https-Adresse.
verify-outbound-plain-http = { $host } wird über unverschlüsseltes http erreicht; das ist nur für Hosts in HFS_OUTBOUND_ALLOW erlaubt.
verify-outbound-plain-http-fix = Verwenden Sie https, oder fügen Sie { $host } zu HFS_OUTBOUND_ALLOW hinzu und starten Sie den Server neu.
verify-outbound-credentials = Die URL enthält einen Benutzernamen oder ein Passwort.
verify-outbound-credentials-fix = Entfernen Sie den Teil benutzer:passwort@; geben Sie Anmeldedaten in den dafür vorgesehenen Feldern ein.

verify-connect-ok = Verbunden mit { $host }.
verify-connect-dns = Der Hostname { $host } existiert nicht (DNS-Auflösung fehlgeschlagen).
verify-connect-dns-fix = Prüfen Sie die Schreibweise des Hostnamens und ob dieser Server ihn auflösen kann.
verify-connect-refused = { $host } hat die Verbindung abgelehnt: Unter dieser Adresse und diesem Port lauscht kein Dienst.
verify-connect-refused-fix = Prüfen Sie den Port und ob der Server läuft.
verify-connect-timeout = { $host } hat nicht rechtzeitig geantwortet.
verify-connect-timeout-fix = Prüfen Sie, ob der Server erreichbar ist und keine Firewall diesen Server blockiert.
verify-connect-tls = Die sichere Verbindung zu { $host } ist fehlgeschlagen (TLS: Zertifikat oder Protokoll).
verify-connect-tls-fix = Prüfen Sie das Zertifikat (abgelaufen, selbstsigniert, falscher Hostname) oder ob der Server auf diesem Port https spricht.
verify-connect-failed = { $host } ist nicht erreichbar.
verify-connect-failed-fix = Prüfen Sie die URL und das Netzwerk zwischen diesem Server und { $host }.

## Endpoint authentication

verify-discovery-ok = Discovery-Dokument gefunden.
verify-discovery-404 = Kein Discovery-Dokument unter { $url }.
verify-discovery-404-fix = Prüfen Sie den Aussteller-Pfad (Keycloak: https://host/realms/<realm>).
verify-discovery-status = Die URL des Discovery-Dokuments hat mit HTTP { $status } geantwortet.
verify-discovery-status-fix = Prüfen Sie die Aussteller-URL und ob der Identitätsanbieter fehlerfrei läuft.
verify-discovery-html = Die URL hat mit einer Webseite statt mit JSON geantwortet.
verify-discovery-html-fix = Der Aussteller ist vermutlich eine Anmeldeseite oder ein Proxy. Geben Sie den Aussteller genau so ein, wie der Identitätsanbieter ihn angibt.
verify-discovery-not-json = Die Antwort unter { $url } ist kein JSON-Discovery-Dokument.
verify-discovery-not-json-fix = Prüfen Sie den Aussteller-Pfad; der Identitätsanbieter muss darunter .well-known/openid-configuration bereitstellen.

verify-issuer-ok = Der Identitätsanbieter gibt denselben Aussteller an.
verify-issuer-mismatch = Der IdP gibt als Aussteller { $stated } an; Sie haben { $entered } eingegeben. Jedes Token würde abgelehnt.
verify-issuer-mismatch-fix = Verwenden Sie { $stated } als Aussteller.
verify-issuer-not-stated = Das Discovery-Dokument gibt keinen Aussteller an.
verify-issuer-not-stated-fix = Prüfen Sie, ob die URL auf einen OpenID-Connect-Identitätsanbieter verweist.

verify-jwks-url-ok = Die JWKS-URL stimmt mit der vom Aussteller veröffentlichten überein.
verify-jwks-url-from-discovery = Die JWKS-URL ist leer; der Aussteller veröffentlicht { $discovered }.
verify-jwks-url-from-discovery-fix = Lassen Sie das Feld leer oder übernehmen Sie den Wert aus dem Discovery-Dokument.
verify-jwks-url-differs = Die JWKS-URL ist { $configured }, der Aussteller veröffentlicht jedoch { $discovered }.
verify-jwks-url-differs-fix = Verwenden Sie die veröffentlichte JWKS-URL, sofern Sie den Grund für die Abweichung nicht kennen.
verify-jwks-url-missing = Keine JWKS-URL: Das Feld ist leer und der Aussteller veröffentlicht keine.
verify-jwks-url-missing-fix = Geben Sie die JWKS-URL des Identitätsanbieters ein.

verify-jwks-ok = { $count } Signaturschlüssel: { $kids } ({ $algs }).
verify-jwks-empty = Das JWKS enthält keinen Signaturschlüssel.
verify-jwks-empty-fix = Erstellen oder aktivieren Sie einen Signaturschlüssel im Identitätsanbieter.
verify-jwks-no-usable-key = Das JWKS enthält { $count } Schlüssel, aber keiner ist ein Signaturschlüssel mit Schlüssel-ID (kid).
verify-jwks-no-usable-key-fix = Veröffentlichen Sie Signaturschlüssel mit "use": "sig" und einer "kid".
verify-jwks-not-json = Die JWKS-URL hat nicht mit einem JSON-Schlüsselsatz geantwortet.
verify-jwks-not-json-fix = Prüfen Sie die JWKS-URL; sie muss ein JSON-Objekt mit einer "keys"-Liste zurückgeben.
verify-jwks-404 = Kein JWKS unter { $url }.
verify-jwks-404-fix = Prüfen Sie die JWKS-URL oder lassen Sie sie leer, um die vom Aussteller veröffentlichte zu verwenden.
verify-jwks-status = Die JWKS-URL hat mit HTTP { $status } geantwortet.
verify-jwks-status-fix = Prüfen Sie die JWKS-URL und ob der Identitätsanbieter fehlerfrei läuft.
verify-jwks-unreachable = Das JWKS unter { $url } konnte nicht abgerufen werden ({ $reason }).
verify-jwks-unreachable-fix = Prüfen Sie Host und Port der JWKS-URL sowie die ausgehende Richtlinie.
verify-jwks-foreign-keys = Die Schlüssel unter { $configured } gehören nicht zum Aussteller: Keine ihrer Schlüssel-IDs erscheint unter { $discovered }. Die Signaturprüfung von Tokens würde fehlschlagen.
verify-jwks-foreign-keys-fix = Das JWKS gehört zu einem anderen Realm oder Identitätsanbieter. Verwenden Sie { $discovered }.

verify-algorithms-ok = Mit { $algorithms } signierte Tokens können geprüft werden.
verify-algorithms-unsupported = Keiner der akzeptierten Algorithmen ({ $configured }) wird unterstützt. Unterstützt: { $supported }.
verify-algorithms-unsupported-fix = Wählen Sie Algorithmen aus { $supported }.
verify-algorithms-no-match = Die akzeptierten Algorithmen ({ $configured }) passen zu keinem der Schlüssel ({ $keys }).
verify-algorithms-no-match-fix = Akzeptieren Sie { $keys }, oder lassen Sie den Identitätsanbieter mit einem von { $configured } signieren.

verify-smart-ok = Autorisierungs- und Token-Endpunkt mit PKCE werden angeboten (Grant-Typen: { $grants }).
verify-smart-no-token = Das Discovery-Dokument enthält keinen Token-Endpunkt (fehlt: { $missing }).
verify-smart-no-token-fix = Clients können von diesem Aussteller keine Tokens beziehen. Prüfen Sie die Konfiguration des Identitätsanbieters.
verify-smart-no-authorize = Das Discovery-Dokument enthält keinen Autorisierungs-Endpunkt (fehlt: { $missing }).
verify-smart-no-authorize-fix = Apps können keine Benutzer anmelden; nur Backend-Dienste (Client Credentials) funktionieren.
verify-smart-no-pkce = PKCE S256 wird nicht angeboten (fehlt: { $missing }).
verify-smart-no-pkce-fix = Aktivieren Sie PKCE (S256) für Clients im Identitätsanbieter; SMART-Apps setzen es voraus.
verify-smart-no-client-credentials = Der Grant client_credentials wird nicht angeboten (fehlt: { $missing }).
verify-smart-no-client-credentials-fix = Aktivieren Sie Dienstkonten / Client Credentials, wenn sich Backend-Dienste verbinden müssen.

verify-audience-ok = Tokens müssen für { $audience } ausgestellt sein.
verify-audience-missing = Keine Audience: Jedes Token dieses Ausstellers wird akzeptiert, auch Tokens für andere Dienste.
verify-audience-missing-fix = Setzen Sie Audience auf einen Wert, den nur Tokens dieses Endpunkts tragen, und fügen Sie im IdP einen Audience-Mapper hinzu.
verify-audience-shared = Endpunkt { $other } hat denselben Aussteller und dieselbe Audience: Ein Token für den einen wird vom anderen akzeptiert.
verify-audience-shared-fix = Geben Sie jedem Endpunkt eine eigene Audience.

verify-token-ok = Das Token wird akzeptiert: Subject { $sub }, Scopes { $scopes }.
verify-token-audience = Die Audience des Tokens ist { $got }; dieser Endpunkt erwartet { $expected }.
verify-token-audience-fix = Fügen Sie im IdP einen Audience-Mapper hinzu oder ändern Sie Audience.
verify-token-expired = Das Token ist um { $expired_at } abgelaufen.
verify-token-expired-fix = Fordern Sie ein neues Token an und versuchen Sie es erneut.
verify-token-signature = Die Signatur des Tokens passt nicht zu den Signaturschlüsseln.
verify-token-signature-fix = Das Token wurde vermutlich von einem anderen Realm oder Identitätsanbieter ausgestellt. Prüfen Sie Aussteller und JWKS-URL.
verify-token-issuer = Der Aussteller des Tokens ist { $got }; dieser Endpunkt erwartet { $expected }.
verify-token-issuer-fix = Fordern Sie das Token bei { $expected } an oder korrigieren Sie den Aussteller.
verify-token-algorithm = Das Token ist mit { $alg } signiert, was dieser Endpunkt nicht akzeptiert.
verify-token-algorithm-fix = Fügen Sie { $alg } zu den akzeptierten Algorithmen hinzu.
verify-token-malformed = Dies ist kein JWT.
verify-token-malformed-fix = Fügen Sie das Zugriffstoken selbst ein (drei durch Punkte getrennte Teile), ohne Anführungszeichen.
verify-token-not-yet-valid = Das Token ist noch nicht gültig.
verify-token-not-yet-valid-fix = Prüfen Sie die Uhren dieses Servers und des Identitätsanbieters.
verify-token-missing-claim = Dem Token fehlt der erforderliche Claim { $claim }.
verify-token-missing-claim-fix = Konfigurieren Sie den Identitätsanbieter so, dass er { $claim } aufnimmt.
verify-token-refused = Das Token wird abgelehnt.
verify-token-refused-fix = Prüfen Sie die Anmeldedaten und die Angaben im Token.

## Terminology server

verify-metadata-ok = { $software } { $version } antwortet (FHIR { $fhir }).
verify-metadata-404 = Kein CapabilityStatement unter { $url }.
verify-metadata-404-fix = Dies ist vermutlich nicht die FHIR-Basis-URL. Terminologieserver liegen meist unter einem Pfad wie /fhir oder /tx.
verify-metadata-unauthorized = Der Server hat /metadata abgelehnt (HTTP { $status }).
verify-metadata-unauthorized-fix = Geben Sie ein Token ein, das der Server akzeptiert.
verify-metadata-status = /metadata hat mit HTTP { $status } geantwortet.
verify-metadata-status-fix = Prüfen Sie die URL und ob der Server fehlerfrei läuft.
verify-metadata-not-fhir = Die URL hat nicht mit einem FHIR-CapabilityStatement geantwortet.
verify-metadata-not-fhir-fix = Prüfen Sie, ob die URL die FHIR-Basis des Servers ist.
verify-token-accepted = Der Server akzeptiert die Anmeldedaten.
verify-token-not-checkable = Der Server antwortet auch ohne Anmeldedaten, daher konnte das Token nicht geprüft werden.
verify-lookup-ok = LOINC 8867-4 wird zu „{ $display }“ aufgelöst.
verify-lookup-missing-system = Der Server kennt { $system } nicht.
verify-lookup-missing-system-fix = Importieren Sie die Terminologie (zum Beispiel LOINC) in den Terminologieserver.
verify-lookup-failed = Der Code-Lookup ist fehlgeschlagen.
verify-lookup-failed-fix = Prüfen Sie das Serverprotokoll; $lookup muss für die Validierung funktionieren.
verify-expand-ok = Administrative Gender wird zu { $count } Code(s) expandiert.
verify-expand-missing = Der Server kann { $valueset } nicht expandieren.
verify-expand-missing-fix = Laden Sie die FHIR-Core-Value-Sets in den Terminologieserver.
verify-expand-failed = Die Value-Set-Expansion ist fehlgeschlagen.
verify-expand-failed-fix = Prüfen Sie das Serverprotokoll; $expand muss für die Validierung funktionieren.
verify-latency-ok = Die langsamste Antwort dauerte { $ms } ms (Timeout { $timeout_ms } ms).
verify-latency-high = Die langsamste Antwort dauerte { $ms } ms, mehr als die Hälfte des Timeouts von { $timeout_ms } ms.
verify-latency-high-fix = Erhöhen Sie das Timeout oder verwenden Sie einen Terminologieserver, der näher an diesem liegt.

## Sync peers

verify-metadata-version-mismatch = Der Server spricht FHIR { $got }; dieser Auftrag erwartet { $expected }.
verify-metadata-version-mismatch-fix = Wählen Sie einen Server mit derselben FHIR-Version oder ändern Sie die FHIR-Version des Auftrags.
verify-token-issued = Der Token-Endpunkt hat ein Zugriffstoken ausgestellt.
verify-token-invalid-client = Der Token-Endpunkt hat den Client abgelehnt.
verify-token-invalid-client-fix = Prüfen Sie Client-ID und Client-Secret.
verify-token-invalid-scope = Der Token-Endpunkt hat den angeforderten Scope abgelehnt.
verify-token-invalid-scope-fix = Fordern Sie nur Scopes an, die dem Client erlaubt sind, zum Beispiel system/*.rs.
verify-token-endpoint-404 = Kein Token-Endpunkt unter { $url }.
verify-token-endpoint-404-fix = Prüfen Sie die Token-URL.
verify-token-endpoint-unreachable = Der Token-Endpunkt war nicht erreichbar ({ $reason }).
verify-token-endpoint-unreachable-fix = Prüfen Sie Host und Port der Token-URL sowie die ausgehende Richtlinie.
verify-token-bad-response = Der Token-Endpunkt hat mit HTTP { $status } ohne Zugriffstoken geantwortet.
verify-token-bad-response-fix = Prüfen Sie, ob die Token-URL der OAuth-Token-Endpunkt ist.
verify-token-error = Der Token-Endpunkt hat mit { $error } geantwortet.
verify-token-error-fix = Prüfen Sie die Client-Einstellungen im Identitätsanbieter.
verify-token-required = Der Server erfordert eine Authentifizierung.
verify-token-required-fix = Wählen Sie einen Authentifizierungstyp und geben Sie Anmeldedaten ein.
verify-token-not-needed = Der Server antwortet ohne Anmeldedaten.
verify-counts-ok = { $summary }
verify-counts-no-types = Keine Ressourcentypen ausgewählt: Alle Typen werden kopiert, daher wurde keiner gezählt.
verify-counts-unknown-type = Der Server bietet { $type } nicht an.
verify-counts-unknown-type-fix = Entfernen Sie { $type } aus den Ressourcentypen oder prüfen Sie die FHIR-Version des Servers.
verify-counts-refused = Der Server hat die Suche abgelehnt (HTTP { $status }).
verify-counts-refused-fix = Prüfen Sie, ob die Anmeldedaten das Lesen dieser Ressourcentypen erlauben.
verify-write-ok = Der Server bietet create und update für die ausgewählten Typen an.
verify-write-not-advertised = Der Server bietet create oder update für { $types } nicht an.
verify-write-not-advertised-fix = Schreibzugriffe auf diese Typen werden möglicherweise abgelehnt. Prüfen Sie das CapabilityStatement des Servers und die Berechtigungen des Clients.
verify-incremental-ok = Der Server unterstützt _lastUpdated oder History: Spätere Läufe lesen nur Änderungen.
verify-incremental-unsupported = Der Server bietet für { $types } weder _lastUpdated noch History an.
verify-incremental-unsupported-fix = Jeder Lauf muss eventuell alles lesen; wählen Sie ein längeres Intervall.
