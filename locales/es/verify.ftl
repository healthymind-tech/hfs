# Informes «Configurar y luego verificar» (crates/auth/src/verify.rs).
# Configuración regional: Español (es)
# Cada paso lleva un código: `verify-{code}` es el mensaje, `verify-{code}-fix`
# indica cómo corregirlo. Mantenga las claves en sintonía con zh-Hant/verify.ftl.

## Títulos de los pasos

verify-step-mode = Modo de autenticación
verify-step-input = Formato de entrada
verify-step-outbound = Política de salida
verify-step-connect = Conexión
verify-step-discovery = Documento de descubrimiento
verify-step-issuer = Emisor
verify-step-jwks-url = URL de JWKS
verify-step-jwks = Claves de firma (JWKS)
verify-step-algorithms = Algoritmos
verify-step-smart = Capacidades SMART
verify-step-audience = Audiencia
verify-step-audience-shared = Audiencia compartida con otros endpoints
verify-step-token = Token
verify-step-metadata = CapabilityStatement
verify-step-lookup = Búsqueda de código
verify-step-expand = Expansión de value set
verify-step-latency = Tiempo de respuesta
verify-step-counts = Recuento de recursos
verify-step-write = Permiso de escritura
verify-step-incremental = Sincronización incremental

## Compartido

verify-skipped-after-failure = No comprobado: el paso { $after } falló antes.
verify-skipped-after-failure-fix = Corrija ese paso y vuelva a verificar.

verify-mode-off = La autenticación está desactivada: no se necesitan credenciales y los tokens se ignoran.
verify-token-mode-off = El token no se comprobó porque la autenticación está desactivada.

verify-input-ok = Todas las URL tienen un formato correcto.
verify-input-required = { $field } es obligatorio.
verify-input-required-fix = Complete { $field }.
verify-input-not-url = «{ $value }» no es una dirección web.
verify-input-not-url-fix = Introduzca una URL completa que empiece por https://, por ejemplo https://idp.example.org/realms/fhir.
verify-input-plain-http = { $field } usa http sin cifrar: las claves y los tokens viajan sin cifrado.
verify-input-plain-http-fix = Use https si el servidor lo ofrece.

verify-outbound-trusted = Definido por el operador: la política de salida no se aplica.
verify-outbound-ok = La política de salida permite { $hosts }.
verify-outbound-blocked = La política de salida no permite conexiones a { $host }.
verify-outbound-blocked-fix = Añada { $host } a HFS_OUTBOUND_ALLOW y reinicie el servidor, o use una dirección https pública.
verify-outbound-plain-http = Se accede a { $host } mediante http sin cifrar, lo que solo se permite para hosts incluidos en HFS_OUTBOUND_ALLOW.
verify-outbound-plain-http-fix = Use https, o añada { $host } a HFS_OUTBOUND_ALLOW y reinicie el servidor.
verify-outbound-credentials = La URL contiene un nombre de usuario o una contraseña.
verify-outbound-credentials-fix = Quite la parte usuario:contraseña@; introduzca las credenciales en sus propios campos.

verify-connect-ok = Conectado a { $host }.
verify-connect-dns = El nombre de host { $host } no existe (falló la resolución DNS).
verify-connect-dns-fix = Compruebe la ortografía del nombre de host y que este servidor pueda resolverlo.
verify-connect-refused = { $host } rechazó la conexión: nada escucha en esa dirección y puerto.
verify-connect-refused-fix = Compruebe el puerto y que el servidor esté en ejecución.
verify-connect-timeout = { $host } no respondió a tiempo.
verify-connect-timeout-fix = Compruebe que el servidor esté activo y que ningún firewall bloquee este servidor.
verify-connect-tls = Falló la conexión segura con { $host } (TLS: certificado o protocolo).
verify-connect-tls-fix = Compruebe el certificado (caducado, autofirmado, nombre de host incorrecto) o si el servidor usa https en este puerto.
verify-connect-failed = No se pudo acceder a { $host }.
verify-connect-failed-fix = Compruebe la URL y la red entre este servidor y { $host }.

## Autenticación del endpoint

verify-discovery-ok = Se encontró el documento de descubrimiento.
verify-discovery-404 = No hay ningún documento de descubrimiento en { $url }.
verify-discovery-404-fix = Compruebe la ruta del emisor (Keycloak: https://host/realms/<realm>).
verify-discovery-status = La URL del documento de descubrimiento respondió HTTP { $status }.
verify-discovery-status-fix = Compruebe la URL del emisor y que el proveedor de identidad funcione correctamente.
verify-discovery-html = La URL respondió con una página web, no con JSON.
verify-discovery-html-fix = Probablemente el emisor es una página de inicio de sesión o un proxy. Introduzca el emisor exactamente como lo indica el proveedor de identidad.
verify-discovery-not-json = La respuesta en { $url } no es un documento de descubrimiento JSON.
verify-discovery-not-json-fix = Compruebe la ruta del emisor; el proveedor de identidad debe servir .well-known/openid-configuration bajo ella.

verify-issuer-ok = El proveedor de identidad declara el mismo emisor.
verify-issuer-mismatch = El IdP indica que su emisor es { $stated }; usted introdujo { $entered }. Se rechazaría todo token.
verify-issuer-mismatch-fix = Use { $stated } como emisor.
verify-issuer-not-stated = El documento de descubrimiento no indica ningún emisor.
verify-issuer-not-stated-fix = Compruebe que la URL apunte a un proveedor de identidad OpenID Connect.

verify-jwks-url-ok = La URL de JWKS coincide con la que publica el emisor.
verify-jwks-url-from-discovery = La URL de JWKS está vacía; el emisor publica { $discovered }.
verify-jwks-url-from-discovery-fix = Déjela vacía o complétela desde el descubrimiento.
verify-jwks-url-differs = La URL de JWKS es { $configured }, pero el emisor publica { $discovered }.
verify-jwks-url-differs-fix = Use la URL de JWKS publicada, a menos que sepa por qué difieren.
verify-jwks-url-missing = No hay URL de JWKS: el campo está vacío y el emisor no publica ninguna.
verify-jwks-url-missing-fix = Introduzca la URL de JWKS del proveedor de identidad.

verify-jwks-ok = { $count } clave(s) de firma: { $kids } ({ $algs }).
verify-jwks-empty = El JWKS no contiene ninguna clave de firma.
verify-jwks-empty-fix = Cree o active una clave de firma en el proveedor de identidad.
verify-jwks-no-usable-key = El JWKS contiene { $count } clave(s), pero ninguna es una clave de firma con identificador (kid).
verify-jwks-no-usable-key-fix = Publique claves de firma con "use": "sig" y un "kid".
verify-jwks-not-json = La URL de JWKS no respondió con un conjunto de claves JSON.
verify-jwks-not-json-fix = Compruebe la URL de JWKS; debe devolver un objeto JSON con una lista "keys".
verify-jwks-404 = No hay JWKS en { $url }.
verify-jwks-404-fix = Compruebe la URL de JWKS, o déjela vacía para usar la que publica el emisor.
verify-jwks-status = La URL de JWKS respondió HTTP { $status }.
verify-jwks-status-fix = Compruebe la URL de JWKS y que el proveedor de identidad funcione correctamente.
verify-jwks-unreachable = No se pudo obtener el JWKS en { $url } ({ $reason }).
verify-jwks-unreachable-fix = Compruebe el host y el puerto de la URL de JWKS, y la política de salida.
verify-jwks-foreign-keys = Las claves en { $configured } no son del emisor: ninguno de sus identificadores de clave aparece en { $discovered }. Los tokens fallarían la comprobación de firma.
verify-jwks-foreign-keys-fix = El JWKS pertenece a otro realm u otro proveedor de identidad. Use { $discovered }.

verify-algorithms-ok = Se pueden verificar los tokens firmados con { $algorithms }.
verify-algorithms-unsupported = Ninguno de los algoritmos aceptados ({ $configured }) es compatible. Compatibles: { $supported }.
verify-algorithms-unsupported-fix = Elija algoritmos de { $supported }.
verify-algorithms-no-match = Los algoritmos aceptados ({ $configured }) no coinciden con ninguna de las claves ({ $keys }).
verify-algorithms-no-match-fix = Acepte { $keys }, o haga que el proveedor de identidad firme con uno de { $configured }.

verify-smart-ok = Se anuncian los endpoints de autorización y de token con PKCE (tipos de concesión: { $grants }).
verify-smart-no-token = El documento de descubrimiento no tiene endpoint de token (falta: { $missing }).
verify-smart-no-token-fix = Los clientes no pueden obtener tokens de este emisor. Compruebe la configuración del proveedor de identidad.
verify-smart-no-authorize = El documento de descubrimiento no tiene endpoint de autorización (falta: { $missing }).
verify-smart-no-authorize-fix = Las aplicaciones no pueden iniciar la sesión de los usuarios; solo funcionarán los servicios de backend (client credentials).
verify-smart-no-pkce = No se anuncia PKCE S256 (falta: { $missing }).
verify-smart-no-pkce-fix = Habilite PKCE (S256) para los clientes en el proveedor de identidad; las aplicaciones SMART lo requieren.
verify-smart-no-client-credentials = No se anuncia la concesión client_credentials (falta: { $missing }).
verify-smart-no-client-credentials-fix = Habilite las cuentas de servicio / client credentials si deben conectarse servicios de backend.

verify-audience-ok = Los tokens deben emitirse para { $audience }.
verify-audience-missing = Sin audiencia: se acepta cualquier token de este emisor, incluidos los tokens para otros servicios.
verify-audience-missing-fix = Defina en Audiencia un valor que solo lleven los tokens de este endpoint y añada un mapeador de audiencia en el IdP.
verify-audience-shared = El endpoint { $other } tiene el mismo emisor y la misma audiencia: un token para uno es aceptado por el otro.
verify-audience-shared-fix = Asigne a cada endpoint su propia audiencia.

verify-token-ok = El token es aceptado: sujeto { $sub }, scopes { $scopes }.
verify-token-audience = La audiencia del token es { $got }; este endpoint espera { $expected }.
verify-token-audience-fix = Añada un mapeador de audiencia en el IdP o cambie Audiencia.
verify-token-expired = El token caducó el { $expired_at }.
verify-token-expired-fix = Solicite un token nuevo e inténtelo de nuevo.
verify-token-signature = La firma del token no coincide con las claves de firma.
verify-token-signature-fix = Probablemente el token fue emitido por otro realm u otro proveedor de identidad. Compruebe el emisor y la URL de JWKS.
verify-token-issuer = El emisor del token es { $got }; este endpoint espera { $expected }.
verify-token-issuer-fix = Solicite el token a { $expected }, o corrija el emisor.
verify-token-algorithm = El token está firmado con { $alg }, que este endpoint no acepta.
verify-token-algorithm-fix = Añada { $alg } a los algoritmos aceptados.
verify-token-malformed = Esto no es un JWT.
verify-token-malformed-fix = Pegue el token de acceso tal cual (tres partes separadas por puntos), sin comillas.
verify-token-not-yet-valid = El token aún no es válido.
verify-token-not-yet-valid-fix = Compruebe los relojes de este servidor y del proveedor de identidad.
verify-token-missing-claim = Al token le falta el claim obligatorio { $claim }.
verify-token-missing-claim-fix = Configure el proveedor de identidad para que incluya { $claim }.
verify-token-refused = El token es rechazado.
verify-token-refused-fix = Compruebe las credenciales y los detalles del token.

## Servidor de terminología

verify-metadata-ok = { $software } { $version } responde (FHIR { $fhir }).
verify-metadata-404 = No hay ningún CapabilityStatement en { $url }.
verify-metadata-404-fix = Probablemente esta no es la URL base de FHIR. Los servidores de terminología suelen estar bajo una ruta como /fhir o /tx.
verify-metadata-unauthorized = El servidor rechazó /metadata (HTTP { $status }).
verify-metadata-unauthorized-fix = Introduzca un token que el servidor acepte.
verify-metadata-status = /metadata respondió HTTP { $status }.
verify-metadata-status-fix = Compruebe la URL y que el servidor funcione correctamente.
verify-metadata-not-fhir = La URL no respondió con un CapabilityStatement de FHIR.
verify-metadata-not-fhir-fix = Compruebe que la URL sea la base FHIR del servidor.
verify-token-accepted = El servidor acepta las credenciales.
verify-token-not-checkable = El servidor también responde sin credenciales, por lo que no se pudo comprobar el token.
verify-lookup-ok = LOINC 8867-4 se resuelve como «{ $display }».
verify-lookup-missing-system = El servidor no conoce { $system }.
verify-lookup-missing-system-fix = Importe la terminología (por ejemplo, LOINC) en el servidor de terminología.
verify-lookup-failed = Falló la búsqueda del código.
verify-lookup-failed-fix = Revise el registro del servidor; $lookup debe funcionar para la validación.
verify-expand-ok = El sexo administrativo se expande a { $count } código(s).
verify-expand-missing = El servidor no puede expandir { $valueset }.
verify-expand-missing-fix = Cargue los value sets básicos de FHIR en el servidor de terminología.
verify-expand-failed = Falló la expansión del value set.
verify-expand-failed-fix = Revise el registro del servidor; $expand debe funcionar para la validación.
verify-latency-ok = La respuesta más lenta tardó { $ms } ms (tiempo de espera { $timeout_ms } ms).
verify-latency-high = La respuesta más lenta tardó { $ms } ms, más de la mitad del tiempo de espera de { $timeout_ms } ms.
verify-latency-high-fix = Aumente el tiempo de espera o use un servidor de terminología más cercano a este.

## Pares de sincronización

verify-metadata-version-mismatch = El servidor usa FHIR { $got }; este trabajo espera { $expected }.
verify-metadata-version-mismatch-fix = Elija un servidor con la misma versión de FHIR o cambie la versión de FHIR del trabajo.
verify-token-issued = El endpoint de token emitió un token de acceso.
verify-token-invalid-client = El endpoint de token rechazó el cliente.
verify-token-invalid-client-fix = Compruebe el ID de cliente y el secreto de cliente.
verify-token-invalid-scope = El endpoint de token rechazó el scope solicitado.
verify-token-invalid-scope-fix = Solicite solo scopes permitidos para el cliente, por ejemplo system/*.rs.
verify-token-endpoint-404 = No hay ningún endpoint de token en { $url }.
verify-token-endpoint-404-fix = Compruebe la URL del token.
verify-token-endpoint-unreachable = No se pudo acceder al endpoint de token ({ $reason }).
verify-token-endpoint-unreachable-fix = Compruebe el host y el puerto de la URL del token, y la política de salida.
verify-token-bad-response = El endpoint de token respondió HTTP { $status } sin un token de acceso.
verify-token-bad-response-fix = Compruebe que la URL del token sea el endpoint de token de OAuth.
verify-token-error = El endpoint de token respondió { $error }.
verify-token-error-fix = Compruebe la configuración del cliente en el proveedor de identidad.
verify-token-required = El servidor requiere autenticación.
verify-token-required-fix = Elija un tipo de autenticación e introduzca las credenciales.
verify-token-not-needed = El servidor responde sin credenciales.
verify-counts-ok = { $summary }
verify-counts-no-types = No hay tipos de recurso seleccionados: se copian todos los tipos, por lo que no se contó ninguno.
verify-counts-unknown-type = El servidor no ofrece { $type }.
verify-counts-unknown-type-fix = Quite { $type } de los tipos de recurso o compruebe la versión de FHIR del servidor.
verify-counts-refused = El servidor rechazó la búsqueda (HTTP { $status }).
verify-counts-refused-fix = Compruebe que las credenciales permitan leer estos tipos de recurso.
verify-write-ok = El servidor anuncia create y update para los tipos seleccionados.
verify-write-not-advertised = El servidor no anuncia create ni update para { $types }.
verify-write-not-advertised-fix = Es posible que se rechacen las escrituras en estos tipos. Compruebe el CapabilityStatement del servidor y los permisos del cliente.
verify-incremental-ok = El servidor admite _lastUpdated o el historial: las ejecuciones posteriores solo leen los cambios.
verify-incremental-unsupported = El servidor no anuncia _lastUpdated ni el historial para { $types }.
verify-incremental-unsupported-fix = Cada ejecución puede tener que leerlo todo; elija un intervalo más largo.
