//! WebAuthn Level 2 security keys and passkeys as a second factor (P1.1).
//!
//! Deliberately small: ES256 (P-256) and RS256 credentials, attestation
//! conveyance `none` (the attestation statement is not verified; the
//! authenticator model is not a policy input here), user presence always
//! required, user verification when the realm asks for it. Verification
//! follows WebAuthn §7.1 (registration) and §7.2 (authentication):
//! `type`, `challenge`, `origin` of the client data; the RP id hash and
//! flags of the authenticator data; the signature over
//! `authenticatorData ‖ SHA-256(clientDataJSON)`; a signature counter that
//! must grow when the authenticator keeps one (clone detection).
//!
//! Stored credential (`hfs_idp_credentials`, kind `webauthn`): `secret` is
//! the public key as JSON ([`StoredKey`]), `meta` carries `credentialId`
//! (base64url), `signCount` and `label`.

use base64::Engine;
use ring::signature;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

fn b64u() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

/// Decodes base64url with or without padding.
pub fn b64u_decode(s: &str) -> Option<Vec<u8>> {
    b64u().decode(s.trim_end_matches('=')).ok()
}

/// A credential public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum StoredKey {
    /// COSE alg -7: ECDSA P-256 SHA-256; `x`, `y` base64url.
    EC2 { x: String, y: String },
    /// COSE alg -257: RSASSA-PKCS1-v1_5 SHA-256; `n`, `e` base64url.
    RSA { n: String, e: String },
}

/// Why a ceremony failed (shown to nobody; logged and audited).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("webauthn: {0}")]
pub struct WebAuthnError(pub &'static str);

fn bad(m: &'static str) -> WebAuthnError {
    WebAuthnError(m)
}

/// Relying-party context of a ceremony.
#[derive(Debug, Clone)]
pub struct Rp<'a> {
    pub id: &'a str,
    pub name: &'a str,
    /// Expected `origin` (`https://host[:port]`).
    pub origin: &'a str,
    pub require_user_verification: bool,
}

/// `PublicKeyCredentialCreationOptions` (JSON for the browser script;
/// binary members base64url).
pub fn creation_options(
    rp: &Rp<'_>,
    user_id: &str,
    user_name: &str,
    display_name: &str,
    challenge: &str,
    exclude: &[String],
) -> Value {
    json!({
        "rp": {"id": rp.id, "name": rp.name},
        "user": {
            "id": b64u().encode(user_id.as_bytes()),
            "name": user_name,
            "displayName": display_name,
        },
        "challenge": challenge,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257},
        ],
        "timeout": 120000,
        "attestation": "none",
        "excludeCredentials": exclude.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
        "authenticatorSelection": {
            "residentKey": "preferred",
            "userVerification": if rp.require_user_verification { "required" } else { "preferred" },
        },
    })
}

/// `PublicKeyCredentialRequestOptions`.
pub fn request_options(rp: &Rp<'_>, challenge: &str, allow: &[String]) -> Value {
    json!({
        "rpId": rp.id,
        "challenge": challenge,
        "timeout": 120000,
        "allowCredentials": allow.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
        "userVerification": if rp.require_user_verification { "required" } else { "preferred" },
    })
}

fn check_client_data(
    raw: &[u8],
    ty: &str,
    challenge: &str,
    origin: &str,
) -> Result<(), WebAuthnError> {
    let cd: Value = serde_json::from_slice(raw).map_err(|_| bad("clientDataJSON is not JSON"))?;
    if cd.get("type").and_then(Value::as_str) != Some(ty) {
        return Err(bad("wrong clientData type"));
    }
    let got = cd.get("challenge").and_then(Value::as_str).unwrap_or("");
    if got.trim_end_matches('=') != challenge.trim_end_matches('=') || challenge.is_empty() {
        return Err(bad("challenge mismatch"));
    }
    if cd.get("origin").and_then(Value::as_str) != Some(origin) {
        return Err(bad("origin mismatch"));
    }
    if cd.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(bad("cross-origin ceremony"));
    }
    Ok(())
}

struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    flags: u8,
    sign_count: u32,
    rest: &'a [u8],
}

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

fn parse_auth_data(d: &[u8]) -> Result<AuthData<'_>, WebAuthnError> {
    if d.len() < 37 {
        return Err(bad("authenticatorData too short"));
    }
    Ok(AuthData {
        rp_id_hash: &d[..32],
        flags: d[32],
        sign_count: u32::from_be_bytes([d[33], d[34], d[35], d[36]]),
        rest: &d[37..],
    })
}

fn check_flags_and_rp(a: &AuthData<'_>, rp: &Rp<'_>) -> Result<(), WebAuthnError> {
    let want = ring::digest::digest(&ring::digest::SHA256, rp.id.as_bytes());
    if a.rp_id_hash != want.as_ref() {
        return Err(bad("RP id hash mismatch"));
    }
    if a.flags & UP == 0 {
        return Err(bad("user not present"));
    }
    if rp.require_user_verification && a.flags & UV == 0 {
        return Err(bad("user not verified"));
    }
    Ok(())
}

fn cbor(bytes: &[u8]) -> Result<ciborium::value::Value, WebAuthnError> {
    ciborium::de::from_reader(bytes).map_err(|_| bad("invalid CBOR"))
}

fn map_get(
    m: &[(ciborium::value::Value, ciborium::value::Value)],
    key: i128,
) -> Option<&ciborium::value::Value> {
    m.iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(key))
        .map(|(_, v)| v)
}

fn cose_to_key(cose: &ciborium::value::Value) -> Result<StoredKey, WebAuthnError> {
    let m = cose.as_map().ok_or(bad("COSE key is not a map"))?;
    let int = |k| map_get(m, k).and_then(|v| v.as_integer()).map(i128::from);
    let bytes = |k| map_get(m, k).and_then(|v| v.as_bytes()).cloned();
    match (int(1), int(3)) {
        (Some(2), Some(-7)) => {
            if int(-1) != Some(1) {
                return Err(bad("only P-256 EC keys"));
            }
            let (x, y) = (bytes(-2).ok_or(bad("no x"))?, bytes(-3).ok_or(bad("no y"))?);
            if x.len() != 32 || y.len() != 32 {
                return Err(bad("bad EC coordinates"));
            }
            Ok(StoredKey::EC2 {
                x: b64u().encode(x),
                y: b64u().encode(y),
            })
        }
        (Some(3), Some(-257)) => {
            let (n, e) = (bytes(-1).ok_or(bad("no n"))?, bytes(-2).ok_or(bad("no e"))?);
            if n.len() < 256 {
                return Err(bad("RSA keys below 2048 bits"));
            }
            Ok(StoredKey::RSA {
                n: b64u().encode(n),
                e: b64u().encode(e),
            })
        }
        _ => Err(bad("unsupported key type or algorithm (ES256, RS256)")),
    }
}

/// A verified registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// base64url credential id.
    pub credential_id: String,
    pub key: StoredKey,
    pub sign_count: u32,
}

/// Verifies `navigator.credentials.create()` output (base64url inputs).
pub fn verify_registration(
    rp: &Rp<'_>,
    challenge: &str,
    client_data_b64: &str,
    attestation_b64: &str,
) -> Result<Registered, WebAuthnError> {
    let cd = b64u_decode(client_data_b64).ok_or(bad("clientDataJSON not base64url"))?;
    check_client_data(&cd, "webauthn.create", challenge, rp.origin)?;
    let att = b64u_decode(attestation_b64).ok_or(bad("attestationObject not base64url"))?;
    let att = cbor(&att)?;
    let m = att.as_map().ok_or(bad("attestationObject is not a map"))?;
    let auth = m
        .iter()
        .find(|(k, _)| k.as_text() == Some("authData"))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or(bad("no authData"))?;
    let a = parse_auth_data(auth)?;
    check_flags_and_rp(&a, rp)?;
    if a.flags & AT == 0 {
        return Err(bad("no attested credential data"));
    }
    let r = a.rest;
    if r.len() < 18 {
        return Err(bad("attested credential data too short"));
    }
    let len = u16::from_be_bytes([r[16], r[17]]) as usize;
    if len == 0 || len > 1023 || r.len() < 18 + len {
        return Err(bad("bad credential id length"));
    }
    let cred_id = &r[18..18 + len];
    let key = cose_to_key(&cbor(&r[18 + len..])?)?;
    Ok(Registered {
        credential_id: b64u().encode(cred_id),
        key,
        sign_count: a.sign_count,
    })
}

/// Verifies `navigator.credentials.get()` output against a stored key;
/// returns the new signature counter.
pub fn verify_assertion(
    rp: &Rp<'_>,
    challenge: &str,
    key: &StoredKey,
    stored_count: u32,
    client_data_b64: &str,
    authenticator_data_b64: &str,
    signature_b64: &str,
) -> Result<u32, WebAuthnError> {
    let cd = b64u_decode(client_data_b64).ok_or(bad("clientDataJSON not base64url"))?;
    check_client_data(&cd, "webauthn.get", challenge, rp.origin)?;
    let ad = b64u_decode(authenticator_data_b64).ok_or(bad("authenticatorData not base64url"))?;
    let a = parse_auth_data(&ad)?;
    check_flags_and_rp(&a, rp)?;
    let sig = b64u_decode(signature_b64).ok_or(bad("signature not base64url"))?;
    let mut msg = ad.clone();
    msg.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, &cd).as_ref());
    let ok = match key {
        StoredKey::EC2 { x, y } => {
            let mut pt = vec![0x04];
            pt.extend(b64u_decode(x).ok_or(bad("stored key"))?);
            pt.extend(b64u_decode(y).ok_or(bad("stored key"))?);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, pt)
                .verify(&msg, &sig)
                .is_ok()
        }
        StoredKey::RSA { n, e } => signature::RsaPublicKeyComponents {
            n: b64u_decode(n).ok_or(bad("stored key"))?,
            e: b64u_decode(e).ok_or(bad("stored key"))?,
        }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, &msg, &sig)
        .is_ok(),
    };
    if !ok {
        return Err(bad("signature does not verify"));
    }
    // §7.2 step 21: a counter that does not grow signals a cloned key
    // (both zero = the authenticator keeps no counter).
    if (a.sign_count != 0 || stored_count != 0) && a.sign_count <= stored_count {
        return Err(bad("signature counter did not increase"));
    }
    Ok(a.sign_count)
}

/// A fresh ceremony challenge (256 bits, base64url).
pub fn new_challenge() -> String {
    crate::util::random_b64(32)
}

/// Test support: a software authenticator (P-256).
#[doc(hidden)]
pub mod soft {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    /// A software ES256 authenticator with a counter.
    pub struct SoftKey {
        pair: EcdsaKeyPair,
        pub credential_id: Vec<u8>,
        pub count: u32,
    }

    impl Default for SoftKey {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SoftKey {
        pub fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self {
                pair,
                credential_id: crate::util::random_b64(16).into_bytes(),
                count: 0,
            }
        }

        fn auth_data(&self, rp_id: &str, flags: u8, attested: bool) -> Vec<u8> {
            let mut d = ring::digest::digest(&ring::digest::SHA256, rp_id.as_bytes())
                .as_ref()
                .to_vec();
            d.push(flags | if attested { AT } else { 0 });
            d.extend(self.count.to_be_bytes());
            if attested {
                d.extend([0u8; 16]);
                d.extend((self.credential_id.len() as u16).to_be_bytes());
                d.extend(&self.credential_id);
                let pk = self.pair.public_key().as_ref();
                use ciborium::value::Value as C;
                let cose = C::Map(vec![
                    (C::Integer(1.into()), C::Integer(2.into())),
                    (C::Integer(3.into()), C::Integer((-7).into())),
                    (C::Integer((-1).into()), C::Integer(1.into())),
                    (C::Integer((-2).into()), C::Bytes(pk[1..33].to_vec())),
                    (C::Integer((-3).into()), C::Bytes(pk[33..65].to_vec())),
                ]);
                ciborium::ser::into_writer(&cose, &mut d).unwrap();
            }
            d
        }

        fn client_data(ty: &str, challenge: &str, origin: &str) -> Vec<u8> {
            serde_json::to_vec(&json!({"type": ty, "challenge": challenge, "origin": origin, "crossOrigin": false}))
                .unwrap()
        }

        /// (clientDataJSON, attestationObject) base64url.
        pub fn register(&self, rp_id: &str, origin: &str, challenge: &str) -> (String, String) {
            use ciborium::value::Value as C;
            let att = C::Map(vec![
                (C::Text("fmt".into()), C::Text("none".into())),
                (C::Text("attStmt".into()), C::Map(vec![])),
                (
                    C::Text("authData".into()),
                    C::Bytes(self.auth_data(rp_id, UP | UV, true)),
                ),
            ]);
            let mut a = vec![];
            ciborium::ser::into_writer(&att, &mut a).unwrap();
            (
                b64u().encode(Self::client_data("webauthn.create", challenge, origin)),
                b64u().encode(a),
            )
        }

        /// (credential id, clientDataJSON, authenticatorData, signature) base64url.
        pub fn assert(
            &mut self,
            rp_id: &str,
            origin: &str,
            challenge: &str,
        ) -> (String, String, String, String) {
            self.count += 1;
            let cd = Self::client_data("webauthn.get", challenge, origin);
            let ad = self.auth_data(rp_id, UP | UV, false);
            let mut msg = ad.clone();
            msg.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, &cd).as_ref());
            let sig = self
                .pair
                .sign(&SystemRandom::new(), &msg)
                .unwrap()
                .as_ref()
                .to_vec();
            (
                b64u().encode(&self.credential_id),
                b64u().encode(cd),
                b64u().encode(ad),
                b64u().encode(sig),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::soft::SoftKey;
    use super::*;

    fn rp() -> Rp<'static> {
        Rp {
            id: "idp.example.org",
            name: "Clinic",
            origin: "https://idp.example.org",
            require_user_verification: false,
        }
    }

    #[test]
    fn register_then_assert() {
        let mut k = SoftKey::new();
        let ch = new_challenge();
        let (cd, att) = k.register("idp.example.org", "https://idp.example.org", &ch);
        let reg = verify_registration(&rp(), &ch, &cd, &att).unwrap();
        assert_eq!(reg.credential_id, b64u().encode(&k.credential_id));
        assert!(matches!(reg.key, StoredKey::EC2 { .. }));
        // Stored as JSON and back.
        let stored: StoredKey =
            serde_json::from_str(&serde_json::to_string(&reg.key).unwrap()).unwrap();
        let ch2 = new_challenge();
        let (_, cd, ad, sig) = k.assert("idp.example.org", "https://idp.example.org", &ch2);
        assert_eq!(
            verify_assertion(&rp(), &ch2, &stored, 0, &cd, &ad, &sig).unwrap(),
            1
        );
        // Replayed assertion: counter does not grow.
        assert!(verify_assertion(&rp(), &ch2, &stored, 1, &cd, &ad, &sig).is_err());
        // Wrong challenge, origin, RP.
        let ch3 = new_challenge();
        let (_, cd, ad, sig) = k.assert("idp.example.org", "https://idp.example.org", &ch3);
        assert!(verify_assertion(&rp(), &new_challenge(), &stored, 1, &cd, &ad, &sig).is_err());
        let mut other = rp();
        other.origin = "https://evil.example";
        assert!(verify_assertion(&other, &ch3, &stored, 1, &cd, &ad, &sig).is_err());
        let mut other = rp();
        other.id = "example.org";
        assert!(verify_assertion(&other, &ch3, &stored, 1, &cd, &ad, &sig).is_err());
        assert_eq!(
            verify_assertion(&rp(), &ch3, &stored, 1, &cd, &ad, &sig).unwrap(),
            2
        );
        // Another key's signature fails.
        let mut k2 = SoftKey::new();
        let ch4 = new_challenge();
        let (_, cd, ad, sig) = k2.assert("idp.example.org", "https://idp.example.org", &ch4);
        assert!(verify_assertion(&rp(), &ch4, &stored, 2, &cd, &ad, &sig).is_err());
    }

    #[test]
    fn registration_checks() {
        let k = SoftKey::new();
        let ch = new_challenge();
        let (cd, att) = k.register("idp.example.org", "https://idp.example.org", &ch);
        assert!(verify_registration(&rp(), &new_challenge(), &cd, &att).is_err());
        let (cd2, att2) = k.register("idp.example.org", "https://idp.example.org", &ch);
        let mut uv = rp();
        uv.require_user_verification = true;
        verify_registration(&uv, &ch, &cd2, &att2).unwrap();
        assert!(verify_registration(&rp(), &ch, "!!", &att).is_err());
        let opts = creation_options(&rp(), "u1", "alice", "Alice", &ch, &["abc".into()]);
        assert_eq!(opts["pubKeyCredParams"][0]["alg"], -7);
        assert_eq!(opts["excludeCredentials"][0]["id"], "abc");
        assert_eq!(request_options(&rp(), &ch, &[])["rpId"], "idp.example.org");
    }
}
