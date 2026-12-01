//! argon2id hashing for realm user passwords and client secrets (design
//! §8.1, §13.1 `client-confidential-symmetric`). Same OWASP 2024 parameters
//! as the console (`$argon2id$v=19$m=19456,t=2,p=1$…`).
//!
//! Verification is the expensive part of a login or a `client_secret_*`
//! authentication, so callers bound concurrency (a semaphore in the server)
//! and always verify — against [`dummy_hash`] when the account or client is
//! unknown — so timing does not reveal which exist.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// argon2id memory cost, KiB (OWASP 2024: 19 MiB).
pub const M_COST: u32 = 19_456;
/// argon2id iterations.
pub const T_COST: u32 = 2;
/// argon2id parallelism.
pub const P_COST: u32 = 1;
/// Longest accepted password or secret (argon2 cost is per byte).
pub const MAX_LENGTH: usize = 256;

fn argon2() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(M_COST, T_COST, P_COST, None).expect("static argon2 parameters are valid"),
    )
}

/// Hashes `secret` with a fresh random salt (PHC string).
pub fn hash(secret: &str) -> String {
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    argon2()
        .hash_password(secret.as_bytes(), &salt)
        .expect("argon2id hashing with valid parameters cannot fail")
        .to_string()
}

/// Whether `secret` matches the stored hash `phc`: argon2id PHC strings
/// (ours, or argon2id imported from Keycloak with its own parameters), or
/// PBKDF2 hashes imported from Keycloak ([`pbkdf2_phc`]). Anything else,
/// a malformed hash or an over-long input never matches.
pub fn verify(secret: &str, phc: &str) -> bool {
    if secret.len() > MAX_LENGTH {
        return false;
    }
    if phc.starts_with("$pbkdf2-") {
        return verify_pbkdf2(secret, phc);
    }
    if !phc.starts_with("$argon2id$") {
        return false;
    }
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(secret.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Whether a stored hash should be replaced by [`hash`] after the next
/// successful verification (imported Keycloak hashes, other argon2id
/// parameters).
pub fn needs_rehash(phc: &str) -> bool {
    let ours = format!("$argon2id$v=19$m={M_COST},t={T_COST},p={P_COST}$");
    !phc.starts_with(&ours)
}

/// Highest PBKDF2 iteration count accepted from an import (DoS bound;
/// Keycloak uses 27 500 / 210 000 / 600 000).
pub const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;

fn pbkdf2_alg(name: &str) -> Option<ring::pbkdf2::Algorithm> {
    Some(match name {
        "pbkdf2" | "pbkdf2-sha1" => ring::pbkdf2::PBKDF2_HMAC_SHA1,
        "pbkdf2-sha256" => ring::pbkdf2::PBKDF2_HMAC_SHA256,
        "pbkdf2-sha512" => ring::pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return None,
    })
}

fn b64std() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// Encodes an imported PBKDF2 credential as
/// `$pbkdf2-{sha1|sha256|sha512}$i={iterations}${salt b64}${hash b64}`
/// (standard base64, as in a Keycloak export). `algorithm` is Keycloak's
/// name: `pbkdf2`, `pbkdf2-sha256` or `pbkdf2-sha512`.
pub fn pbkdf2_phc(
    algorithm: &str,
    iterations: u32,
    salt_b64: &str,
    hash_b64: &str,
) -> Result<String, String> {
    use base64::Engine;
    let alg = match algorithm {
        "pbkdf2" | "pbkdf2-sha1" => "pbkdf2-sha1",
        "pbkdf2-sha256" => "pbkdf2-sha256",
        "pbkdf2-sha512" => "pbkdf2-sha512",
        o => return Err(format!("unsupported algorithm {o:?}")),
    };
    if iterations == 0 || iterations > PBKDF2_MAX_ITERATIONS {
        return Err(format!("iterations must be 1..{PBKDF2_MAX_ITERATIONS}"));
    }
    let salt = b64std()
        .decode(salt_b64.trim())
        .map_err(|_| "salt is not base64".to_string())?;
    let h = b64std()
        .decode(hash_b64.trim())
        .map_err(|_| "hash is not base64".to_string())?;
    if salt.is_empty() || h.len() < 16 || h.len() > 128 {
        return Err("salt or hash has an implausible length".into());
    }
    Ok(format!(
        "${alg}$i={iterations}${}${}",
        b64std().encode(&salt),
        b64std().encode(&h)
    ))
}

/// Encodes an imported Keycloak argon2 credential as a PHC string.
pub fn argon2_phc(
    variant: &str,
    version: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt_b64: &str,
    hash_b64: &str,
) -> Result<String, String> {
    use base64::Engine;
    let nopad = base64::engine::general_purpose::STANDARD_NO_PAD;
    if !matches!(variant, "id" | "argon2id") {
        return Err(format!(
            "argon2 type {variant:?} is not accepted (argon2id only)"
        ));
    }
    let v = match version {
        "1.3" | "19" => 19,
        o => return Err(format!("argon2 version {o:?} is not supported")),
    };
    if !(8..=1_048_576).contains(&memory_kib)
        || !(1..=100).contains(&iterations)
        || !(1..=16).contains(&parallelism)
    {
        return Err("argon2 parameters out of range".into());
    }
    let salt = b64std()
        .decode(salt_b64.trim())
        .map_err(|_| "salt is not base64".to_string())?;
    let h = b64std()
        .decode(hash_b64.trim())
        .map_err(|_| "hash is not base64".to_string())?;
    let phc = format!(
        "$argon2id$v={v}$m={memory_kib},t={iterations},p={parallelism}${}${}",
        nopad.encode(&salt),
        nopad.encode(&h)
    );
    PasswordHash::new(&phc).map_err(|e| format!("not a valid argon2 hash: {e}"))?;
    Ok(phc)
}

fn verify_pbkdf2(secret: &str, phc: &str) -> bool {
    use base64::Engine;
    // $pbkdf2-sha256$i=27500$salt$hash
    let parts: Vec<&str> = phc.split('$').collect();
    let [_, alg, iters, salt, hash] = parts.as_slice() else {
        return false;
    };
    let Some(alg) = pbkdf2_alg(alg) else {
        return false;
    };
    let Some(iterations) = iters
        .strip_prefix("i=")
        .and_then(|i| i.parse::<u32>().ok())
        .filter(|i| *i > 0 && *i <= PBKDF2_MAX_ITERATIONS)
        .and_then(std::num::NonZeroU32::new)
    else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (b64std().decode(salt), b64std().decode(hash)) else {
        return false;
    };
    ring::pbkdf2::verify(alg, iterations, &salt, secret.as_bytes(), &hash).is_ok()
}

/// A hash to verify against when the user or client does not exist.
pub fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| hash("dummy secret for timing equalization"))
}

/// A new client secret: 256 bits from the OS CSPRNG, base64url (43 chars).
/// Shown once; only [`hash`] of it is stored.
pub fn generate_client_secret() -> String {
    crate::util::random_b64(32)
}

/// The realm's password rules (minimum length, at least 8; at most
/// [`MAX_LENGTH`] bytes; not the username; not one repeated character).
/// `Err` is a short English reason.
pub fn check_policy(min_length: u32, username: &str, pw: &str) -> Result<(), String> {
    let min = min_length.max(8) as usize;
    if pw.chars().count() < min {
        return Err(format!("at least {min} characters"));
    }
    if pw.len() > MAX_LENGTH {
        return Err("too long".into());
    }
    if pw.eq_ignore_ascii_case(username) {
        return Err("must differ from the username".into());
    }
    let first = pw.chars().next().unwrap_or_default();
    if pw.chars().all(|c| c == first) {
        return Err("must not repeat one character".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash("correct horse battery staple");
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify("correct horse battery staple", &h));
        assert!(!verify("correct horse battery stapl", &h));
        assert!(!verify("x", "not a hash"));
        assert!(!verify(&"a".repeat(300), &h));
        assert!(!verify("anything", dummy_hash()));
        let s = generate_client_secret();
        assert_eq!(s.len(), 43);
        assert_ne!(s, generate_client_secret());
    }

    #[test]
    fn policy() {
        assert!(check_policy(12, "alice", "short").is_err());
        assert!(check_policy(12, "alicealicealice", "alicealicealice").is_err());
        assert!(check_policy(12, "alice", &"a".repeat(20)).is_err());
        assert!(check_policy(12, "alice", &"ab".repeat(200)).is_err());
        assert!(check_policy(4, "alice", "abcdefg").is_err(), "minimum is 8");
        check_policy(12, "alice", "correct horse battery").unwrap();
    }

    #[test]
    fn keycloak_pbkdf2_import_and_rehash() {
        use base64::Engine;
        // Known answer: PBKDF2-HMAC-SHA256("password", "salt", c=1, dkLen=32).
        let salt = b64std().encode(b"salt");
        let h = b64std().encode([
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
            0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
            0xb7, 0x0b, 0xe1, 0x7b,
        ]);
        let phc = pbkdf2_phc("pbkdf2-sha256", 1, &salt, &h).unwrap();
        assert!(verify("password", &phc));
        assert!(!verify("passwore", &phc));
        assert!(needs_rehash(&phc));
        assert!(!needs_rehash(&hash("x")));
        // Same with SHA-512 / SHA-1 parameters produced here.
        for alg in ["pbkdf2-sha512", "pbkdf2"] {
            let a = pbkdf2_alg(alg).unwrap();
            let mut out = [0u8; 64];
            ring::pbkdf2::derive(
                a,
                std::num::NonZeroU32::new(27_500).unwrap(),
                b"NaCl-salt",
                b"s3cret pw",
                &mut out,
            );
            let phc = pbkdf2_phc(
                alg,
                27_500,
                &b64std().encode(b"NaCl-salt"),
                &b64std().encode(out),
            )
            .unwrap();
            assert!(verify("s3cret pw", &phc), "{alg}");
            assert!(!verify("s3cret pW", &phc), "{alg}");
        }
        assert!(pbkdf2_phc("md5", 1, &salt, &h).is_err());
        assert!(pbkdf2_phc("pbkdf2-sha256", 0, &salt, &h).is_err());
        assert!(pbkdf2_phc("pbkdf2-sha256", 1, "!!", &h).is_err());
        assert!(!verify(
            "password",
            "$pbkdf2-sha256$i=99999999$c2FsdA==$AAAA"
        ));
    }

    #[test]
    fn keycloak_argon2_import() {
        use argon2::password_hash::PasswordHasher as _;
        use base64::Engine;
        // Keycloak 26 defaults: argon2id v1.3, m=7168, t=5, p=1, 32 bytes.
        let params = Params::new(7168, 5, 1, Some(32)).unwrap();
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt = b"0123456789abcdef";
        let mut out = [0u8; 32];
        a.hash_password_into(b"kc password", salt, &mut out)
            .unwrap();
        let phc = argon2_phc(
            "id",
            "1.3",
            7168,
            5,
            1,
            &b64std().encode(salt),
            &b64std().encode(out),
        )
        .unwrap();
        assert!(verify("kc password", &phc));
        assert!(!verify("kc passwort", &phc));
        assert!(needs_rehash(&phc));
        assert!(argon2_phc("i", "1.3", 7168, 5, 1, "c2FsdHNhbHQ=", "AAAA").is_err());
        let _ = a.hash_password(
            b"x",
            &SaltString::generate(&mut argon2::password_hash::rand_core::OsRng),
        );
    }

    #[test]
    fn real_keycloak_26_3_3_hashes() {
        // Exported by a throw-away Keycloak 26.3.3 (hfs-eval/eval/idp/kc-hash/run.sh,
        // `kc.sh export --users realm_file`); the test password is Kc-alice-Pass-1.
        let phc = argon2_phc(
            "id",
            "1.3",
            7168,
            5,
            1,
            "lJUqShZV/d90adQU/RBFoQ==",
            "96elZPeX3xq4u5SZmJkYhlbga2mlK+vkuB7bToeHHA4=",
        )
        .unwrap();
        assert!(verify("Kc-alice-Pass-1", &phc), "{phc}");
        assert!(!verify("Kc-alice-Pass-2", &phc));
        assert!(needs_rehash(&phc));
        let phc = pbkdf2_phc(
            "pbkdf2-sha256",
            27500,
            "zKfAoOWLmBbcjVI99v1/SQ==",
            "9g3Al7CNMIE0ExNkFYRl6XSel8mVAqEiZp6J3iIvxR4=",
        )
        .unwrap();
        assert!(verify("Kc-alice-Pass-1", &phc), "{phc}");
        assert!(!verify("Kc-alice-Pass-2", &phc));
        assert!(needs_rehash(&phc));
        let phc = pbkdf2_phc("pbkdf2-sha512", 210000, "zHdOqmBczSF2U/NA3Au0dA==", "568jVAJdX8aLs0EmrV/+hDLY53k+vZw+J20umLkJq6Lvlpe4hxUg1VPWuTLeC39657Q10RE+9+MkQ0Ja7moE+w==").unwrap();
        assert!(verify("Kc-alice-Pass-1", &phc), "{phc}");
        assert!(!verify("Kc-alice-Pass-2", &phc));
        assert!(needs_rehash(&phc));
    }

    #[test]
    fn non_argon2id_hashes_refused() {
        // argon2i PHC strings verify with Argon2::default(); we refuse them.
        let h = hash("pw").replacen("$argon2id$", "$argon2i$", 1);
        assert!(!verify("pw", &h));
    }
}
