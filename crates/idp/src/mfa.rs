//! Second factors (P1.1): TOTP (RFC 6238 over RFC 4226 HOTP), recovery
//! codes, and the `acr` / `amr` values the IdP emits.
//!
//! * **TOTP seeds** are 160 random bits, stored sealed
//!   (`idp-realm:{realm id}:totp:{credential id}`) in `hfs_idp_credentials`
//!   (kind `totp`); the last accepted time step is kept in the credential's
//!   `meta.lastStep`, and a code is accepted only for a later step (no
//!   replay inside the window, RFC 6238 §5.2).
//! * **Recovery codes** are 80 random bits each (16 base32 characters,
//!   shown as `XXXX-XXXX-XXXX-XXXX`), stored as SHA-256 digests (kind
//!   `recovery-code`), consumed atomically on use.
//! * **acr**: [`ACR_PASSWORD`] (`"1"`) after a password, [`ACR_MFA`]
//!   (`"2"`) after a second factor — the Keycloak levels-of-assurance
//!   convention, so migrated apps that send `acr_values=2` keep working.
//! * **amr** (RFC 8176): `pwd`, plus `otp` (TOTP or recovery code) or
//!   `hwk` (WebAuthn), plus `mfa`.

use ring::hmac;

use crate::realm::{OtpAlgorithm, OtpSettings};

/// `acr` of a password sign-in.
pub const ACR_PASSWORD: &str = "1";
/// `acr` of a sign-in with a second factor.
pub const ACR_MFA: &str = "2";
/// Values for `acr_values_supported`.
pub const ACR_VALUES: &[&str] = &[ACR_PASSWORD, ACR_MFA];

/// Credential kinds in `hfs_idp_credentials`.
pub const KIND_TOTP: &str = "totp";
pub const KIND_RECOVERY: &str = "recovery-code";
pub const KIND_WEBAUTHN: &str = "webauthn";

/// Number of recovery codes generated at enrolment.
pub const RECOVERY_CODES: usize = 10;

/// Whether `acr` satisfies a request for `wanted` (levels are ordered).
pub fn acr_satisfies(acr: Option<&str>, wanted: &str) -> bool {
    let level = |v: &str| v.parse::<u32>().ok();
    match (acr.and_then(level), level(wanted)) {
        (Some(have), Some(w)) => have >= w,
        _ => acr == Some(wanted),
    }
}

/// The level a request asks for: the highest known value of `acr_values`
/// (voluntary claim, OIDC Core §3.1.2.1). `None` when nothing above a
/// password is asked.
pub fn requested_level(acr_values: &[String]) -> Option<&'static str> {
    acr_values.iter().any(|v| v == ACR_MFA).then_some(ACR_MFA)
}

/// `amr` after a password and a second factor of `method` (`otp`, `hwk`).
pub fn amr_with(method: &str) -> Vec<String> {
    vec!["pwd".into(), method.into(), "mfa".into()]
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes base32 (case-insensitive, spaces and `=` ignored).
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
    {
        let v = B32
            .iter()
            .position(|&x| x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push(((buf >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// A fresh TOTP seed (160 bits, RFC 4226 §4 R6).
pub fn new_totp_secret() -> Vec<u8> {
    use rand::RngCore;
    let mut b = vec![0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

fn hmac_alg(a: OtpAlgorithm) -> hmac::Algorithm {
    match a {
        OtpAlgorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        OtpAlgorithm::Sha256 => hmac::HMAC_SHA256,
        OtpAlgorithm::Sha512 => hmac::HMAC_SHA512,
    }
}

/// RFC 4226 HOTP value for `counter`.
pub fn hotp(secret: &[u8], counter: u64, digits: u32, alg: OtpAlgorithm) -> String {
    let key = hmac::Key::new(hmac_alg(alg), secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let h = tag.as_ref();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24)
        | ((h[off + 1] as u32) << 16)
        | ((h[off + 2] as u32) << 8)
        | h[off + 3] as u32;
    let m = 10u32.pow(digits);
    format!("{:0width$}", bin % m, width = digits as usize)
}

/// The time step of `unix` seconds.
pub fn time_step(unix: i64, period: u32) -> i64 {
    unix.div_euclid(period.max(1) as i64)
}

/// Checks a TOTP `code` at `unix` time. Returns the matching time step
/// (for replay protection: the caller stores it and accepts only later
/// steps), or `None`. Constant-time comparison per candidate.
pub fn verify_totp(
    secret: &[u8],
    code: &str,
    unix: i64,
    s: &OtpSettings,
    last_step: Option<i64>,
) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != s.digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = time_step(unix, s.period);
    let skew = s.skew.min(2) as i64;
    let mut found = None;
    for step in (now - skew)..=(now + skew) {
        if step < 0 || last_step.is_some_and(|l| step <= l) {
            continue;
        }
        let want = hotp(secret, step as u64, s.digits, s.algorithm);
        if ct_eq(want.as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    found
}

/// Constant-time equality of equal-length byte strings.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn uri_escape(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// The `otpauth://totp/…` URI authenticator apps read from the QR code
/// (Key Uri Format).
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8], s: &OtpSettings) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
        uri_escape(issuer),
        uri_escape(account),
        base32_encode(secret),
        uri_escape(issuer),
        s.algorithm.as_str(),
        s.digits,
        s.period
    )
}

/// Ten new recovery codes (`XXXX-XXXX-XXXX-XXXX`, 80 bits each).
pub fn new_recovery_codes() -> Vec<String> {
    use rand::RngCore;
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut b = [0u8; 10];
            rand::rngs::OsRng.fill_bytes(&mut b);
            let s = base32_encode(&b);
            format!("{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16])
        })
        .collect()
}

/// The stored digest of a recovery code (normalised: no dashes or spaces,
/// upper case).
pub fn recovery_digest(code: &str) -> String {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    crate::util::sha256_b64(format!("hfs-recovery:{norm}").as_bytes())
}

/// Whether `code` looks like a recovery code (vs. a TOTP code).
pub fn looks_like_recovery(code: &str) -> bool {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).count() == 16
}

/// AAD of a sealed TOTP seed.
pub fn totp_aad(realm_id: &str, credential_id: &str) -> String {
    format!("idp-realm:{realm_id}:totp:{credential_id}")
}

/// An SVG QR code of `text` (for the enrolment page).
pub fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::M).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .dark_color(qrcode::render::svg::Color("#000000"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 Appendix B (8 digits).
        let sha1 = b"12345678901234567890";
        let sha256 = b"12345678901234567890123456789012";
        let sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        for (t, a, b, c) in [
            (59i64, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ] {
            let step = time_step(t, 30) as u64;
            assert_eq!(hotp(sha1, step, 8, OtpAlgorithm::Sha1), a, "t={t}");
            assert_eq!(hotp(sha256, step, 8, OtpAlgorithm::Sha256), b, "t={t}");
            assert_eq!(hotp(sha512, step, 8, OtpAlgorithm::Sha512), c, "t={t}");
        }
        // RFC 4226 Appendix D (6 digits).
        assert_eq!(hotp(sha1, 0, 6, OtpAlgorithm::Sha1), "755224");
        assert_eq!(hotp(sha1, 9, 6, OtpAlgorithm::Sha1), "520489");
    }

    #[test]
    fn verify_window_and_replay() {
        let s = OtpSettings {
            enabled: true,
            ..Default::default()
        };
        let secret = new_totp_secret();
        let t = 1_700_000_000i64;
        let now = time_step(t, 30);
        let code = hotp(&secret, now as u64, 6, OtpAlgorithm::Sha1);
        assert_eq!(verify_totp(&secret, &code, t, &s, None), Some(now));
        // Same step again: replay refused.
        assert_eq!(verify_totp(&secret, &code, t, &s, Some(now)), None);
        // Previous step within skew.
        let prev = hotp(&secret, (now - 1) as u64, 6, OtpAlgorithm::Sha1);
        assert_eq!(verify_totp(&secret, &prev, t, &s, None), Some(now - 1));
        // Two steps away: refused with skew 1.
        let old = hotp(&secret, (now - 2) as u64, 6, OtpAlgorithm::Sha1);
        assert_eq!(verify_totp(&secret, &old, t, &s, None), None);
        assert_eq!(verify_totp(&secret, "12345", t, &s, None), None);
        assert_eq!(verify_totp(&secret, "abcdef", t, &s, None), None);
        // Spaces tolerated.
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert_eq!(verify_totp(&secret, &spaced, t, &s, None), Some(now));
    }

    #[test]
    fn base32_roundtrip_and_uri() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw6ytboi").unwrap(), b"foobar");
        assert!(base32_decode("1!").is_none());
        let s = OtpSettings::default();
        let u = otpauth_uri("HFS Demo", "alice@x", b"12345678901234567890", &s);
        assert!(u.starts_with("otpauth://totp/HFS%20Demo:alice%40x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=HFS%20Demo"));
        assert!(u.ends_with("&algorithm=SHA1&digits=6&period=30"));
        assert!(qr_svg(&u).unwrap().contains("<svg"));
    }

    #[test]
    fn recovery_codes_and_acr() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert!(
            codes
                .iter()
                .all(|c| c.len() == 19 && looks_like_recovery(c))
        );
        assert_eq!(
            recovery_digest(&codes[0]),
            recovery_digest(&codes[0].to_lowercase().replace('-', " "))
        );
        assert!(!looks_like_recovery("123456"));
        assert!(acr_satisfies(Some("2"), "1"));
        assert!(!acr_satisfies(Some("1"), "2"));
        assert!(!acr_satisfies(None, "2"));
        assert_eq!(requested_level(&["1".into(), "2".into()]), Some("2"));
        assert_eq!(requested_level(&["1".into()]), None);
        assert_eq!(amr_with("otp"), ["pwd", "otp", "mfa"]);
    }
}
