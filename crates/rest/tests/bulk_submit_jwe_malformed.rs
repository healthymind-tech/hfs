//! A `$bulk-submit` JWE comes from the submitter, who chooses its header,
//! key, IV and payload. Whatever it holds, `jwe::decrypt` must return an
//! error rather than panic: a panic in the submit worker fails a whole job
//! (and, before #2834, killed the worker).
//!
//! Covers the shapes behind upstream #2623 (an A*GCMKW `iv` of the wrong
//! length reached `Nonce::from_slice`, which panics) and #2836 (an unbounded
//! zip=DEF inflate), plus a sweep of truncated and mutated inputs.

use std::panic::{AssertUnwindSafe, catch_unwind};

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use helios_rest::jwe::{DecryptionKeys, decrypt, decrypt_with_limit};
use serde_json::json;

const B64URL: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;
const KEY: [u8; 32] = [0x42; 32];

fn b64(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

/// A valid `dir`/A256GCM compact JWE of `plaintext` under [`KEY`].
fn seal(header: &serde_json::Value, plaintext: &[u8]) -> String {
    let h = b64(header.to_string().as_bytes());
    let iv = [9u8; 12];
    let sealed = Aes256Gcm::new_from_slice(&KEY)
        .unwrap()
        .encrypt(
            Nonce::<U12>::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: h.as_bytes(),
            },
        )
        .unwrap();
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    format!("{h}..{}.{}.{}", b64(&iv), b64(ct), b64(tag))
}

/// Decrypts without letting a panic escape; `Err` names the panic.
fn no_panic(jwe: &[u8], keys: &DecryptionKeys) -> Result<Result<Vec<u8>, String>, String> {
    catch_unwind(AssertUnwindSafe(|| decrypt_with_limit(jwe, keys, 1 << 20))).map_err(|p| {
        p.downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "panic".into())
    })
}

#[test]
fn the_fixture_round_trips() {
    let jwe = seal(&json!({"alg": "dir", "enc": "A256GCM"}), b"{\"a\":1}\n");
    let got = decrypt(jwe.as_bytes(), &DecryptionKeys::shared(KEY.to_vec())).unwrap();
    assert_eq!(got, b"{\"a\":1}\n");
}

/// PoC for #2623: an A256GCMKW recipient whose `iv` is not 12 bytes. Before
/// the fix the 13-byte IV reached `Nonce::from_slice` and panicked.
#[test]
fn gcmkw_with_a_bad_iv_is_an_error_not_a_panic() {
    for iv_len in [0usize, 1, 11, 13, 16, 64] {
        let header = json!({
            "alg": "A256GCMKW", "enc": "A256GCM",
            "iv": b64(&vec![1u8; iv_len]), "tag": b64(&[0u8; 16]),
        });
        let h = b64(header.to_string().as_bytes());
        let jwe = format!(
            "{h}.{}.{}.{}.{}",
            b64(&[3u8; 32]),
            b64(&[9u8; 12]),
            b64(b"ciphertext"),
            b64(&[0u8; 16])
        );
        let got = no_panic(jwe.as_bytes(), &DecryptionKeys::shared(KEY.to_vec()))
            .unwrap_or_else(|p| panic!("iv of {iv_len} bytes panicked: {p}"));
        assert!(got.is_err(), "iv of {iv_len} bytes must be refused");
    }
}

/// A bad content IV for every `enc`, and a `dir` key of every wrong length.
#[test]
fn bad_content_iv_and_key_lengths_are_errors() {
    for enc in [
        "A128GCM",
        "A192GCM",
        "A256GCM",
        "A128CBC-HS256",
        "A192CBC-HS384",
        "A256CBC-HS512",
    ] {
        let h = b64(json!({"alg": "dir", "enc": enc}).to_string().as_bytes());
        for iv_len in [0usize, 1, 12, 15, 16, 17, 100] {
            for key_len in [0usize, 1, 16, 24, 32, 48, 64, 65, 200] {
                for tag_len in [0usize, 8, 16, 24, 32, 100] {
                    let jwe = format!(
                        "{h}..{}.{}.{}",
                        b64(&vec![5u8; iv_len]),
                        b64(&[7u8; 48]),
                        b64(&vec![0u8; tag_len])
                    );
                    let got = no_panic(jwe.as_bytes(), &DecryptionKeys::shared(vec![1; key_len]))
                        .unwrap_or_else(|p| {
                            panic!("{enc} iv={iv_len} key={key_len} tag={tag_len}: {p}")
                        });
                    assert!(
                        got.is_err(),
                        "{enc} iv={iv_len} key={key_len} tag={tag_len}"
                    );
                }
            }
        }
    }
}

/// PoC for #2836: 64 MiB of one byte deflates to ~64 KiB. Before the fix it
/// was inflated whole; now it stops past the caller's ceiling.
#[test]
fn a_zip_bomb_stops_at_the_ceiling() {
    use std::io::Write;
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    let chunk = vec![b'a'; 1 << 20];
    for _ in 0..64 {
        e.write_all(&chunk).unwrap();
    }
    let deflated = e.finish().unwrap();
    assert!(deflated.len() < 256 * 1024, "{} bytes", deflated.len());
    let jwe = seal(
        &json!({"alg": "dir", "enc": "A256GCM", "zip": "DEF"}),
        &deflated,
    );
    let err = no_panic(jwe.as_bytes(), &DecryptionKeys::shared(KEY.to_vec()))
        .expect("no panic")
        .expect_err("64 MiB must not inflate under a 1 MiB ceiling");
    assert!(err.contains("ceiling"), "{err}");
    // The default ceiling (64 MiB) also refuses it: it is one byte past.
    let mut more = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    for _ in 0..65 {
        more.write_all(&chunk).unwrap();
    }
    let jwe = seal(
        &json!({"alg": "dir", "enc": "A256GCM", "zip": "DEF"}),
        &more.finish().unwrap(),
    );
    let err = decrypt(jwe.as_bytes(), &DecryptionKeys::shared(KEY.to_vec())).unwrap_err();
    assert!(err.contains("ceiling"), "{err}");
}

/// Every truncation and every single-byte mutation of a valid compact JWE,
/// in each of its five parts, is an error, never a panic.
#[test]
fn truncated_and_mutated_jwes_do_not_panic() {
    let valid = seal(
        &json!({"alg": "dir", "enc": "A256GCM", "zip": "DEF"}),
        b"not deflate",
    );
    let keys = DecryptionKeys::shared(KEY.to_vec());
    let bytes = valid.as_bytes();
    for cut in 0..bytes.len() {
        let _ = no_panic(&bytes[..cut], &keys).unwrap_or_else(|p| panic!("cut at {cut}: {p}"));
    }
    for at in 0..bytes.len() {
        for replacement in [b'.', b'A', b'_', b'-', b'=', b'{', 0xff] {
            let mut m = bytes.to_vec();
            m[at] = replacement;
            let _ =
                no_panic(&m, &keys).unwrap_or_else(|p| panic!("byte {at} -> {replacement}: {p}"));
        }
    }
}

/// Malformed headers and JSON serializations: wrong types, missing members,
/// unknown algorithms, an `epk` that is not a point.
#[test]
fn malformed_headers_and_json_serializations_do_not_panic() {
    let keys = DecryptionKeys::shared(KEY.to_vec());
    let headers = [
        json!(null),
        json!([]),
        json!({}),
        json!({"alg": 1, "enc": true}),
        json!({"alg": "dir"}),
        json!({"alg": "none", "enc": "A256GCM"}),
        json!({"alg": "A128KW", "enc": "A256GCM"}),
        json!({"alg": "A256GCMKW", "enc": "A256GCM"}),
        json!({"alg": "A256GCMKW", "enc": "A256GCM", "iv": 5, "tag": []}),
        json!({"alg": "ECDH-ES", "enc": "A256GCM"}),
        json!({"alg": "ECDH-ES+A256KW", "enc": "A256GCM", "epk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": ""}}),
        json!({"alg": "ECDH-ES", "enc": "A256GCM", "epk": "x", "apu": 3, "apv": {}}),
        json!({"alg": "RSA-OAEP-256", "enc": "A256GCM"}),
        json!({"alg": "dir", "enc": "A256GCM", "zip": "GZ"}),
        json!({"alg": "dir", "enc": "A256GCM", "zip": 1}),
    ];
    for header in &headers {
        let h = b64(header.to_string().as_bytes());
        for ek in ["", "AAAA", "%%%%"] {
            let compact = format!("{h}.{ek}.{}.{}.{}", b64(&[1; 12]), b64(b"x"), b64(&[0; 16]));
            let _ = no_panic(compact.as_bytes(), &keys).unwrap_or_else(|p| panic!("{header}: {p}"));
        }
        let flattened = json!({
            "protected": h, "header": header, "encrypted_key": "",
            "iv": b64(&[1; 12]), "ciphertext": b64(b"x"), "tag": b64(&[0; 16]),
        });
        let _ = no_panic(flattened.to_string().as_bytes(), &keys)
            .unwrap_or_else(|p| panic!("flattened {header}: {p}"));
        let general = json!({
            "protected": h, "unprotected": header,
            "recipients": [{"header": header}, {}, 7, {"encrypted_key": 9}],
            "iv": 1, "ciphertext": [], "tag": null, "aad": {},
        });
        let _ = no_panic(general.to_string().as_bytes(), &keys)
            .unwrap_or_else(|p| panic!("general {header}: {p}"));
    }
    for garbage in [
        &b""[..],
        b"....",
        b"a.b.c.d.e",
        b"{}",
        b"{\"ciphertext\": 1}",
        b"{\"recipients\": []}",
        b"\xff\xfe.\x00..",
    ] {
        let _ = no_panic(garbage, &keys).unwrap_or_else(|p| panic!("{garbage:?}: {p}"));
    }
}
