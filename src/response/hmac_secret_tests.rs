//! Tests of the `hmac-secret` and `hmac-secret-mc` output lengths for both PIN/UV auth protocols. Fork-owned: the
//! upstream files only carry the `mod` hook.
//!
//! CTAP 2.2 § 12.7 has the authenticator return `encrypt(shared secret, output1 [|| output2])`, with `encrypt` from
//! the PIN/UV auth protocol the client platform chose: protocol one (§ 6.5.6) is AES-256-CBC with an all-zero IV and
//! no IV in the output (32 or 64 bytes), protocol two (§ 6.5.7) prepends a random 16-byte IV (48 or 80 bytes).
//! § 12.8 (`hmac-secret-mc`) has the same output. A `YubiKey` speaking protocol one returned 32 bytes at a PRF
//! assertion on 2026-12-19, which the length check refused before this change.
use super::{
    CborSuccess, FromCbor as _,
    auth::{
        AuthenticatorExtensionOutput as AuthExt, HmacSecret as AuthHmac,
        error::AuthenticatorExtensionOutputErr as AuthExtErr,
    },
    cbor::{BYTES, BYTES_INFO_24, HMAC_SECRET, MAP_1, MAP_2, SIMPLE_TRUE, TEXT_14},
    register::{
        AuthenticatorExtensionOutput as RegExt, HmacSecret as RegHmac,
        error::AuthenticatorExtensionOutputErr as RegExtErr,
    },
};
/// `hmac-secret-mc` as a CBOR text string.
const HMAC_SECRET_MC: [u8; 15] = [
    TEXT_14, b'h', b'm', b'a', b'c', b'-', b's', b'e', b'c', b'r', b'e', b't', b'-', b'm', b'c',
];
/// Lengths accepted as one output: protocol one, then protocol two.
const ONE: [u8; 2] = [32, 48];
/// Lengths accepted as two outputs: protocol one, then protocol two.
const TWO: [u8; 2] = [64, 80];
/// Lengths that are neither protocol's output of one or two HMAC-SHA-256 values.
const REJECTED: [u8; 11] = [0, 16, 31, 33, 47, 49, 63, 65, 79, 81, 96];
/// A definite-length byte string of `len` bytes, always encoded with additional info 24 as the parser requires.
fn bytes_24(len: u8) -> Vec<u8> {
    let mut cbor = Vec::with_capacity(usize::from(len) + 2);
    cbor.push(BYTES_INFO_24);
    cbor.push(len);
    cbor.resize(usize::from(len) + 2, 0xa5);
    cbor
}
/// `{"hmac-secret": h'…'}` as returned in an assertion's authenticator data.
fn auth_ext(len: u8) -> Vec<u8> {
    let mut cbor = Vec::with_capacity(usize::from(len) + 15);
    cbor.push(MAP_1);
    cbor.extend_from_slice(HMAC_SECRET.as_slice());
    cbor.extend_from_slice(bytes_24(len).as_slice());
    cbor
}
/// `{"hmac-secret": true, "hmac-secret-mc": h'…'}` as returned in a registration's authenticator data.
fn reg_ext(len: u8) -> Vec<u8> {
    let mut cbor = Vec::with_capacity(usize::from(len) + 31);
    cbor.push(MAP_2);
    cbor.extend_from_slice(HMAC_SECRET.as_slice());
    cbor.push(SIMPLE_TRUE);
    cbor.extend_from_slice(HMAC_SECRET_MC.as_slice());
    cbor.extend_from_slice(bytes_24(len).as_slice());
    cbor
}
#[test]
fn assertion_accepts_both_protocols() {
    for len in ONE {
        let cbor = auth_ext(len);
        assert!(
            AuthExt::from_cbor(cbor.as_slice()).is_ok_and(|CborSuccess { value, remaining }| {
                matches!(value.hmac_secret, AuthHmac::One) && remaining.is_empty()
            }),
            "{len} bytes must be one output"
        );
    }
    for len in TWO {
        let cbor = auth_ext(len);
        assert!(
            AuthExt::from_cbor(cbor.as_slice()).is_ok_and(|CborSuccess { value, remaining }| {
                matches!(value.hmac_secret, AuthHmac::Two) && remaining.is_empty()
            }),
            "{len} bytes must be two outputs"
        );
    }
}
#[test]
fn assertion_rejects_other_lengths() {
    for len in REJECTED {
        let cbor = auth_ext(len);
        assert!(
            AuthExt::from_cbor(cbor.as_slice())
                .is_err_and(|e| matches!(e, AuthExtErr::HmacSecretValue)),
            "{len} bytes must be refused"
        );
    }
}
#[test]
fn assertion_keeps_the_other_checks() {
    // Trailing bytes are left for the caller, which refuses them.
    let mut cbor = auth_ext(32);
    cbor.push(0);
    assert!(AuthExt::from_cbor(cbor.as_slice()).is_ok_and(|succ| succ.remaining == [0].as_slice()));
    // Shorter than the declared length.
    let mut short = auth_ext(32);
    _ = short.pop();
    assert!(AuthExt::from_cbor(short.as_slice()).is_err_and(|e| matches!(e, AuthExtErr::Len)));
    // A byte string not encoded with additional info 24 (16 bytes, short form).
    let mut short_form = Vec::with_capacity(30);
    short_form.push(MAP_1);
    short_form.extend_from_slice(HMAC_SECRET.as_slice());
    short_form.push(BYTES | 16);
    short_form.resize(30, 0);
    assert!(
        AuthExt::from_cbor(short_form.as_slice())
            .is_err_and(|e| matches!(e, AuthExtErr::HmacSecretType))
    );
    // A text string of 32 bytes is not a byte string.
    let mut text = auth_ext(32);
    if let Some(first) = text.get_mut(1 + HMAC_SECRET.len()) {
        // Major type 3 (text string), additional info 24.
        *first = 0x78;
    }
    assert!(
        AuthExt::from_cbor(text.as_slice()).is_err_and(|e| matches!(e, AuthExtErr::HmacSecretType))
    );
}
#[test]
fn registration_accepts_both_protocols() {
    for len in ONE {
        let cbor = reg_ext(len);
        assert!(
            RegExt::from_cbor(cbor.as_slice()).is_ok_and(|CborSuccess { value, remaining }| {
                matches!(value.hmac_secret, RegHmac::One) && remaining.is_empty()
            }),
            "{len} bytes must be one output"
        );
    }
    for len in TWO {
        let cbor = reg_ext(len);
        assert!(
            RegExt::from_cbor(cbor.as_slice()).is_ok_and(|CborSuccess { value, remaining }| {
                matches!(value.hmac_secret, RegHmac::Two) && remaining.is_empty()
            }),
            "{len} bytes must be two outputs"
        );
    }
}
#[test]
fn registration_rejects_other_lengths() {
    for len in REJECTED {
        let cbor = reg_ext(len);
        assert!(
            RegExt::from_cbor(cbor.as_slice())
                .is_err_and(|e| matches!(e, RegExtErr::HmacSecretMcValue)),
            "{len} bytes must be refused"
        );
    }
}
#[test]
fn error_text_names_every_accepted_length() {
    assert_eq!(
        AuthExtErr::HmacSecretValue.to_string(),
        "CBOR authenticator extension 'hmac-secret' was not a byte string of length 32, 48, 64, or 80"
    );
    assert_eq!(
        RegExtErr::HmacSecretMcValue.to_string(),
        "CBOR authenticator extension 'hmac-secret-mc' was not a byte string of length 32, 48, 64, or 80"
    );
}
