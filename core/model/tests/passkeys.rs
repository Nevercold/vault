#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use vault_model::Passkey;
use vault_state::cbor::Value;

#[test]
fn websites_accept_the_signature_of_a_registered_passkey() {
    let passkey = Passkey::create("example.org", "ada", b"user 1", 5).unwrap();

    let attestation = passkey.attestation().unwrap();
    let start = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58\xa4";
    let data = attestation.strip_prefix(start).unwrap();
    assert_eq!(data.len(), 0xa4);
    assert_eq!(data[..32], *Sha256::digest(b"example.org"));
    // Present, verified, synced, with a credential
    assert_eq!(data[32], 0x5d);
    assert_eq!(data[33..53], [0; 20]);
    assert_eq!(data[53..55], [0, 32]);
    assert_eq!(data[55..87], passkey.credential_id);
    let cose = &data[87..];
    let point = [&[4], &cose[10..42], &cose[45..77]].concat();
    let public_key = VerifyingKey::from_sec1_bytes(&point).unwrap();

    let assertion = passkey.sign(&[7; 32]).unwrap();
    assert_eq!(assertion.authenticator_data.len(), 37);
    assert_eq!(assertion.authenticator_data[32], 0x1d);
    let signature = Signature::from_der(&assertion.signature).unwrap();
    let message = [assertion.authenticator_data.as_slice(), &[7; 32]].concat();
    public_key.verify(&message, &signature).unwrap();
}

#[test]
fn passkeys_survive_being_stored() {
    let passkey = Passkey::create("example.org", "ada", b"user 1", 5).unwrap();
    let (name, value) = (passkey.field_name(), passkey.to_value());
    assert_eq!(Passkey::from_field(&name, &value), Some(passkey.clone()));
    assert_eq!(Passkey::from_field("passkey.zz", &value), None);
    assert_eq!(Passkey::from_field(&name, &Value::Null), None);
    assert_eq!(format!("{passkey:?}"), "Passkey(example.org)");
}
