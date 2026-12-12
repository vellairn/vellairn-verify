//! `VELLAIRN-POHI-V1` Proof-of-Human-Intent receipt verification.
//!
//! A receipt proves that a FIDO2 authenticator produced a WebAuthn assertion
//! whose challenge commits to one specific action:
//!
//! ```text
//! challenge = SHA-256( "VELLAIRN-POHI-V1|" action_kind "|" payload_sha512_hex "|"
//!                      context_id "|" epoch_be32 "|" timestamp_ms_be64 )
//! ```
//!
//! The authenticator signs `authenticatorData || SHA-256(clientDataJSON)` with
//! ECDSA P-256 (COSE -7) or Ed25519 (COSE -8). The whole receipt is then
//! hashed (`VELLAIRN-POHI-RECEIPT-V1|...`) and co-signed with ML-DSA-87 under
//! the context `VELLAIRN-POHI-MLDSA87-V1`.

use ed25519_dalek::Verifier as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::mldsa;
use crate::util::{b64_any, ct_eq};
use crate::{Error, Result};

pub const POHI_SUITE_ID: &str = "VELLAIRN-POHI-V1";
pub const POHI_DSA_CTX: &[u8] = b"VELLAIRN-POHI-MLDSA87-V1";
pub const COSE_ALG_ES256: i32 = -7;
pub const COSE_ALG_EDDSA: i32 = -8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PohiReceipt {
    pub suite: String,
    pub action_kind: String,
    pub action_summary: String,
    pub payload_sha512_hex: String,
    pub context_id: String,
    pub epoch: u32,
    pub timestamp_ms: u64,
    pub expected_challenge_b64: String,
    pub cose_alg: i32,
    pub authenticator_pk_b64: String,
    pub aaguid_uuid: String,
    pub silicon_class: String,
    pub auth_data_b64: String,
    pub client_data_json_b64: String,
    pub fido2_signature_b64: String,
    pub user_present: bool,
    pub user_verified: bool,
    pub device_bound_silicon: bool,
    pub sign_count: u32,
    pub trusted_hid_event: bool,
    pub webdriver_clean: bool,
    pub receipt_hash_sha512_hex: String,
    pub signer_mldsa87_vk_b64: String,
    pub mldsa87_signature_b64: String,
}

/// Facts established from the signed authenticator data, not from the
/// receipt's self-described booleans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PohiSummary {
    pub action_kind: String,
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub sign_count: u32,
    pub fido2_algorithm: &'static str,
}

/// AAGUIDs of well-known virtual authenticators used by browser automation.
pub fn is_known_synthetic_aaguid(uuid_lower: &str) -> bool {
    matches!(
        uuid_lower,
        "01020304-0506-0708-0102-030405060708"
            | "deadbeef-dead-beef-dead-beefdeadbeef"
            | "ffffffff-ffff-ffff-ffff-ffffffffffff"
            | "11111111-1111-1111-1111-111111111111"
    )
}

/// The 32-byte WebAuthn challenge that commits to one action.
pub fn compute_challenge(
    action_kind: &str,
    payload_sha512_hex: &str,
    context_id: &str,
    epoch: u32,
    timestamp_ms: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VELLAIRN-POHI-V1|");
    h.update(action_kind.trim().as_bytes());
    h.update(b"|");
    h.update(payload_sha512_hex.trim().to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(context_id.trim().as_bytes());
    h.update(b"|");
    h.update(epoch.to_be_bytes());
    h.update(b"|");
    h.update(timestamp_ms.to_be_bytes());
    h.finalize().into()
}

/// Canonical receipt hash that the ML-DSA-87 co-signature covers.
pub fn compute_receipt_hash(r: &PohiReceipt) -> String {
    let mut h = Sha512::new();
    h.update(b"VELLAIRN-POHI-RECEIPT-V1|");
    h.update(r.action_kind.as_bytes());
    h.update(b"|");
    h.update(r.payload_sha512_hex.as_bytes());
    h.update(b"|");
    h.update(r.context_id.as_bytes());
    h.update(b"|");
    h.update(r.epoch.to_be_bytes());
    h.update(b"|");
    h.update(r.timestamp_ms.to_be_bytes());
    h.update(b"|");
    h.update(r.expected_challenge_b64.as_bytes());
    h.update(b"|");
    h.update(r.cose_alg.to_be_bytes());
    h.update(b"|");
    h.update(r.authenticator_pk_b64.as_bytes());
    h.update(b"|");
    h.update(r.aaguid_uuid.as_bytes());
    h.update(b"|");
    h.update(r.auth_data_b64.as_bytes());
    h.update(b"|");
    h.update(r.client_data_json_b64.as_bytes());
    h.update(b"|");
    h.update(r.fido2_signature_b64.as_bytes());
    h.update(b"|");
    h.update([u8::from(r.trusted_hid_event), u8::from(r.webdriver_clean)]);
    hex::encode(h.finalize())
}

fn bad(msg: impl Into<String>) -> Error {
    Error::verification(format!("PoHI receipt: {}", msg.into()))
}

fn decode(field: &str, what: &str) -> Result<Vec<u8>> {
    b64_any(field, what).map_err(|e| bad(e.message().to_string()))
}

fn verify_fido2_signature(
    cose_alg: i32,
    raw_pk: &[u8],
    auth_data: &[u8],
    client_data_json: &[u8],
    sig: &[u8],
) -> Result<&'static str> {
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    match cose_alg {
        COSE_ALG_ES256 => {
            // 65-byte SEC1 point, or SPKI DER whose final 65 bytes are that point.
            let sec1 = if raw_pk.len() == 65 {
                raw_pk
            } else if raw_pk.len() >= 68 {
                &raw_pk[raw_pk.len() - 65..]
            } else {
                return Err(bad("unsupported ES256 public key encoding"));
            };
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
                .map_err(|_| bad("authenticator key is not a valid P-256 point"))?;
            let parsed = p256::ecdsa::Signature::from_der(sig)
                .or_else(|_| p256::ecdsa::Signature::from_slice(sig))
                .map_err(|_| bad("malformed ES256 signature"))?;
            p256::ecdsa::signature::Verifier::verify(&vk, &signed, &parsed)
                .map_err(|_| bad("FIDO2 ES256 hardware signature is INVALID"))?;
            Ok("ES256")
        }
        COSE_ALG_EDDSA => {
            let pk: [u8; 32] = if raw_pk.len() == 32 {
                raw_pk.try_into().expect("32 bytes")
            } else if raw_pk.len() == 44 && raw_pk[9..12] == [0x03, 0x21, 0x00] {
                raw_pk[12..44].try_into().expect("32 bytes")
            } else {
                return Err(bad("unsupported Ed25519 public key encoding"));
            };
            let sig_arr: [u8; 64] = sig
                .try_into()
                .map_err(|_| bad("Ed25519 signature must be 64 bytes"))?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
                .map_err(|_| bad("invalid Ed25519 authenticator key"))?;
            vk.verify(&signed, &ed25519_dalek::Signature::from_bytes(&sig_arr))
                .map_err(|_| bad("FIDO2 Ed25519 hardware signature is INVALID"))?;
            Ok("EdDSA")
        }
        other => Err(bad(format!("unsupported COSE algorithm {other}"))),
    }
}

/// Verifies a receipt offline under the production default policy: trusted
/// input origin, non-synthetic AAGUID, and the User Present bit.
///
/// When `expected_payload` is given, the receipt must commit to exactly those
/// bytes (this is what ties a receipt to one ledger decision).
pub fn verify_pohi_receipt(
    receipt: &PohiReceipt,
    expected_payload: Option<&[u8]>,
) -> Result<PohiSummary> {
    if receipt.suite != POHI_SUITE_ID {
        return Err(bad("unsupported suite identifier"));
    }
    if let Some(payload) = expected_payload {
        let actual = hex::encode(Sha512::digest(payload));
        if !ct_eq(actual.as_bytes(), receipt.payload_sha512_hex.as_bytes()) {
            return Err(bad(
                "payload SHA-512 does not match the action it is attached to",
            ));
        }
    }
    if !receipt.trusted_hid_event || !receipt.webdriver_clean {
        return Err(bad(
            "trusted input and anti-automation policy not satisfied",
        ));
    }
    if is_known_synthetic_aaguid(&receipt.aaguid_uuid.to_ascii_lowercase()) {
        return Err(bad("synthetic virtual authenticator AAGUID"));
    }

    let auth_data = decode(&receipt.auth_data_b64, "authData")?;
    let client_data_json = decode(&receipt.client_data_json_b64, "clientDataJSON")?;
    let fido2_sig = decode(&receipt.fido2_signature_b64, "FIDO2 signature")?;
    let raw_pk = decode(&receipt.authenticator_pk_b64, "authenticator key")?;

    if auth_data.len() < 37 {
        return Err(bad("authenticatorData is shorter than 37 bytes"));
    }
    let flags = auth_data[32];
    let user_present = flags & 0x01 != 0;
    if !user_present {
        return Err(bad("authenticatorData lacks the User Present bit"));
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().expect("4 bytes"));

    let challenge = compute_challenge(
        &receipt.action_kind,
        &receipt.payload_sha512_hex,
        &receipt.context_id,
        receipt.epoch,
        receipt.timestamp_ms,
    );
    let declared = decode(&receipt.expected_challenge_b64, "expected challenge")?;
    if !ct_eq(&declared, &challenge) {
        return Err(bad(
            "expectedChallengeB64 is not the recomputed action challenge",
        ));
    }
    let cd: serde_json::Value = serde_json::from_slice(&client_data_json)
        .map_err(|_| bad("clientDataJSON is not valid JSON"))?;
    if cd.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(bad("clientDataJSON type is not webauthn.get"));
    }
    let signed_challenge = cd
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("clientDataJSON has no challenge"))?;
    if !ct_eq(&decode(signed_challenge, "signed challenge")?, &challenge) {
        return Err(bad(
            "the challenge the authenticator signed is for a different action",
        ));
    }

    let fido2_algorithm = verify_fido2_signature(
        receipt.cose_alg,
        &raw_pk,
        &auth_data,
        &client_data_json,
        &fido2_sig,
    )?;

    let recomputed = compute_receipt_hash(receipt);
    if !ct_eq(
        recomputed.as_bytes(),
        receipt.receipt_hash_sha512_hex.as_bytes(),
    ) {
        return Err(bad("canonical receipt SHA-512 mismatch"));
    }
    let vk = decode(&receipt.signer_mldsa87_vk_b64, "ML-DSA-87 key")?;
    let sig = decode(&receipt.mldsa87_signature_b64, "ML-DSA-87 signature")?;
    mldsa::verify(&vk, recomputed.as_bytes(), &sig, POHI_DSA_CTX)
        .map_err(|e| bad(e.message().to_string()))?;

    Ok(PohiSummary {
        action_kind: receipt.action_kind.clone(),
        user_present,
        user_verified: flags & 0x04 != 0,
        backup_eligible: flags & 0x08 != 0,
        sign_count,
        fido2_algorithm,
    })
}
