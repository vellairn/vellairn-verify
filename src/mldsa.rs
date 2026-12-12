//! NIST FIPS 204 ML-DSA-87 verification and the Vellairn release signing key.
//!
//! Production format (see `/.well-known/vellairn-pubkey.json`):
//!
//! * public key: 2,592 bytes, standard base64 in `publicKeyBase64`
//! * fingerprint: first 16 bytes of `SHA-512(public key)`, lowercase hex
//! * signature: 4,627 bytes, standard base64
//! * signed message: the ASCII string `VELLAIRN-RELEASE-MANIFEST-V1|<128 hex>`
//! * FIPS 204 context string: `VELLAIRN-RELEASE-V1`

use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::util::{b64_standard, ct_eq, is_lower_hex};
use crate::{Error, Result};

pub const PK_LEN: usize = ml_dsa_87::PK_LEN;
pub const SIG_LEN: usize = ml_dsa_87::SIG_LEN;

pub const RELEASE_CTX: &[u8] = b"VELLAIRN-RELEASE-V1";
pub const RELEASE_PAYLOAD_PREFIX: &str = "VELLAIRN-RELEASE-MANIFEST-V1|";
pub const RELEASE_SIG_STANDARD: &str = "NIST-FIPS-204-ML-DSA-87";

/// The production release key document, exactly as published at
/// `https://vellairn.com/.well-known/vellairn-pubkey.json`.
pub const PINNED_RELEASE_PUBKEY_JSON: &str = include_str!("../assets/vellairn-release-pubkey.json");

/// Full `SHA-512` of the 2,592-byte production release public key. The
/// embedded key document above is checked against this constant at load.
pub const PINNED_RELEASE_KEY_SHA512_HEX: &str = "0106d4dd3a2f53bd57bae60ab43dc9de1ba2cca5947fc3fe746c1f458dd3da761930fc8611a66746f2c5ceb7c09ef6642845e318c907e1668958601b2ad53c06";

/// Verifies one ML-DSA-87 signature. Lengths are enforced before any lattice math.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
    let pk_arr: [u8; PK_LEN] = pk.try_into().map_err(|_| {
        Error::verification(format!(
            "ML-DSA-87 public key must be {PK_LEN} bytes, got {}",
            pk.len()
        ))
    })?;
    let sig_arr: [u8; SIG_LEN] = sig.try_into().map_err(|_| {
        Error::verification(format!(
            "ML-DSA-87 signature must be {SIG_LEN} bytes, got {}",
            sig.len()
        ))
    })?;
    let vk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| Error::verification("ML-DSA-87 public key is malformed"))?;
    if vk.verify(msg, &sig_arr, ctx) {
        Ok(())
    } else {
        Err(Error::verification("ML-DSA-87 signature is INVALID"))
    }
}

/// A release verification key together with its fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKey {
    pub bytes: Vec<u8>,
    /// First 16 bytes of `SHA-512(bytes)`, hex. This is what artifacts reference.
    pub fingerprint: String,
    /// Full `SHA-512(bytes)`, hex.
    pub sha512_hex: String,
}

impl ReleaseKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != PK_LEN {
            return Err(Error::verification(format!(
                "release key must be {PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let arr: [u8; PK_LEN] = bytes.as_slice().try_into().expect("length checked");
        ml_dsa_87::PublicKey::try_from_bytes(arr)
            .map_err(|_| Error::verification("release key is not a valid ML-DSA-87 public key"))?;
        let digest = Sha512::digest(&bytes);
        Ok(Self {
            fingerprint: hex::encode(&digest[..16]),
            sha512_hex: hex::encode(digest),
            bytes,
        })
    }

    /// Parses a `vellairn-pubkey.json` document and checks that every
    /// self-described property matches the key bytes it carries.
    pub fn from_pubkey_json(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Doc {
            public_key_base64: String,
            fingerprint_sha512_prefix: String,
            #[serde(default)]
            public_key_bytes: Option<u64>,
            #[serde(default)]
            signature_bytes: Option<u64>,
            #[serde(default)]
            domain_context: Option<String>,
        }
        let doc: Doc = serde_json::from_str(json)
            .map_err(|e| Error::input(format!("public key document is not valid JSON: {e}")))?;
        let key = Self::from_bytes(b64_standard(&doc.public_key_base64, "publicKeyBase64")?)?;
        if !ct_eq(
            key.fingerprint.as_bytes(),
            doc.fingerprint_sha512_prefix.as_bytes(),
        ) {
            return Err(Error::verification(format!(
                "public key document claims fingerprint {} but the key hashes to {}",
                doc.fingerprint_sha512_prefix, key.fingerprint
            )));
        }
        if doc.public_key_bytes.is_some_and(|n| n != PK_LEN as u64)
            || doc.signature_bytes.is_some_and(|n| n != SIG_LEN as u64)
        {
            return Err(Error::verification(
                "public key document declares non ML-DSA-87 key or signature sizes",
            ));
        }
        if let Some(ctx) = &doc.domain_context {
            if ctx.as_bytes() != RELEASE_CTX {
                return Err(Error::verification(format!(
                    "public key document declares unexpected domain context {ctx}"
                )));
            }
        }
        Ok(key)
    }

    /// The production Vellairn Systems release key compiled into this binary.
    pub fn pinned() -> Self {
        let key = Self::from_pubkey_json(PINNED_RELEASE_PUBKEY_JSON)
            .expect("embedded release key document is valid");
        assert!(
            ct_eq(
                key.sha512_hex.as_bytes(),
                PINNED_RELEASE_KEY_SHA512_HEX.as_bytes()
            ),
            "embedded release key does not match its pinned SHA-512"
        );
        key
    }

    pub fn is_pinned_production_key(&self) -> bool {
        ct_eq(
            self.sha512_hex.as_bytes(),
            PINNED_RELEASE_KEY_SHA512_HEX.as_bytes(),
        )
    }
}

/// The `postQuantumSignature` object attached to manifests and log entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostQuantumSignature {
    pub standard: String,
    pub domain_context: String,
    pub signed_payload: String,
    #[serde(default)]
    pub public_key_url: String,
    pub public_key_fingerprint: String,
    pub public_key_bytes: u64,
    pub signature_bytes: u64,
    pub signature_base64: String,
}

/// Verifies a release signature over `digest_hex` (128 lowercase hex chars).
///
/// The signed payload is reconstructed from `digest_hex`, never trusted from
/// the document, so a signature over some other digest cannot be replayed.
pub fn verify_release_signature(
    sig: &PostQuantumSignature,
    digest_hex: &str,
    key: &ReleaseKey,
) -> Result<()> {
    if !is_lower_hex(digest_hex, 128) {
        return Err(Error::verification(
            "signed digest must be 128 lowercase hex characters",
        ));
    }
    if sig.standard != RELEASE_SIG_STANDARD {
        return Err(Error::verification(format!(
            "unsupported signature standard {}",
            sig.standard
        )));
    }
    if sig.domain_context.as_bytes() != RELEASE_CTX {
        return Err(Error::verification(format!(
            "unexpected signature domain context {}",
            sig.domain_context
        )));
    }
    if sig.public_key_bytes != PK_LEN as u64 || sig.signature_bytes != SIG_LEN as u64 {
        return Err(Error::verification(
            "signature block declares non ML-DSA-87 key or signature sizes",
        ));
    }
    let expected_payload = format!("{RELEASE_PAYLOAD_PREFIX}{digest_hex}");
    if !ct_eq(sig.signed_payload.as_bytes(), expected_payload.as_bytes()) {
        return Err(Error::verification(
            "signedPayload does not bind the recomputed digest",
        ));
    }
    if !ct_eq(
        sig.public_key_fingerprint.as_bytes(),
        key.fingerprint.as_bytes(),
    ) {
        return Err(Error::verification(format!(
            "signature names key {} but verification key is {}",
            sig.public_key_fingerprint, key.fingerprint
        )));
    }
    let raw = b64_standard(&sig.signature_base64, "signatureBase64")
        .map_err(|e| Error::verification(e.message().to_string()))?;
    verify(&key.bytes, expected_payload.as_bytes(), &raw, RELEASE_CTX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_production_key_is_self_consistent() {
        let key = ReleaseKey::pinned();
        assert_eq!(key.bytes.len(), 2592);
        assert_eq!(key.fingerprint, "0106d4dd3a2f53bd57bae60ab43dc9de");
        assert!(key.is_pinned_production_key());
        assert_eq!(SIG_LEN, 4627);
    }

    #[test]
    fn pubkey_document_with_wrong_fingerprint_is_rejected() {
        let tampered = PINNED_RELEASE_PUBKEY_JSON.replace(
            "0106d4dd3a2f53bd57bae60ab43dc9de",
            "0106d4dd3a2f53bd57bae60ab43dc9df",
        );
        assert!(ReleaseKey::from_pubkey_json(&tampered).is_err());
    }

    #[test]
    fn wrong_lengths_are_rejected_before_verification() {
        assert!(verify(&[0u8; 10], b"m", &[0u8; SIG_LEN], RELEASE_CTX).is_err());
        let key = ReleaseKey::pinned();
        assert!(verify(&key.bytes, b"m", &[0u8; 10], RELEASE_CTX).is_err());
        assert!(verify(&key.bytes, b"m", &[0u8; SIG_LEN], RELEASE_CTX).is_err());
    }
}
