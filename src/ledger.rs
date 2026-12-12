//! `.vellairn-ledger.json` decision ledger verification.
//!
//! An exported ledger is a hash chain of decisions. For each entry:
//!
//! ```text
//! entry_hash = SHA-512( "VCNSA2/DECISION-LEDGER-V1|" room_id_hex "|" index_be32
//!                       epoch_be32 timestamp_ms_be64 author_id "|" trim(decision_text)
//!                       "|" trim(action_owner) "|" fido2_digest_hex "|" prev_hash_hex )
//! ```
//!
//! The author signs the ASCII hex of `entry_hash` with ML-DSA-87 under the
//! context `VELLAIRN-CNSA2-V1`. A Four-Eyes co-signer signs:
//!
//! ```text
//! cosign_hash = SHA-512( "VCNSA2/DECISION-COSIGN-V1|" room_id_hex "|" index_be32
//!                        entry_hash_hex "|" epoch_be32 timestamp_ms_be64
//!                        cosigner_id "|" fido2_digest_hex )
//! ```
//!
//! Keys and signatures are base64url without padding. Display names and roles
//! are NOT inputs to either hash and must be treated as labels only.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::mldsa;
use crate::pohi::{verify_pohi_receipt, PohiReceipt};
use crate::report::Report;
use crate::util::{b64_any, ct_eq, short_hex, ZERO_SHA512_HEX};
use crate::{Error, Result};

pub const LEDGER_SUITE: &str = "VELLAIRN-VCNSA2";
pub const LEDGER_DSA_CTX: &[u8] = b"VELLAIRN-CNSA2-V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionCosignature {
    pub entry_index: u32,
    pub epoch: u32,
    pub timestamp_ms: u64,
    pub cosigner_id: String,
    pub cosigner_name: String,
    pub cosigner_role: String,
    pub hardware_fido2_bound: bool,
    pub fido2_digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pohi_receipt: Option<PohiReceipt>,
    pub cosign_hash_hex: String,
    pub signer_mldsa87_vk_b64: String,
    pub mldsa87_signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionLedgerEntry {
    pub index: u32,
    pub epoch: u32,
    pub timestamp_ms: u64,
    pub author_id: String,
    pub author_name: String,
    pub author_role: String,
    pub decision_text: String,
    pub action_owner: String,
    pub governance_mode: String,
    pub hardware_fido2_bound: bool,
    pub fido2_digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pohi_receipt: Option<PohiReceipt>,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    pub signer_mldsa87_vk_b64: String,
    pub mldsa87_signature_b64: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<DecisionCosignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedDecisionLedger {
    pub suite: String,
    pub algorithms: String,
    pub room_id_hex: String,
    pub room_title: String,
    pub governance_mode: String,
    pub exported_at_ms: u64,
    pub entries: Vec<DecisionLedgerEntry>,
}

pub fn compute_entry_hash(room_id_hex: &str, e: &DecisionLedgerEntry) -> String {
    let mut h = Sha512::new();
    h.update(b"VCNSA2/DECISION-LEDGER-V1|");
    h.update(room_id_hex.as_bytes());
    h.update(b"|");
    h.update(e.index.to_be_bytes());
    h.update(e.epoch.to_be_bytes());
    h.update(e.timestamp_ms.to_be_bytes());
    h.update(e.author_id.as_bytes());
    h.update(b"|");
    h.update(e.decision_text.trim().as_bytes());
    h.update(b"|");
    h.update(e.action_owner.trim().as_bytes());
    h.update(b"|");
    h.update(e.fido2_digest_hex.as_bytes());
    h.update(b"|");
    h.update(e.prev_hash_hex.as_bytes());
    hex::encode(h.finalize())
}

pub fn compute_cosign_hash(
    room_id_hex: &str,
    entry_index: u32,
    entry_hash_hex: &str,
    c: &DecisionCosignature,
) -> String {
    let mut h = Sha512::new();
    h.update(b"VCNSA2/DECISION-COSIGN-V1|");
    h.update(room_id_hex.as_bytes());
    h.update(b"|");
    h.update(entry_index.to_be_bytes());
    h.update(entry_hash_hex.as_bytes());
    h.update(b"|");
    h.update(c.epoch.to_be_bytes());
    h.update(c.timestamp_ms.to_be_bytes());
    h.update(c.cosigner_id.as_bytes());
    h.update(b"|");
    h.update(c.fido2_digest_hex.as_bytes());
    hex::encode(h.finalize())
}

/// The bytes a decision author's PoHI receipt must commit to.
pub fn decision_pohi_payload(e: &DecisionLedgerEntry) -> String {
    format!("{}|{}", e.decision_text.trim(), e.action_owner.trim())
}

/// The bytes a co-signer's PoHI receipt must commit to.
pub fn cosign_pohi_payload(entry_index: u32, entry_hash_hex: &str) -> String {
    format!("COSIGN|{entry_index}|{entry_hash_hex}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerSummary {
    pub room_id_hex: String,
    pub room_title: String,
    pub governance_mode: String,
    pub entry_count: usize,
    pub head_hash_hex: String,
    pub distinct_signers: usize,
    /// Entries carrying at least one valid co-signature (2-of-N or better).
    pub four_eyes_entries: usize,
    pub min_signatures_per_entry: usize,
    pub pohi_receipts_verified: usize,
}

fn verify_sig(vk_b64: &str, sig_b64: &str, msg: &str, who: &str) -> Result<()> {
    let vk = b64_any(vk_b64, "ML-DSA-87 key")
        .map_err(|_| Error::verification(format!("{who}: undecodable ML-DSA-87 key")))?;
    let sig = b64_any(sig_b64, "ML-DSA-87 signature")
        .map_err(|_| Error::verification(format!("{who}: undecodable ML-DSA-87 signature")))?;
    mldsa::verify(&vk, msg.as_bytes(), &sig, LEDGER_DSA_CTX)
        .map_err(|e| Error::verification(format!("{who}: {}", e.message())))
}

/// Verifies an exported ledger.
///
/// `min_signatures` is the number of distinct valid ML-DSA-87 signatures
/// every entry must carry: 1 accepts single-author entries, 2 enforces
/// Four-Eyes on every decision.
pub fn verify_ledger(
    json: &str,
    min_signatures: usize,
    report: &mut Report,
) -> Result<LedgerSummary> {
    let ledger: ExportedDecisionLedger = serde_json::from_str(json)
        .map_err(|e| Error::input(format!("ledger is not a valid export: {e}")))?;
    verify_ledger_doc(&ledger, min_signatures, report)
}

pub fn verify_ledger_doc(
    ledger: &ExportedDecisionLedger,
    min_signatures: usize,
    report: &mut Report,
) -> Result<LedgerSummary> {
    if ledger.suite != LEDGER_SUITE {
        return Err(Error::verification(format!(
            "unsupported ledger suite {}",
            ledger.suite
        )));
    }
    let room = ledger.room_id_hex.as_str();
    let mut prev_hash = ZERO_SHA512_HEX.to_string();
    let mut signers: HashSet<&str> = HashSet::new();
    let mut four_eyes_entries = 0usize;
    let mut cosig_total = 0usize;
    let mut pohi_total = 0usize;
    let mut min_seen = usize::MAX;

    for (i, e) in ledger.entries.iter().enumerate() {
        let at = |why: String| Error::verification(format!("ledger entry {i}: {why}"));
        if e.index as usize != i {
            return Err(at(format!(
                "index is {} (gap, reorder or deletion)",
                e.index
            )));
        }
        if !ct_eq(e.prev_hash_hex.as_bytes(), prev_hash.as_bytes()) {
            return Err(at(
                "SHA-512 hash chain is BROKEN (prev_hash_hex mismatch)".into()
            ));
        }
        let recomputed = compute_entry_hash(room, e);
        if !ct_eq(recomputed.as_bytes(), e.entry_hash_hex.as_bytes()) {
            return Err(at("entry hash does not match the decision contents".into()));
        }
        verify_sig(
            &e.signer_mldsa87_vk_b64,
            &e.mldsa87_signature_b64,
            &recomputed,
            "author signature",
        )
        .map_err(|err| at(err.message().to_string()))?;
        signers.insert(e.signer_mldsa87_vk_b64.as_str());
        if let Some(receipt) = &e.pohi_receipt {
            verify_pohi_receipt(receipt, Some(decision_pohi_payload(e).as_bytes()))
                .map_err(|err| at(err.message().to_string()))?;
            pohi_total += 1;
        }

        let mut seen_ids: HashSet<&str> = HashSet::new();
        let mut seen_keys: HashSet<&str> = HashSet::new();
        for (j, c) in e.cosignatures.iter().enumerate() {
            let at_c = |why: String| at(format!("co-signature {j}: {why}"));
            if c.entry_index != e.index {
                return Err(at_c("entry_index points at a different decision".into()));
            }
            if c.cosigner_id == e.author_id || c.signer_mldsa87_vk_b64 == e.signer_mldsa87_vk_b64 {
                return Err(at_c(
                    "the decision author cannot co-sign their own decision".into(),
                ));
            }
            if !seen_ids.insert(c.cosigner_id.as_str())
                || !seen_keys.insert(c.signer_mldsa87_vk_b64.as_str())
            {
                return Err(at_c("duplicate co-signer".into()));
            }
            let cosign_hash = compute_cosign_hash(room, e.index, &recomputed, c);
            if !ct_eq(cosign_hash.as_bytes(), c.cosign_hash_hex.as_bytes()) {
                return Err(at_c("co-sign hash does not bind this decision".into()));
            }
            verify_sig(
                &c.signer_mldsa87_vk_b64,
                &c.mldsa87_signature_b64,
                &cosign_hash,
                "co-signer signature",
            )
            .map_err(|err| at_c(err.message().to_string()))?;
            signers.insert(c.signer_mldsa87_vk_b64.as_str());
            if let Some(receipt) = &c.pohi_receipt {
                let payload = cosign_pohi_payload(e.index, &recomputed);
                verify_pohi_receipt(receipt, Some(payload.as_bytes()))
                    .map_err(|err| at_c(err.message().to_string()))?;
                pohi_total += 1;
            }
        }

        let signatures = 1 + e.cosignatures.len();
        if signatures < min_signatures {
            return Err(at(format!(
                "carries {signatures} signature(s), policy requires {min_signatures}"
            )));
        }
        min_seen = min_seen.min(signatures);
        cosig_total += e.cosignatures.len();
        if !e.cosignatures.is_empty() {
            four_eyes_entries += 1;
        }
        prev_hash = recomputed;
    }

    let n = ledger.entries.len();
    if n == 0 {
        report.warn("Ledger entries", "export contains zero decisions");
        min_seen = 0;
    } else {
        report.pass(
            "SHA-512 decision hash chain",
            format!("{n} entries, head {}", short_hex(&prev_hash)),
        );
        report.pass("ML-DSA-87 author signatures", format!("{n} of {n} valid"));
        if cosig_total > 0 {
            report.pass(
                "Four-Eyes co-signatures",
                format!(
                    "{cosig_total} valid, {four_eyes_entries} of {n} entries are 2-of-N or better"
                ),
            );
        } else {
            report.info(
                "Four-Eyes co-signatures",
                "none present (all entries are 1-of-N)",
            );
        }
        if pohi_total > 0 {
            report.pass(
                "VELLAIRN-POHI-V1 FIDO2 receipts",
                format!("{pohi_total} valid and bound to their decisions"),
            );
        } else {
            report.info("VELLAIRN-POHI-V1 FIDO2 receipts", "none attached");
        }
        report.pass(
            "Signature threshold",
            format!(
                "every entry carries at least {min_seen} signature(s), policy {min_signatures}"
            ),
        );
    }
    report.info(
        "Unhashed advisory fields",
        "names, roles, room_title and exported_at_ms are labels outside the signatures",
    );
    report.info(
        "Truncation",
        "a hash chain cannot show that later entries were withheld; compare the head hash out of band",
    );

    Ok(LedgerSummary {
        room_id_hex: ledger.room_id_hex.clone(),
        room_title: ledger.room_title.clone(),
        governance_mode: ledger.governance_mode.clone(),
        entry_count: n,
        head_hash_hex: prev_hash,
        distinct_signers: signers.len(),
        four_eyes_entries,
        min_signatures_per_entry: min_seen,
        pohi_receipts_verified: pohi_total,
    })
}
