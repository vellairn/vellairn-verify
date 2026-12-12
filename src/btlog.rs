//! Binary Transparency Log (`VELLAIRN-BTLOG-V1`) verification.
//!
//! Production format (`/.well-known/vellairn-transparency-log.json`):
//!
//! ```text
//! entrySha512 = SHA-512( "VELLAIRN-TRANSPARENCY-LOG-V1" | sequence | version
//!                        | assetsCanonicalSha512 | wasmSha256 | prevEntrySha512 )
//! ```
//!
//! joined with the ASCII pipe character, `sequence` in decimal. The genesis
//! entry points at 128 hex zeros. Every entry carries its own ML-DSA-87
//! checkpoint signature over `VELLAIRN-RELEASE-MANIFEST-V1|<entrySha512>`.
//!
//! `recordedAt` and `wasmSri` are NOT inputs to the entry hash. They are
//! reported but must be treated as advisory.

use serde::{Deserialize, Serialize};

use crate::manifest::ManifestSummary;
use crate::mldsa::{verify_release_signature, PostQuantumSignature, ReleaseKey};
use crate::report::Report;
use crate::util::{ct_eq, is_lower_hex, sha512_hex, short_hex, ZERO_SHA512_HEX};
use crate::{Error, Result};

pub const BTLOG_SUITE: &str = "VELLAIRN-BTLOG-V1";
pub const BTLOG_ENTRY_DOMAIN: &str = "VELLAIRN-TRANSPARENCY-LOG-V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BtLogEntry {
    pub sequence: u64,
    pub version: String,
    #[serde(default)]
    pub recorded_at: String,
    pub assets_canonical_sha512: String,
    pub wasm_sha256: String,
    #[serde(default)]
    pub wasm_sri: String,
    pub prev_entry_sha512: String,
    pub entry_sha512: String,
    pub post_quantum_signature: Option<PostQuantumSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BtLogDoc {
    #[serde(default)]
    pub organization: String,
    pub suite: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub public_key_url: String,
    pub tree_size: u64,
    pub head_sequence: u64,
    pub head_entry_sha512: String,
    pub head_assets_canonical_sha512: String,
    pub head_wasm_sha256: String,
    pub entries: Vec<BtLogEntry>,
}

/// Recomputes the hash of one log entry from its committed fields.
pub fn compute_entry_sha512(
    sequence: u64,
    version: &str,
    assets_canonical_sha512: &str,
    wasm_sha256: &str,
    prev_entry_sha512: &str,
) -> String {
    let canonical = [
        BTLOG_ENTRY_DOMAIN,
        &sequence.to_string(),
        version,
        assets_canonical_sha512,
        wasm_sha256,
        prev_entry_sha512,
    ]
    .join("|");
    sha512_hex(canonical.as_bytes())
}

/// A fully verified log, reduced to what consistency checks need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLog {
    pub tree_size: usize,
    pub head_sequence: u64,
    pub head_version: String,
    pub head_entry_sha512: String,
    pub head_assets_canonical_sha512: String,
    pub head_wasm_sha256: String,
    pub genesis_recorded_at: String,
    pub head_recorded_at: String,
    pub key_fingerprint: String,
    /// `entrySha512` of every entry, genesis first.
    pub entry_hashes: Vec<String>,
    /// `assetsCanonicalSha512` of every entry, genesis first.
    pub asset_hashes: Vec<String>,
}

/// Verifies the genesis-to-head hash chain, every checkpoint signature, and
/// the head summary fields.
pub fn verify_btlog(json: &str, key: &ReleaseKey, report: &mut Report) -> Result<VerifiedLog> {
    let doc: BtLogDoc = serde_json::from_str(json)
        .map_err(|e| Error::input(format!("transparency log is not valid: {e}")))?;
    if doc.suite != BTLOG_SUITE {
        return Err(Error::verification(format!(
            "unsupported transparency log suite {}",
            doc.suite
        )));
    }
    if doc.entries.is_empty() {
        return Err(Error::verification("transparency log has no entries"));
    }

    let mut prev = ZERO_SHA512_HEX.to_string();
    let mut entry_hashes = Vec::with_capacity(doc.entries.len());
    let mut asset_hashes = Vec::with_capacity(doc.entries.len());
    let mut clock_regressions = 0usize;
    let mut last_time = "";
    for (i, e) in doc.entries.iter().enumerate() {
        let at = |why: String| Error::verification(format!("log entry {i}: {why}"));
        if e.sequence != i as u64 {
            return Err(at(format!(
                "sequence is {} (gap, reorder or deletion)",
                e.sequence
            )));
        }
        if !is_lower_hex(&e.assets_canonical_sha512, 128)
            || !is_lower_hex(&e.entry_sha512, 128)
            || !is_lower_hex(&e.prev_entry_sha512, 128)
        {
            return Err(at(
                "digest fields must be 128 lowercase hex characters".into()
            ));
        }
        if !e.wasm_sha256.is_empty() && !is_lower_hex(&e.wasm_sha256, 64) {
            return Err(at("wasmSha256 must be 64 lowercase hex characters".into()));
        }
        if e.version.contains('|') {
            return Err(at("version contains the field separator".into()));
        }
        if !ct_eq(e.prev_entry_sha512.as_bytes(), prev.as_bytes()) {
            return Err(at(
                "SHA-512 hash chain is BROKEN (prevEntrySha512 mismatch)".into(),
            ));
        }
        let recomputed = compute_entry_sha512(
            e.sequence,
            &e.version,
            &e.assets_canonical_sha512,
            &e.wasm_sha256,
            &e.prev_entry_sha512,
        );
        if !ct_eq(recomputed.as_bytes(), e.entry_sha512.as_bytes()) {
            return Err(at("entrySha512 does not match the entry contents".into()));
        }
        let sig = e
            .post_quantum_signature
            .as_ref()
            .ok_or_else(|| at("checkpoint is UNSIGNED".into()))?;
        verify_release_signature(sig, &recomputed, key)
            .map_err(|err| at(format!("checkpoint signature: {}", err.message())))?;
        if e.recorded_at.as_str() < last_time {
            clock_regressions += 1;
        }
        last_time = &e.recorded_at;
        prev = recomputed.clone();
        entry_hashes.push(recomputed);
        asset_hashes.push(e.assets_canonical_sha512.clone());
    }
    let n = doc.entries.len();
    report.pass(
        "SHA-512 hash chain",
        format!("{n} entries, genesis to head, no gaps"),
    );
    report.pass(
        "ML-DSA-87 checkpoint signatures",
        format!("{n} of {n} valid under release key {}", key.fingerprint),
    );

    let head = &doc.entries[n - 1];
    if doc.tree_size != n as u64
        || doc.head_sequence != head.sequence
        || !ct_eq(
            doc.head_entry_sha512.as_bytes(),
            head.entry_sha512.as_bytes(),
        )
        || !ct_eq(
            doc.head_assets_canonical_sha512.as_bytes(),
            head.assets_canonical_sha512.as_bytes(),
        )
        || doc.head_wasm_sha256 != head.wasm_sha256
    {
        return Err(Error::verification(
            "log head summary fields do not describe the final entry",
        ));
    }
    report.pass(
        "Head summary",
        format!(
            "treeSize {n}, head #{} {}",
            head.sequence,
            short_hex(&head.entry_sha512)
        ),
    );
    if clock_regressions > 0 {
        report.warn(
            "recordedAt ordering",
            format!("{clock_regressions} entries carry a timestamp earlier than their predecessor"),
        );
    }
    report.info(
        "Unhashed advisory fields",
        "recordedAt and wasmSri are not inputs to entrySha512",
    );

    Ok(VerifiedLog {
        tree_size: n,
        head_sequence: head.sequence,
        head_version: head.version.clone(),
        head_entry_sha512: head.entry_sha512.clone(),
        head_assets_canonical_sha512: head.assets_canonical_sha512.clone(),
        head_wasm_sha256: head.wasm_sha256.clone(),
        genesis_recorded_at: doc.entries[0].recorded_at.clone(),
        head_recorded_at: head.recorded_at.clone(),
        key_fingerprint: key.fingerprint.clone(),
        entry_hashes,
        asset_hashes,
    })
}

/// Outcome of a successful split-witness comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessVerdict {
    /// Both views have the same head.
    Identical,
    /// The audited log extends the witness view by this many entries.
    LogExtendsWitness(usize),
}

/// Proves the audited `log` is the same history as, or an append-only
/// extension of, an independently obtained `witness` copy.
///
/// Both inputs must already be verified with [`verify_btlog`]. Fails when the
/// two views diverge at any shared sequence number (split view, history
/// rewrite) or when the audited log is shorter than the witness (rollback).
pub fn check_witness_consistency(
    log: &VerifiedLog,
    witness: &VerifiedLog,
    report: &mut Report,
) -> Result<WitnessVerdict> {
    let shared = log.tree_size.min(witness.tree_size);
    for i in 0..shared {
        if !ct_eq(
            log.entry_hashes[i].as_bytes(),
            witness.entry_hashes[i].as_bytes(),
        ) {
            return Err(Error::verification(format!(
                "SPLIT VIEW: log and witness diverge at sequence {i} (log {} vs witness {})",
                short_hex(&log.entry_hashes[i]),
                short_hex(&witness.entry_hashes[i])
            )));
        }
    }
    if log.tree_size < witness.tree_size {
        return Err(Error::verification(format!(
            "ROLLBACK: audited log ends at sequence {} but the witness has already seen sequence {}",
            log.head_sequence, witness.head_sequence
        )));
    }
    let verdict = if log.tree_size == witness.tree_size {
        report.pass(
            "Split-witness consistency",
            format!("identical heads at sequence {}", log.head_sequence),
        );
        WitnessVerdict::Identical
    } else {
        let ahead = log.tree_size - witness.tree_size;
        report.pass(
            "Split-witness consistency",
            format!(
                "witness head #{} is a strict prefix, log appends {ahead} entries",
                witness.head_sequence
            ),
        );
        WitnessVerdict::LogExtendsWitness(ahead)
    };
    Ok(verdict)
}

/// Checks that a verified manifest is the release anchored at the log head.
pub fn check_manifest_anchor(
    log: &VerifiedLog,
    manifest: &ManifestSummary,
    report: &mut Report,
) -> Result<()> {
    let target = manifest.assets_canonical_sha512.as_bytes();
    if ct_eq(log.head_assets_canonical_sha512.as_bytes(), target) {
        let wasm = manifest.wasm_sha256.clone().unwrap_or_default();
        if wasm != log.head_wasm_sha256 {
            return Err(Error::verification(
                "manifest WASM SHA-256 differs from the value anchored at the log head",
            ));
        }
        report.pass(
            "Manifest anchored at log head",
            format!("sequence {}", log.head_sequence),
        );
        return Ok(());
    }
    match log
        .asset_hashes
        .iter()
        .rposition(|h| ct_eq(h.as_bytes(), target))
    {
        Some(seq) => Err(Error::verification(format!(
            "manifest is a SUPERSEDED release: anchored at sequence {seq}, log head is {}",
            log.head_sequence
        ))),
        None => Err(Error::verification(
            "manifest is NOT anchored anywhere in the transparency log",
        )),
    }
}
