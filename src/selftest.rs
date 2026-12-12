//! Embedded self-verification suite.
//!
//! Ten stages. Odd stages prove a verifier ACCEPTS a correctly formed
//! artifact; even stages prove the same verifier REJECTS specific tampering,
//! and rejects it for the right reason. All artifacts are generated at run
//! time from fresh random keys, so a pass demonstrates that the signing and
//! verification paths agree end to end on this machine.

use std::fmt::Write as _;

use crate::btlog::{check_witness_consistency, verify_btlog, WitnessVerdict};
use crate::ledger::verify_ledger_doc;
use crate::manifest::verify_manifest;
use crate::report::Report;
use crate::sevsnp::{verify_sev_snp, POLICY_DEBUG_BIT};
use crate::tdx::verify_tdx_quote;
use crate::testkit::{
    btlog_json, build_btlog_doc, build_manifest, refresh_btlog_head, sample_releases,
    LedgerFixture, ReleaseSigner, SevSnpFixture, TdxFixture, TdxQuoteParams,
};
use crate::Error;

#[derive(Debug, Clone)]
pub struct StageResult {
    pub number: usize,
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

type Stage = std::result::Result<String, String>;

fn accept<T>(r: crate::Result<T>, case: &str) -> std::result::Result<T, String> {
    r.map_err(|e| format!("{case}: valid artifact was rejected: {e}"))
}

/// Requires a verification failure whose message contains `needle`.
fn reject<T>(r: crate::Result<T>, needle: &str, case: &str) -> std::result::Result<(), String> {
    match r {
        Ok(_) => Err(format!("{case}: tampered artifact was ACCEPTED")),
        Err(Error::Verification(m)) if m.contains(needle) => Ok(()),
        Err(e) => Err(format!("{case}: rejected for an unexpected reason: {e}")),
    }
}

fn flip_base64_char(json: &str, field: &str) -> String {
    let marker = format!("\"{field}\": \"");
    let start = json.find(&marker).expect("field present") + marker.len() + 40;
    let mut bytes = json.as_bytes().to_vec();
    bytes[start] = if bytes[start] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).expect("ASCII edit")
}

const ASSETS: [(&str, &[u8]); 3] = [
    ("/assets/app.js", b"console.log('self-test');"),
    ("/assets/runtime.wasm", b"\0asm\x01\0\0\0"),
    ("/index.html", b"<!doctype html><title>self-test</title>"),
];

fn stage_manifest_valid(signer: &ReleaseSigner) -> Stage {
    let manifest = build_manifest(signer, "9.0.0", &ASSETS);
    let s = accept(
        verify_manifest(&manifest, &signer.key, None, &mut Report::new()),
        "signed manifest",
    )?;
    Ok(format!(
        "{} assets, canonical SHA-512 and 4,627 B signature verified",
        s.asset_count
    ))
}

fn stage_manifest_tamper(signer: &ReleaseSigner) -> Stage {
    let manifest = build_manifest(signer, "9.0.0", &ASSETS);
    let v = |json: &str, key| verify_manifest(json, key, None, &mut Report::new());

    let swapped = manifest.replacen("\"bytes\": 25", "\"bytes\": 26", 1);
    reject(
        v(&swapped, &signer.key),
        "canonical asset SHA-512 mismatch",
        "asset size edit",
    )?;

    let forged = flip_base64_char(&manifest, "signatureBase64");
    reject(
        v(&forged, &signer.key),
        "signature is INVALID",
        "signature bit flip",
    )?;

    let other = ReleaseSigner::generate();
    reject(
        v(&manifest, &other.key),
        "verification key is",
        "wrong release key",
    )?;

    // A valid signature lifted from a different release must not transfer.
    let donor = build_manifest(signer, "9.0.1", &[("/index.html", b"other release")]);
    let mut m: serde_json::Value = serde_json::from_str(&manifest).expect("JSON");
    let d: serde_json::Value = serde_json::from_str(&donor).expect("JSON");
    m["postQuantumSignature"] = d["postQuantumSignature"].clone();
    reject(
        v(&m.to_string(), &signer.key),
        "does not bind the recomputed digest",
        "signature replay",
    )?;

    m["postQuantumSignature"] = serde_json::Value::Null;
    reject(
        v(&m.to_string(), &signer.key),
        "UNSIGNED",
        "stripped signature",
    )?;
    Ok("5 tamper cases rejected: asset edit, forged sig, wrong key, replay, unsigned".into())
}

fn stage_btlog_valid(signer: &ReleaseSigner) -> Stage {
    let doc = build_btlog_doc(signer, &sample_releases(6, "main"));
    let log = accept(
        verify_btlog(&btlog_json(&doc), &signer.key, &mut Report::new()),
        "signed log",
    )?;
    Ok(format!(
        "{} entries chained genesis to head, {} checkpoint signatures verified",
        log.tree_size, log.tree_size
    ))
}

fn stage_btlog_tamper(signer: &ReleaseSigner) -> Stage {
    let good = build_btlog_doc(signer, &sample_releases(6, "main"));
    let v = |doc: &crate::btlog::BtLogDoc| {
        verify_btlog(&btlog_json(doc), &signer.key, &mut Report::new())
    };

    let mut edited = good.clone();
    edited.entries[2].version = "6.6.6".into();
    reject(
        v(&edited),
        "entrySha512 does not match",
        "entry content edit",
    )?;

    let mut deleted = good.clone();
    deleted.entries.remove(3);
    refresh_btlog_head(&mut deleted);
    reject(v(&deleted), "gap, reorder or deletion", "entry deletion")?;

    // Rewrite entry 2 and recompute its hash without the signing key.
    let mut rehashed = good.clone();
    rehashed.entries[2].wasm_sha256 = "00".repeat(32);
    let e = &rehashed.entries[2];
    rehashed.entries[2].entry_sha512 = crate::btlog::compute_entry_sha512(
        e.sequence,
        &e.version,
        &e.assets_canonical_sha512,
        &e.wasm_sha256,
        &e.prev_entry_sha512,
    );
    reject(v(&rehashed), "checkpoint signature", "rehash without key")?;

    let mut unsigned = good.clone();
    unsigned.entries[5].post_quantum_signature = None;
    reject(v(&unsigned), "UNSIGNED", "stripped checkpoint")?;

    let mut stale_head = good.clone();
    stale_head.head_entry_sha512 = good.entries[4].entry_sha512.clone();
    reject(v(&stale_head), "head summary", "head pointer edit")?;
    Ok("5 tamper cases rejected: edit, deletion, rehash, unsigned, head rewrite".into())
}

fn stage_split_witness(signer: &ReleaseSigner) -> Stage {
    let releases = sample_releases(6, "main");
    let v = |r: &[crate::testkit::LogRelease]| {
        verify_btlog(
            &btlog_json(&build_btlog_doc(signer, r)),
            &signer.key,
            &mut Report::new(),
        )
    };
    let log = accept(v(&releases), "audited log")?;
    let older_witness = accept(v(&releases[..4]), "witness prefix")?;
    let same = accept(v(&releases), "identical witness")?;

    let verdict = accept(
        check_witness_consistency(&log, &older_witness, &mut Report::new()),
        "prefix witness",
    )?;
    if verdict != WitnessVerdict::LogExtendsWitness(2) {
        return Err(format!("unexpected verdict {verdict:?}"));
    }
    accept(
        check_witness_consistency(&log, &same, &mut Report::new()),
        "identical witness",
    )?;

    // Split view: same signer, same length, history diverges at sequence 3.
    let mut forked = releases.clone();
    forked[3..].clone_from_slice(&sample_releases(6, "fork")[3..]);
    let fork = accept(v(&forked), "validly signed fork")?;
    reject(
        check_witness_consistency(&log, &fork, &mut Report::new()),
        "SPLIT VIEW: log and witness diverge at sequence 3",
        "split view",
    )?;

    // Rollback: the audited log is shorter than what the witness already saw.
    reject(
        check_witness_consistency(&older_witness, &log, &mut Report::new()),
        "ROLLBACK",
        "rollback",
    )?;
    Ok("prefix and identical views accepted, signed fork and rollback detected".into())
}

fn stage_sev_valid(fx: &SevSnpFixture) -> Stage {
    let json = SevSnpFixture::public_config_json(&fx.bundle);
    let bundle = accept(
        crate::sevsnp::SevSnpBundle::from_public_config_json(&json),
        "public-config parse",
    )?;
    let s = accept(
        verify_sev_snp(&bundle, &fx.policy, &mut Report::new()),
        "valid attestation",
    )?;
    if !(s.amd_chain_verified && s.measurement_pinned && s.binary_sha512_bound) {
        return Err("summary flags incomplete".into());
    }
    Ok("ARK -> ASK -> VCEK RSA-PSS chain, P-384 report signature, policy, V2 binding".into())
}

fn stage_sev_tamper(fx: &SevSnpFixture) -> Stage {
    let v = |b: &crate::sevsnp::SevSnpBundle| verify_sev_snp(b, &fx.policy, &mut Report::new());
    let with_report = |report: Vec<u8>| {
        let mut b = fx.bundle.clone();
        b.report = report;
        b
    };

    let debug = with_report(fx.signed_report(|r| {
        r[0x08..0x10].copy_from_slice(&(0x30000u64 | POLICY_DEBUG_BIT).to_le_bytes())
    }));
    reject(v(&debug), "POLICY.DEBUG", "debug policy, validly signed")?;

    let vmpl = with_report(fx.signed_report(|r| r[0x2C] = 1));
    reject(v(&vmpl), "VMPL must be 0", "VMPL 1, validly signed")?;

    let image = with_report(fx.signed_report(|r| r[0x90] ^= 0xFF));
    reject(
        v(&image),
        "not an approved enclave image",
        "unapproved launch digest",
    )?;

    let mut mitm = fx.bundle.clone();
    mitm.mlkem1024_ek[0] ^= 0xFF;
    reject(
        v(&mitm),
        "REPORT_DATA does not bind",
        "substituted ML-KEM key",
    )?;

    let mut binary = fx.bundle.clone();
    binary.binary_sha512 = Some([0x11; 64]);
    reject(
        v(&binary),
        "REPORT_DATA does not bind",
        "modified binary hash",
    )?;

    let mut flipped = fx.bundle.clone();
    flipped.report[0x100] ^= 0x01;
    reject(
        v(&flipped),
        "hardware signature over the report is INVALID",
        "report bit flip",
    )?;

    let mut rogue_vcek = fx.bundle.clone();
    rogue_vcek.vcek_der = fx.vcek_not_issued_by_ask();
    reject(v(&rogue_vcek), "VCEK under ASK", "VCEK not issued by ASK")?;

    let mut wrong_root = fx.policy.clone();
    wrong_root.ark_sha384_hex = crate::sevsnp::ARK_MILAN_SHA384_HEX.to_string();
    reject(
        verify_sev_snp(&fx.bundle, &wrong_root, &mut Report::new()),
        "does not match the pinned AMD root",
        "unpinned root",
    )?;

    let mut no_chain = fx.bundle.clone();
    no_chain.ark_der = None;
    reject(v(&no_chain), "cannot be chained to AMD", "missing chain")?;
    Ok("9 tamper cases rejected: DEBUG, VMPL, image, key MITM, binary, sig, chain x3".into())
}

fn stage_tdx_valid(fx: &TdxFixture) -> Stage {
    let p = TdxQuoteParams::default();
    let quote = fx.build_quote(&p);
    let mut policy = fx.policy.clone();
    policy.expected_mrtd = Some(p.mrtd);
    policy.expected_report_data = Some(p.report_data);
    let s = accept(
        verify_tdx_quote(&quote, &policy, &mut Report::new()),
        "valid quote via PCK chain",
    )?;
    if !s.pck_chain_verified {
        return Err("PCK chain flag not set".into());
    }
    let mut direct = policy.clone();
    direct.pck_pubkey = Some(fx.pck_pubkey());
    accept(
        verify_tdx_quote(&quote, &direct, &mut Report::new()),
        "valid quote via supplied PCK key",
    )?;
    Ok(format!(
        "{} B v4 quote: PCK chain, QE report, key binding, quote signature, MRTD",
        quote.len()
    ))
}

fn stage_tdx_tamper(fx: &TdxFixture) -> Stage {
    let base = TdxQuoteParams::default();
    let v =
        |q: &[u8], policy: &crate::tdx::TdxPolicy| verify_tdx_quote(q, policy, &mut Report::new());

    let mut debug = base.clone();
    debug.td_attributes[0] |= 0x01;
    reject(
        v(&fx.build_quote(&debug), &fx.policy),
        "TDATTRIBUTES.DEBUG",
        "debug TD, validly signed",
    )?;

    let mut pinned = fx.policy.clone();
    pinned.expected_mrtd = Some([0x99; 48]);
    reject(
        v(&fx.build_quote(&base), &pinned),
        "MRTD",
        "unexpected MRTD",
    )?;

    let mut unbound = base.clone();
    unbound.break_qe_binding = true;
    reject(
        v(&fx.build_quote(&unbound), &fx.policy),
        "does not bind the attestation key",
        "QE binding broken",
    )?;

    let mut flipped = fx.build_quote(&base);
    flipped[48 + 200] ^= 0x01;
    reject(
        v(&flipped, &fx.policy),
        "quote under attestation key",
        "TD body bit flip",
    )?;

    let mut qe_flip = fx.build_quote(&base);
    let qe_report_at = 632 + 4 + 64 + 64 + 6;
    qe_flip[qe_report_at + 10] ^= 0x01;
    reject(
        v(&qe_flip, &fx.policy),
        "QE report under PCK key",
        "QE report bit flip",
    )?;

    let intel = crate::tdx::TdxPolicy::default();
    reject(
        v(&fx.build_quote(&base), &intel),
        "not the pinned Intel SGX Root CA",
        "chain to an unpinned root",
    )?;

    let mut wrong_pck = fx.policy.clone();
    wrong_pck.pck_pubkey = Some(TdxFixture::generate().pck_pubkey());
    reject(
        v(&fx.build_quote(&base), &wrong_pck),
        "QE report under PCK key",
        "wrong PCK key",
    )?;
    Ok("7 tamper cases rejected: DEBUG, MRTD, QE binding, body, QE report, root, PCK".into())
}

fn stage_ledger_valid(fx: &LedgerFixture) -> Stage {
    let ledger = fx.four_eyes_ledger();
    let s = accept(
        verify_ledger_doc(&ledger, 2, &mut Report::new()),
        "2-of-N ledger",
    )?;
    if s.four_eyes_entries != 2 || s.pohi_receipts_verified != 2 || s.distinct_signers != 2 {
        return Err(format!("unexpected summary {s:?}"));
    }
    let solo = fx.ledger(vec![fx.decision(
        &fx.commander,
        None,
        "Solo decision",
        false,
    )]);
    accept(
        verify_ledger_doc(&solo, 1, &mut Report::new()),
        "1-of-N ledger",
    )?;
    Ok("2-of-N Four-Eyes chain with FIDO2 PoHI receipts, and 1-of-N chain, verified".into())
}

fn stage_ledger_tamper(fx: &LedgerFixture) -> Stage {
    let good = fx.four_eyes_ledger();
    let v = |l: &crate::ledger::ExportedDecisionLedger, min| {
        verify_ledger_doc(l, min, &mut Report::new())
    };

    let mut edited = good.clone();
    edited.entries[1].decision_text = "Do not notify the regulator".into();
    reject(
        v(&edited, 1),
        "entry hash does not match",
        "decision text edit",
    )?;

    let mut reordered = good.clone();
    reordered.entries.swap(0, 1);
    reject(v(&reordered, 1), "gap, reorder or deletion", "reorder")?;

    // Author re-signs an altered decision: the co-signature must stop binding.
    let mut resealed = good.clone();
    resealed.entries[1].decision_text = "Quietly close the incident".into();
    fx.reseal_decision(&fx.commander, &mut resealed.entries[1]);
    reject(
        v(&resealed, 1),
        "co-sign hash does not bind",
        "author rewrites after co-sign",
    )?;

    let mut self_cosign = good.clone();
    let own = fx.cosign(&fx.commander, &self_cosign.entries[1], false);
    self_cosign.entries[1].cosignatures = vec![own];
    reject(
        v(&self_cosign, 1),
        "cannot co-sign their own decision",
        "self co-sign",
    )?;

    let mut duplicate = good.clone();
    let again = duplicate.entries[1].cosignatures[0].clone();
    duplicate.entries[1].cosignatures.push(again);
    reject(
        v(&duplicate, 1),
        "duplicate co-signer",
        "duplicate co-signer",
    )?;

    let mut spoofed = good.clone();
    spoofed.entries[0].cosignatures[0].cosigner_id = "op-spoofed".into();
    reject(
        v(&spoofed, 1),
        "co-sign hash does not bind",
        "co-signer identity swap",
    )?;

    let mut stripped = good.clone();
    stripped.entries[1].cosignatures.clear();
    reject(
        v(&stripped, 2),
        "policy requires 2",
        "co-signature stripped under 2-of-N",
    )?;

    // A genuine receipt for one action must not be accepted on another.
    let mut transplanted = good.clone();
    transplanted.entries[1].pohi_receipt = good.entries[0].pohi_receipt.clone();
    reject(
        v(&transplanted, 1),
        "payload SHA-512 does not match",
        "receipt transplant",
    )?;
    Ok(
        "8 tamper cases rejected: edit, reorder, rewrite, self/dup/spoof co-sign, strip, PoHI"
            .into(),
    )
}

/// Runs all ten stages. Never panics on a failed stage; a failure is reported.
pub fn run() -> Vec<StageResult> {
    let signer = ReleaseSigner::generate();
    let sev = SevSnpFixture::generate();
    let tdx = TdxFixture::generate();
    let ledger = LedgerFixture::generate();

    let stages: Vec<(&'static str, Stage)> = vec![
        (
            "ML-DSA-87 release manifest: accept valid",
            stage_manifest_valid(&signer),
        ),
        (
            "ML-DSA-87 release manifest: reject tampered",
            stage_manifest_tamper(&signer),
        ),
        (
            "BTLOG SHA-512 chain + checkpoints: accept valid",
            stage_btlog_valid(&signer),
        ),
        (
            "BTLOG SHA-512 chain + checkpoints: reject tampered",
            stage_btlog_tamper(&signer),
        ),
        (
            "BTLOG split-witness: fork and rollback detection",
            stage_split_witness(&signer),
        ),
        (
            "AMD SEV-SNP attestation: accept valid",
            stage_sev_valid(&sev),
        ),
        (
            "AMD SEV-SNP attestation: reject tampered",
            stage_sev_tamper(&sev),
        ),
        ("Intel TDX v4 quote: accept valid", stage_tdx_valid(&tdx)),
        (
            "Intel TDX v4 quote: reject tampered",
            stage_tdx_tamper(&tdx),
        ),
        (
            "Four-Eyes decision ledger: accept valid, reject tampered",
            {
                stage_ledger_valid(&ledger)
                    .and_then(|ok| stage_ledger_tamper(&ledger).map(|t| format!("{ok}; {t}")))
            },
        ),
    ];
    stages
        .into_iter()
        .enumerate()
        .map(|(i, (name, outcome))| StageResult {
            number: i + 1,
            name,
            passed: outcome.is_ok(),
            detail: outcome.unwrap_or_else(|e| e),
        })
        .collect()
}

/// Renders the stage table.
pub fn render(results: &[StageResult]) -> String {
    let width = results.iter().map(|r| r.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {:<3} {:<6} {:<width$}  DETAIL",
        "#",
        "RESULT",
        "STAGE",
        width = width
    );
    let _ = writeln!(out, "  {}", "-".repeat(width + 20));
    for r in results {
        let _ = writeln!(
            out,
            "  {:<3} {:<6} {:<width$}  {}",
            format!("{:02}", r.number),
            if r.passed { "[PASS]" } else { "[FAIL]" },
            r.name,
            r.detail,
            width = width
        );
    }
    out
}
