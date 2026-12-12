//! Positive and negative tests over synthetic artifacts built with the
//! ephemeral fixture kit.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use vellairn_verify::ledger::{verify_ledger, verify_ledger_doc};
use vellairn_verify::manifest::verify_manifest;
use vellairn_verify::pohi::verify_pohi_receipt;
use vellairn_verify::report::{Report, Status};
use vellairn_verify::selftest;
use vellairn_verify::sevsnp::{report_data_v1, verify_sev_snp, SevSnpBundle};
use vellairn_verify::tdx::{verify_tdx_quote, TdxPolicy};
use vellairn_verify::testkit::{
    build_manifest, ledger_json, LedgerFixture, ReleaseSigner, SevSnpFixture, TdxFixture,
    TdxQuoteParams,
};
use vellairn_verify::Error;

fn rejected<T: std::fmt::Debug>(r: vellairn_verify::Result<T>, needle: &str) {
    match r {
        Err(Error::Verification(m)) if m.contains(needle) => {}
        other => panic!("expected verification failure containing {needle:?}, got {other:?}"),
    }
}

fn signer() -> &'static ReleaseSigner {
    static S: OnceLock<ReleaseSigner> = OnceLock::new();
    S.get_or_init(ReleaseSigner::generate)
}

fn sev() -> &'static SevSnpFixture {
    static S: OnceLock<SevSnpFixture> = OnceLock::new();
    S.get_or_init(SevSnpFixture::generate)
}

fn ledger_fx() -> &'static LedgerFixture {
    static S: OnceLock<LedgerFixture> = OnceLock::new();
    S.get_or_init(LedgerFixture::generate)
}

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vellairn-verify-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn embedded_self_test_passes_all_ten_stages() {
    let results = selftest::run();
    assert_eq!(results.len(), 10);
    for r in &results {
        assert!(r.passed, "stage {} failed: {}", r.number, r.detail);
    }
    assert!(selftest::render(&results).contains("[PASS]"));
}

const APP: &[u8] = b"console.log(1);";
const PAGE: &[u8] = b"<!doctype html>";

#[test]
fn manifest_dist_dir_rehash_catches_modified_missing_and_injected_files() {
    let s = signer();
    let manifest = build_manifest(
        s,
        "1.2.3",
        &[("/assets/app.js", APP), ("/index.html", PAGE)],
    );

    let dist = Scratch::new();
    dist.write("assets/app.js", APP);
    dist.write("index.html", PAGE);
    dist.write("RELEASE_MANIFEST.json", manifest.as_bytes());
    dist.write(".well-known/vellairn-transparency-log.json", b"{}");
    let mut report = Report::new();
    let ok = verify_manifest(&manifest, &s.key, Some(&dist.0), &mut report).unwrap();
    assert_eq!(ok.dist_files_verified, Some(2));
    assert_eq!(report.count(Status::Fail), 0);

    // Same length, different content: only the hashes can catch it.
    dist.write("assets/app.js", b"console.log(2);");
    rejected(
        verify_manifest(&manifest, &s.key, Some(&dist.0), &mut Report::new()),
        "SHA-256 on disk",
    );
    dist.write("assets/app.js", b"console.log(1);//");
    rejected(
        verify_manifest(&manifest, &s.key, Some(&dist.0), &mut Report::new()),
        "size",
    );
    dist.write("assets/app.js", APP);

    dist.write("assets/backdoor.js", b"fetch('//evil')");
    rejected(
        verify_manifest(&manifest, &s.key, Some(&dist.0), &mut Report::new()),
        "not covered by the signed manifest",
    );
    fs::remove_file(dist.0.join("assets/backdoor.js")).unwrap();

    fs::remove_file(dist.0.join("index.html")).unwrap();
    rejected(
        verify_manifest(&manifest, &s.key, Some(&dist.0), &mut Report::new()),
        "missing on disk",
    );
}

#[test]
fn manifest_asset_paths_cannot_escape_the_dist_dir() {
    let s = signer();
    let dist = Scratch::new();
    for path in [
        "/../outside.txt",
        "relative.txt",
        "/a/../../b",
        "//etc/passwd",
    ] {
        let manifest = build_manifest(s, "1.0.0", &[(path, b"x")]);
        rejected(
            verify_manifest(&manifest, &s.key, Some(&dist.0), &mut Report::new()),
            "asset path",
        );
    }
}

#[test]
fn manifest_reordering_assets_breaks_the_canonical_digest() {
    let s = signer();
    let manifest = build_manifest(s, "1.0.0", &[("/a.js", APP), ("/b.html", PAGE)]);
    let mut doc: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    let assets = doc["assets"].as_object().unwrap().clone();
    let mut reversed = serde_json::Map::new();
    for (k, v) in assets.iter().rev() {
        reversed.insert(k.clone(), v.clone());
    }
    doc["assets"] = serde_json::Value::Object(reversed);
    rejected(
        verify_manifest(&doc.to_string(), &s.key, None, &mut Report::new()),
        "canonical asset SHA-512 mismatch",
    );
}

#[test]
fn manifest_wasm_runtime_must_match_its_signed_asset_entry() {
    let s = signer();
    let manifest = build_manifest(s, "1.0.0", &[("/rt.wasm", b"\0asm"), ("/index.html", PAGE)]);
    verify_manifest(&manifest, &s.key, None, &mut Report::new()).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    doc["wasmRuntime"]["sha256"] = serde_json::Value::String("ab".repeat(32));
    rejected(
        verify_manifest(&doc.to_string(), &s.key, None, &mut Report::new()),
        "wasmRuntime",
    );
}

#[test]
fn malformed_inputs_are_input_errors_not_verification_results() {
    let s = signer();
    assert!(matches!(
        verify_manifest("not json", &s.key, None, &mut Report::new()),
        Err(Error::Input(_))
    ));
    assert!(matches!(
        SevSnpBundle::from_public_config_json("[]"),
        Err(Error::Input(_))
    ));
    assert!(matches!(
        verify_tdx_quote(&[0u8; 10], &TdxPolicy::default(), &mut Report::new()),
        Err(Error::Input(_))
    ));
    assert!(matches!(
        verify_ledger("{}", 1, &mut Report::new()),
        Err(Error::Input(_))
    ));
}

#[test]
fn sev_snp_flat_public_config_spelling_is_accepted() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let fx = sev();
    let b = &fx.bundle;
    let flat = serde_json::json!({
        "sevSnpReportB64": STANDARD.encode(&b.report),
        "sevSnpVcekDerB64": STANDARD.encode(&b.vcek_der),
        "sevSnpAskDerB64": STANDARD.encode(b.ask_der.as_ref().unwrap()),
        "sevSnpArkDerB64": STANDARD.encode(b.ark_der.as_ref().unwrap()),
        "hop2X25519PubHex": hex::encode(b.x25519_pk),
        "hop2MlKem1024EkB64": STANDARD.encode(&b.mlkem1024_ek),
        "hop2BinarySha512Hex": hex::encode(b.binary_sha512.unwrap()),
    })
    .to_string();
    let parsed = SevSnpBundle::from_public_config_json(&flat).unwrap();
    verify_sev_snp(&parsed, &fx.policy, &mut Report::new()).unwrap();
}

#[test]
fn sev_snp_missing_attestation_is_a_verification_failure() {
    let json = r#"{"hop2PublicKeyHex":"00","hop2Mlkem1024EkB64":"AA==","sevSnpAttestation":null}"#;
    rejected(
        SevSnpBundle::from_public_config_json(json),
        "NO SEV-SNP attestation report",
    );
}

#[test]
fn sev_snp_chain_and_binding_policies_are_strict_by_default() {
    let fx = sev();

    // Without the chain: refused by default, downgraded to a warning on request.
    let mut unchained = fx.bundle.clone();
    unchained.ark_der = None;
    unchained.ask_der = None;
    rejected(
        verify_sev_snp(&unchained, &fx.policy, &mut Report::new()),
        "cannot be chained to AMD",
    );
    let mut lenient = fx.policy.clone();
    lenient.require_amd_chain = false;
    let mut report = Report::new();
    let s = verify_sev_snp(&unchained, &lenient, &mut report).unwrap();
    assert!(!s.amd_chain_verified);
    assert_eq!(report.count(Status::Warn), 1);

    // V1 binding (no binary hash): refused by default, allowed on request.
    let mut v1 = fx.bundle.clone();
    v1.binary_sha512 = None;
    v1.report = fx.signed_report(|r| {
        r[0x50..0x90].copy_from_slice(&report_data_v1(
            &fx.bundle.x25519_pk,
            &fx.bundle.mlkem1024_ek,
        ))
    });
    rejected(
        verify_sev_snp(&v1, &fx.policy, &mut Report::new()),
        "V2 REPORT_DATA binding cannot be checked",
    );
    let mut allow_v1 = fx.policy.clone();
    allow_v1.allow_v1_report_data = true;
    assert!(
        !verify_sev_snp(&v1, &allow_v1, &mut Report::new())
            .unwrap()
            .binary_sha512_bound
    );
}

#[test]
fn sev_snp_report_structure_is_enforced() {
    let fx = sev();
    let with = |report: Vec<u8>| {
        let mut b = fx.bundle.clone();
        b.report = report;
        b
    };
    let mut short = fx.bundle.report.clone();
    short.pop();
    rejected(
        verify_sev_snp(&with(short), &fx.policy, &mut Report::new()),
        "1184 bytes",
    );

    let algo = fx.signed_report(|r| r[0x34] = 2);
    rejected(
        verify_sev_snp(&with(algo), &fx.policy, &mut Report::new()),
        "signature algorithm",
    );

    let mut padding = fx.bundle.report.clone();
    padding[0x2D5] = 1;
    rejected(
        verify_sev_snp(&with(padding), &fx.policy, &mut Report::new()),
        "non-zero padding",
    );

    let mut bad_ek = fx.bundle.clone();
    bad_ek.mlkem1024_ek.pop();
    rejected(
        verify_sev_snp(&bad_ek, &fx.policy, &mut Report::new()),
        "1568 bytes",
    );
}

#[test]
fn tdx_quote_structure_is_enforced() {
    let fx = TdxFixture::generate();
    let good = fx.build_quote(&TdxQuoteParams::default());
    verify_tdx_quote(&good, &fx.policy, &mut Report::new()).unwrap();

    let mut v5 = good.clone();
    v5[0] = 5;
    rejected(
        verify_tdx_quote(&v5, &fx.policy, &mut Report::new()),
        "quote version 5",
    );

    let mut sgx = good.clone();
    sgx[4] = 0;
    rejected(
        verify_tdx_quote(&sgx, &fx.policy, &mut Report::new()),
        "not TDX",
    );

    let mut vendor = good.clone();
    vendor[12] ^= 1;
    rejected(
        verify_tdx_quote(&vendor, &fx.policy, &mut Report::new()),
        "vendor ID",
    );

    // Every truncation point must fail cleanly, never panic.
    for cut in [0, 47, 600, 635, 700, 1100, good.len() - 1] {
        assert!(verify_tdx_quote(&good[..cut], &fx.policy, &mut Report::new()).is_err());
    }

    // Declared signature length pointing past the end of the buffer.
    let mut overlong = good.clone();
    overlong[632..636].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(verify_tdx_quote(&overlong, &fx.policy, &mut Report::new()).is_err());

    let mut report_data = fx.policy.clone();
    report_data.expected_report_data = Some([0; 64]);
    rejected(
        verify_tdx_quote(&good, &report_data, &mut Report::new()),
        "REPORTDATA",
    );
}

#[test]
fn tdx_unpinned_mrtd_is_reported_as_a_warning() {
    let fx = TdxFixture::generate();
    let quote = fx.build_quote(&TdxQuoteParams::default());
    let mut report = Report::new();
    let s = verify_tdx_quote(&quote, &fx.policy, &mut report).unwrap();
    assert_eq!(s.mrtd_hex, "4d".repeat(48));
    assert_eq!(report.count(Status::Warn), 1);
}

#[test]
fn ledger_json_round_trip_and_threshold_policy() {
    let fx = ledger_fx();
    let json = ledger_json(&fx.four_eyes_ledger());
    let s = verify_ledger(&json, 2, &mut Report::new()).unwrap();
    assert_eq!(s.entry_count, 2);
    assert_eq!(s.min_signatures_per_entry, 2);
    rejected(
        verify_ledger(&json, 3, &mut Report::new()),
        "policy requires 3",
    );

    let unsupported = json.replacen("VELLAIRN-VCNSA2", "OTHER-SUITE", 1);
    rejected(
        verify_ledger(&unsupported, 1, &mut Report::new()),
        "unsupported ledger suite",
    );
}

#[test]
fn ledger_cross_room_replay_is_rejected() {
    let fx = ledger_fx();
    let mut ledger = fx.four_eyes_ledger();
    ledger.room_id_hex = "ffeeddccbbaa99887766554433221100".into();
    rejected(
        verify_ledger_doc(&ledger, 1, &mut Report::new()),
        "entry hash does not match",
    );
}

#[test]
fn ledger_forged_author_signature_is_rejected() {
    let fx = ledger_fx();
    let mut ledger = fx.four_eyes_ledger();
    // Claim the counsel key authored the commander's decision.
    ledger.entries[1].signer_mldsa87_vk_b64 = fx.counsel.vk_b64.clone();
    rejected(
        verify_ledger_doc(&ledger, 1, &mut Report::new()),
        "author signature",
    );
}

#[test]
fn pohi_receipt_policy_and_binding_are_enforced() {
    let fx = ledger_fx();
    let payload = b"Isolate the domain controllers|SOC Lead";
    let good = fx.pohi_receipt(&fx.commander, "DECISION", payload, 1_800_000_000_000);
    let s = verify_pohi_receipt(&good, Some(payload)).unwrap();
    assert!(s.user_present && s.user_verified);
    assert_eq!(s.fido2_algorithm, "ES256");
    assert_eq!(s.sign_count, 7);

    rejected(
        verify_pohi_receipt(&good, Some(b"other action")),
        "payload SHA-512",
    );

    // Each of these is re-sealed with a valid ML-DSA-87 co-signature, so the
    // rejection comes from the FIDO2 and policy layers themselves.
    let mut automated = good.clone();
    automated.webdriver_clean = false;
    fx.reseal_receipt(&fx.commander, &mut automated);
    rejected(verify_pohi_receipt(&automated, None), "anti-automation");

    let mut synthetic = good.clone();
    synthetic.aaguid_uuid = "01020304-0506-0708-0102-030405060708".into();
    fx.reseal_receipt(&fx.commander, &mut synthetic);
    rejected(
        verify_pohi_receipt(&synthetic, None),
        "synthetic virtual authenticator",
    );

    let mut retimed = good.clone();
    retimed.timestamp_ms += 1;
    fx.reseal_receipt(&fx.commander, &mut retimed);
    rejected(verify_pohi_receipt(&retimed, None), "expectedChallengeB64");

    let mut unsealed = good.clone();
    unsealed.action_summary = "edited label".into();
    verify_pohi_receipt(&unsealed, None).expect("action_summary is a label outside the hash");
    unsealed.context_id.push('x');
    assert!(verify_pohi_receipt(&unsealed, None).is_err());

    let mut wrong_suite = good.clone();
    wrong_suite.suite = "VELLAIRN-POHI-V0".into();
    rejected(verify_pohi_receipt(&wrong_suite, None), "unsupported suite");
}
