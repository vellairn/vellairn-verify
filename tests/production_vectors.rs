//! Regression tests against snapshots of real, public production artifacts
//! (`tests/vectors/`), verified under the compiled-in trust anchors.

use vellairn_verify::btlog::{
    check_manifest_anchor, check_witness_consistency, verify_btlog, BtLogDoc,
};
use vellairn_verify::manifest::verify_manifest;
use vellairn_verify::mldsa::ReleaseKey;
use vellairn_verify::report::Report;
use vellairn_verify::sevsnp::{verify_sev_snp, SevSnpBundle, SevSnpPolicy};
use vellairn_verify::Error;

const MANIFEST: &str = include_str!("vectors/RELEASE_MANIFEST.json");
const BTLOG: &str = include_str!("vectors/vellairn-transparency-log.json");
const PUBLIC_CONFIG: &str = include_str!("vectors/public-config.json");

fn is_verification_failure<T>(r: vellairn_verify::Result<T>, needle: &str) -> bool {
    matches!(r, Err(Error::Verification(m)) if m.contains(needle))
}

#[test]
fn production_manifest_verifies_under_pinned_key() {
    let key = ReleaseKey::pinned();
    let s = verify_manifest(MANIFEST, &key, None, &mut Report::new()).unwrap();
    assert_eq!(s.suite, "VELLAIRN-VCNSA2");
    assert_eq!(s.asset_count, 39);
    assert_eq!(s.key_fingerprint, "0106d4dd3a2f53bd57bae60ab43dc9de");
}

#[test]
fn production_manifest_rejects_any_asset_hash_edit() {
    let key = ReleaseKey::pinned();
    let wasm = "09cdd2648dcad8a6f8a7119920f5c969e34920a50d16ba48c3c67864ccebe3af";
    assert!(MANIFEST.contains(wasm));
    let tampered = MANIFEST.replace(wasm, &"0".repeat(64));
    assert!(is_verification_failure(
        verify_manifest(&tampered, &key, None, &mut Report::new()),
        "canonical asset SHA-512 mismatch"
    ));
}

#[test]
fn production_btlog_verifies_and_anchors_the_manifest() {
    let key = ReleaseKey::pinned();
    let log = verify_btlog(BTLOG, &key, &mut Report::new()).unwrap();
    assert_eq!(log.tree_size, 28);
    assert_eq!(log.head_sequence, 27);
    let manifest = verify_manifest(MANIFEST, &key, None, &mut Report::new()).unwrap();
    check_manifest_anchor(&log, &manifest, &mut Report::new()).unwrap();
}

#[test]
fn production_btlog_truncated_copy_is_a_rollback_against_the_full_witness() {
    let key = ReleaseKey::pinned();
    let full = verify_btlog(BTLOG, &key, &mut Report::new()).unwrap();

    let mut doc: BtLogDoc = serde_json::from_str(BTLOG).unwrap();
    doc.entries.truncate(20);
    vellairn_verify::testkit::refresh_btlog_head(&mut doc);
    let truncated = verify_btlog(
        &vellairn_verify::testkit::btlog_json(&doc),
        &key,
        &mut Report::new(),
    )
    .unwrap();

    // Full log extends the older view: fine.
    check_witness_consistency(&full, &truncated, &mut Report::new()).unwrap();
    // Being served the older view after the witness saw the newer one: rollback.
    assert!(is_verification_failure(
        check_witness_consistency(&truncated, &full, &mut Report::new()),
        "ROLLBACK"
    ));
    // A superseded manifest is called out, not silently accepted.
    let manifest = verify_manifest(MANIFEST, &key, None, &mut Report::new()).unwrap();
    assert!(is_verification_failure(
        check_manifest_anchor(&truncated, &manifest, &mut Report::new()),
        "NOT anchored"
    ));
}

#[test]
fn production_btlog_rejects_edits_to_any_entry() {
    let key = ReleaseKey::pinned();
    let mut doc: BtLogDoc = serde_json::from_str(BTLOG).unwrap();
    doc.entries[9].wasm_sha256 = "0".repeat(64);
    assert!(is_verification_failure(
        verify_btlog(
            &vellairn_verify::testkit::btlog_json(&doc),
            &key,
            &mut Report::new()
        ),
        "log entry 9"
    ));
}

#[test]
fn production_sev_snp_evidence_verifies_under_production_policy() {
    let bundle = SevSnpBundle::from_public_config_json(PUBLIC_CONFIG).unwrap();
    let s = verify_sev_snp(&bundle, &SevSnpPolicy::default(), &mut Report::new()).unwrap();
    assert!(s.amd_chain_verified);
    assert!(s.measurement_pinned);
    assert!(s.binary_sha512_bound);
    assert_eq!(s.vmpl, 0);
    assert_eq!(
        s.measurement_hex,
        vellairn_verify::sevsnp::PROD_SEV_SNP_LAUNCH_DIGEST_HEX
    );
}

#[test]
fn production_sev_snp_evidence_rejects_substituted_keys_and_certificates() {
    let good = SevSnpBundle::from_public_config_json(PUBLIC_CONFIG).unwrap();
    let policy = SevSnpPolicy::default();

    let mut mitm = good.clone();
    mitm.x25519_pk[0] ^= 1;
    assert!(is_verification_failure(
        verify_sev_snp(&mitm, &policy, &mut Report::new()),
        "REPORT_DATA does not bind"
    ));

    let mut flipped = good.clone();
    flipped.report[0x60] ^= 1;
    assert!(is_verification_failure(
        verify_sev_snp(&flipped, &policy, &mut Report::new()),
        "hardware signature over the report is INVALID"
    ));

    // One flipped bit inside the ASK certificate breaks the ARK signature on it.
    let mut bad_ask = good.clone();
    let ask = bad_ask.ask_der.as_mut().unwrap();
    let mid = ask.len() / 2;
    ask[mid] ^= 1;
    assert!(verify_sev_snp(&bad_ask, &policy, &mut Report::new()).is_err());

    let mut bad_ark = good.clone();
    let ark = bad_ark.ark_der.as_mut().unwrap();
    let last = ark.len() - 1;
    ark[last] ^= 1;
    assert!(is_verification_failure(
        verify_sev_snp(&bad_ark, &policy, &mut Report::new()),
        "does not match the pinned AMD root"
    ));

    let mut other_image = policy.clone();
    other_image.allowed_measurements = vec![[0x42; 48]];
    assert!(is_verification_failure(
        verify_sev_snp(&good, &other_image, &mut Report::new()),
        "not an approved enclave image"
    ));
}
