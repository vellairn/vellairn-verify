//! End-to-end tests of the compiled binary: output and exit codes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use vellairn_verify::testkit::{
    btlog_json, build_btlog_doc, build_manifest, ledger_json, sample_releases, LedgerFixture,
    ReleaseSigner, TdxFixture, TdxQuoteParams,
};

const BIN: &str = env!("CARGO_BIN_EXE_vellairn-verify");

fn vector(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn run(args: &[&str]) -> (i32, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(BIN).args(args).output().expect("spawn");
    (
        status.code().expect("exit code"),
        format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        ),
    )
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("vellairn-verify-cli-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn file(&self, name: &str, data: &[u8]) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn self_test_exits_zero_with_ten_pass_rows() {
    let (code, out) = run(&["self-test"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.matches("[PASS]").count(), 10, "{out}");
    assert!(out.contains("RESULT: PASS (10 of 10 stages)"));
    assert!(!out.contains("[FAIL]"));
}

#[test]
fn production_vectors_pass_with_default_trust_anchors() {
    let (code, out) = run(&["manifest", &vector("RELEASE_MANIFEST.json")]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("pinned production key 0106d4dd3a2f53bd57bae60ab43dc9de"));

    let log = vector("vellairn-transparency-log.json");
    let (code, out) = run(&[
        "btlog",
        &log,
        "--witness",
        &log,
        "--manifest",
        &vector("RELEASE_MANIFEST.json"),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("28 of 28 valid"));
    assert!(out.contains("identical heads at sequence 27"));
    assert!(out.contains("Manifest anchored at log head"));

    let (code, out) = run(&["sev-snp", &vector("public-config.json")]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("RESULT: PASS (8 checks passed, 0 warnings)"),
        "{out}"
    );
}

#[test]
fn unpinned_release_key_is_refused_unless_explicitly_allowed() {
    let tmp = Scratch::new("unpinned");
    let signer = ReleaseSigner::generate();
    let manifest = tmp.file(
        "RELEASE_MANIFEST.json",
        build_manifest(&signer, "1.0.0", &[("/index.html", b"hi")]).as_bytes(),
    );
    let pubkey = tmp.file("pubkey.json", signer.pubkey_json().as_bytes());

    // A manifest signed by some other key fails under the pinned key.
    let (code, out) = run(&["manifest", &manifest]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("[FAIL]") && out.contains("RESULT: FAIL"));

    // Handing over the attacker's own key file does not help by default.
    let (code, out) = run(&["manifest", &manifest, "--pubkey", &pubkey]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("not the pinned production release key"));

    let (code, out) = run(&[
        "manifest",
        &manifest,
        "--pubkey",
        &pubkey,
        "--allow-unpinned-pubkey",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("[WARN]") && out.contains("1 warnings"));
}

#[test]
fn split_view_and_rollback_fail_with_exit_code_one() {
    let tmp = Scratch::new("witness");
    let signer = ReleaseSigner::generate();
    let pubkey = tmp.file("pubkey.json", signer.pubkey_json().as_bytes());
    let main = sample_releases(5, "main");
    let mut forked = main.clone();
    forked[2..].clone_from_slice(&sample_releases(5, "fork")[2..]);
    let log = tmp.file(
        "log.json",
        btlog_json(&build_btlog_doc(&signer, &main)).as_bytes(),
    );
    let short = tmp.file(
        "short.json",
        btlog_json(&build_btlog_doc(&signer, &main[..3])).as_bytes(),
    );
    let fork = tmp.file(
        "fork.json",
        btlog_json(&build_btlog_doc(&signer, &forked)).as_bytes(),
    );
    let base = ["--pubkey", pubkey.as_str(), "--allow-unpinned-pubkey"];

    let (code, out) = run(&[&["btlog", &log, "--witness", &short], &base[..]].concat());
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("log appends 2 entries"));

    let (code, out) = run(&[&["btlog", &log, "--witness", &fork], &base[..]].concat());
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("SPLIT VIEW: log and witness diverge at sequence 2"));

    let (code, out) = run(&[&["btlog", &short, "--witness", &log], &base[..]].concat());
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ROLLBACK"));
}

#[test]
fn tdx_and_ledger_commands_report_pass_and_fail() {
    let tmp = Scratch::new("tdx-ledger");
    let tdx = TdxFixture::generate();
    let params = TdxQuoteParams::default();
    let quote = tmp.file("quote.bin", &tdx.build_quote(&params));
    let pck = hex::encode(tdx.pck_pubkey());
    let mrtd = hex::encode(params.mrtd);

    let (code, out) = run(&[
        "tdx",
        &quote,
        "--pck-pubkey-hex",
        &pck,
        "--expected-mrtd-hex",
        &mrtd,
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("TDATTRIBUTES.DEBUG == 0"));

    // Without a supplied key the synthetic chain does not reach Intel's root.
    let (code, out) = run(&["tdx", &quote]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("not the pinned Intel SGX Root CA"));

    let (code, out) = run(&[
        "tdx",
        &quote,
        "--pck-pubkey-hex",
        &pck,
        "--expected-mrtd-hex",
        &"00".repeat(48),
    ]);
    assert_eq!(code, 1, "{out}");

    let fx = LedgerFixture::generate();
    let ledger = fx.four_eyes_ledger();
    let good = tmp.file("good.vellairn-ledger.json", ledger_json(&ledger).as_bytes());
    let (code, out) = run(&["ledger", &good, "--min-signatures", "2"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("2 of 2 entries are 2-of-N or better"));

    let mut tampered = ledger.clone();
    tampered.entries[0].decision_text.push_str(" (amended)");
    let bad = tmp.file(
        "bad.vellairn-ledger.json",
        ledger_json(&tampered).as_bytes(),
    );
    let (code, out) = run(&["ledger", &bad]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ledger entry 0: entry hash does not match"));
}

#[test]
fn usage_and_input_errors_exit_with_code_two() {
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["frobnicate"]).0, 2);
    assert_eq!(run(&["manifest"]).0, 2);
    assert_eq!(run(&["manifest", "/nonexistent/file.json"]).0, 2);
    assert_eq!(run(&["manifest", "a", "--bogus"]).0, 2);
    assert_eq!(run(&["btlog", "a", "--witness"]).0, 2);
    assert_eq!(run(&["self-test", "extra"]).0, 2);
    assert_eq!(run(&["ledger", "a", "--min-signatures", "0"]).0, 2);
    let (code, out) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("vellairn-verify "));
    assert_eq!(run(&["--help"]).0, 0);
}
