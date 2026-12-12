//! `vellairn-verify` command line interface.
//!
//! Created by Matthew Moser, Founder & Principal Systems Architect,
//! Vellairn Systems (<https://vellairn.com>).
//!
//! Exit codes: 0 every check passed, 1 a verification check failed,
//! 2 usage error or unreadable input.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use vellairn_verify::btlog::{check_manifest_anchor, check_witness_consistency, verify_btlog};
use vellairn_verify::der::certificate_from_file_bytes;
use vellairn_verify::ledger::verify_ledger;
use vellairn_verify::manifest::verify_manifest;
use vellairn_verify::mldsa::ReleaseKey;
use vellairn_verify::report::{Report, Status};
use vellairn_verify::sevsnp::{parse_measurement_list, verify_sev_snp, SevSnpBundle, SevSnpPolicy};
use vellairn_verify::tdx::{normalize_p256_pubkey, verify_tdx_quote, TdxPolicy};
use vellairn_verify::util::decode_hex_exact;
use vellairn_verify::{selftest, Error, Result};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
vellairn-verify: zero-trust auditor for Vellairn Systems public artifacts

USAGE:
  vellairn-verify manifest <RELEASE_MANIFEST.json>
        [--pubkey <vellairn-pubkey.json>] [--allow-unpinned-pubkey]
        [--dist-dir <dir>] [--btlog <vellairn-transparency-log.json>]

  vellairn-verify btlog <vellairn-transparency-log.json>
        [--witness <witness-transparency-log.json>]
        [--manifest <RELEASE_MANIFEST.json>]
        [--pubkey <vellairn-pubkey.json>] [--allow-unpinned-pubkey]

  vellairn-verify sev-snp <public-config.json>
        [--ark <ark.der|pem>] [--ask <ask.der|pem>]
        [--expected-measurement-hex <96 hex>[,<96 hex>...]]
        [--allow-unchained-vcek] [--allow-v1-report-data]

  vellairn-verify tdx <tdx-quote.bin>
        [--pck-pubkey-hex <hex>] [--expected-mrtd-hex <96 hex>]
        [--expected-report-data-hex <128 hex>]

  vellairn-verify ledger <file.vellairn-ledger.json> [--min-signatures <n>]

  vellairn-verify self-test

  vellairn-verify --version | --help

TRUST ANCHORS (compiled in, override only with the flags above):
  release key   ML-DSA-87, SHA-512 prefix 0106d4dd3a2f53bd57bae60ab43dc9de
  AMD root      ARK-Milan certificate SHA-384 2f1316273dade9b8..cefcc0db
  launch digest f67900851e25a378..eec4ea28
  Intel root    Intel SGX Root CA P-256 public key

EXIT CODES:
  0 all checks passed   1 verification failed   2 usage or input error
";

struct Args {
    positional: Vec<String>,
    values: HashMap<String, String>,
    flags: HashSet<String>,
}

impl Args {
    fn parse(raw: &[String], value_opts: &[&str], flag_opts: &[&str]) -> Result<Self> {
        let mut out = Args {
            positional: Vec::new(),
            values: HashMap::new(),
            flags: HashSet::new(),
        };
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            if let Some(name) = arg.strip_prefix("--") {
                let (name, inline) = match name.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (name, None),
                };
                if value_opts.contains(&name) {
                    let value = match inline {
                        Some(v) => v,
                        None => it
                            .next()
                            .cloned()
                            .ok_or_else(|| Error::input(format!("--{name} needs a value")))?,
                    };
                    if out.values.insert(name.to_string(), value).is_some() {
                        return Err(Error::input(format!("--{name} given more than once")));
                    }
                } else if flag_opts.contains(&name) && inline.is_none() {
                    out.flags.insert(name.to_string());
                } else {
                    return Err(Error::input(format!("unknown option --{name}")));
                }
            } else {
                out.positional.push(arg.clone());
            }
        }
        if out.positional.len() != 1 {
            return Err(Error::input("expected exactly one artifact path"));
        }
        Ok(out)
    }

    fn target(&self) -> &str {
        &self.positional[0]
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

fn read_text(path: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|e| Error::input(format!("cannot read {path}: {e}")))
}

fn read_bytes(path: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::input(format!("cannot read {path}: {e}")))
}

/// Chooses the release verification key. A supplied key that is not the
/// pinned production key is refused unless the auditor opts in explicitly.
fn resolve_release_key(args: &Args, report: &mut Report) -> Result<ReleaseKey> {
    const NAME: &str = "Release key (2,592 B ML-DSA-87)";
    let Some(path) = args.value("pubkey") else {
        let key = ReleaseKey::pinned();
        report.pass(NAME, format!("pinned production key {}", key.fingerprint));
        return Ok(key);
    };
    let key = ReleaseKey::from_pubkey_json(&read_text(path)?)?;
    if key.is_pinned_production_key() {
        report.pass(
            NAME,
            format!(
                "supplied key {} equals the pinned production key",
                key.fingerprint
            ),
        );
    } else if args.flag("allow-unpinned-pubkey") {
        report.warn(
            NAME,
            format!(
                "supplied key {} is NOT the pinned production key",
                key.fingerprint
            ),
        );
    } else {
        return Err(Error::verification(format!(
            "supplied key {} is not the pinned production release key {} (use --allow-unpinned-pubkey to audit a non-production deployment)",
            key.fingerprint,
            ReleaseKey::pinned().fingerprint
        )));
    }
    Ok(key)
}

fn cmd_manifest(raw: &[String], report: &mut Report) -> Result<()> {
    let args = Args::parse(
        raw,
        &["pubkey", "dist-dir", "btlog"],
        &["allow-unpinned-pubkey"],
    )?;
    let key = resolve_release_key(&args, report)?;
    let summary = verify_manifest(
        &read_text(args.target())?,
        &key,
        args.value("dist-dir").map(Path::new),
        report,
    )?;
    report.info(
        "Release",
        format!("{} version {}", summary.suite, summary.version),
    );
    if let Some(log_path) = args.value("btlog") {
        let log = verify_btlog(&read_text(log_path)?, &key, report)?;
        check_manifest_anchor(&log, &summary, report)?;
    }
    Ok(())
}

fn cmd_btlog(raw: &[String], report: &mut Report) -> Result<()> {
    let args = Args::parse(
        raw,
        &["pubkey", "witness", "manifest"],
        &["allow-unpinned-pubkey"],
    )?;
    let key = resolve_release_key(&args, report)?;
    let log = verify_btlog(&read_text(args.target())?, &key, report)?;
    report.info(
        "Log span",
        format!(
            "genesis {} to head {} (version {})",
            log.genesis_recorded_at, log.head_recorded_at, log.head_version
        ),
    );
    match args.value("witness") {
        Some(path) => {
            let mut witness_report = Report::new();
            let witness = verify_btlog(&read_text(path)?, &key, &mut witness_report).map_err(
                |e| match e {
                    Error::Verification(m) => Error::Verification(format!("witness copy: {m}")),
                    other => other,
                },
            )?;
            report.pass(
                "Witness copy verified",
                format!("{} entries, chain and signatures valid", witness.tree_size),
            );
            check_witness_consistency(&log, &witness, report)?;
        }
        None => report.info(
            "Split-witness consistency",
            "not checked (pass --witness with a copy fetched from another vantage point)",
        ),
    }
    if let Some(path) = args.value("manifest") {
        let mut manifest_report = Report::new();
        let manifest = verify_manifest(&read_text(path)?, &key, None, &mut manifest_report)?;
        check_manifest_anchor(&log, &manifest, report)?;
    }
    Ok(())
}

fn cmd_sev_snp(raw: &[String], report: &mut Report) -> Result<()> {
    let args = Args::parse(
        raw,
        &["ark", "ask", "expected-measurement-hex"],
        &["allow-unchained-vcek", "allow-v1-report-data"],
    )?;
    let mut bundle = SevSnpBundle::from_public_config_json(&read_text(args.target())?)?;
    if let Some(path) = args.value("ark") {
        bundle.ark_der = Some(certificate_from_file_bytes(&read_bytes(path)?)?);
    }
    if let Some(path) = args.value("ask") {
        bundle.ask_der = Some(certificate_from_file_bytes(&read_bytes(path)?)?);
    }
    let mut policy = SevSnpPolicy::default();
    if let Some(csv) = args.value("expected-measurement-hex") {
        policy.allowed_measurements = parse_measurement_list(csv)?;
        report.warn(
            "Launch digest allowlist",
            "overridden on the command line, not the compiled-in production pin",
        );
    }
    policy.require_amd_chain = !args.flag("allow-unchained-vcek");
    policy.allow_v1_report_data = args.flag("allow-v1-report-data");
    verify_sev_snp(&bundle, &policy, report)?;
    Ok(())
}

fn cmd_tdx(raw: &[String], report: &mut Report) -> Result<()> {
    let args = Args::parse(
        raw,
        &[
            "pck-pubkey-hex",
            "expected-mrtd-hex",
            "expected-report-data-hex",
        ],
        &[],
    )?;
    let mut policy = TdxPolicy::default();
    if let Some(h) = args.value("pck-pubkey-hex") {
        let raw_key =
            hex::decode(h.trim()).map_err(|_| Error::input("--pck-pubkey-hex: invalid hex"))?;
        policy.pck_pubkey = Some(normalize_p256_pubkey(&raw_key)?);
    }
    if let Some(h) = args.value("expected-mrtd-hex") {
        policy.expected_mrtd = Some(
            decode_hex_exact(h, 48, "--expected-mrtd-hex")?
                .try_into()
                .expect("length checked"),
        );
    }
    if let Some(h) = args.value("expected-report-data-hex") {
        policy.expected_report_data = Some(
            decode_hex_exact(h, 64, "--expected-report-data-hex")?
                .try_into()
                .expect("length checked"),
        );
    }
    let summary = verify_tdx_quote(&read_bytes(args.target())?, &policy, report)?;
    report.info("MRSEAM", summary.mrseam_hex);
    report.info("RTMR0", summary.rtmr_hex[0].clone());
    report.info("QE MRSIGNER", summary.qe_mrsigner_hex);
    report.info(
        "Not evaluated",
        "TCB level, QE identity and revocation need Intel PCS collateral",
    );
    Ok(())
}

fn cmd_ledger(raw: &[String], report: &mut Report) -> Result<()> {
    let args = Args::parse(raw, &["min-signatures"], &[])?;
    let min = match args.value("min-signatures") {
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| *n >= 1)
            .ok_or_else(|| Error::input("--min-signatures must be a positive integer"))?,
        None => 1,
    };
    let summary = verify_ledger(&read_text(args.target())?, min, report)?;
    report.info(
        "Ledger",
        format!(
            "room {} ({}), {} distinct signing keys",
            summary.room_id_hex, summary.governance_mode, summary.distinct_signers
        ),
    );
    Ok(())
}

fn cmd_self_test() -> ExitCode {
    println!("vellairn-verify {VERSION} | self-test");
    println!("ephemeral keys only: every artifact below is generated and signed in memory\n");
    let results = selftest::run();
    print!("{}", selftest::render(&results));
    let passed = results.iter().filter(|r| r.passed).count();
    println!();
    if passed == results.len() {
        println!("RESULT: PASS ({passed} of {} stages)", results.len());
        ExitCode::SUCCESS
    } else {
        println!("RESULT: FAIL ({passed} of {} stages passed)", results.len());
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = argv.first().map(String::as_str) else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    let rest = &argv[1..];
    let handler: fn(&[String], &mut Report) -> Result<()> = match command {
        "manifest" => cmd_manifest,
        "btlog" => cmd_btlog,
        "sev-snp" => cmd_sev_snp,
        "tdx" => cmd_tdx,
        "ledger" => cmd_ledger,
        "self-test" => {
            if !rest.is_empty() {
                eprintln!("ERROR: self-test takes no arguments");
                return ExitCode::from(2);
            }
            return cmd_self_test();
        }
        "--version" | "-V" | "version" => {
            println!("vellairn-verify {VERSION}");
            return ExitCode::SUCCESS;
        }
        "--help" | "-h" | "help" => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!("ERROR: unknown command {other}\n");
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    println!("vellairn-verify {VERSION} | {command}");
    if let Some(target) = rest.iter().find(|a| !a.starts_with("--")) {
        println!("artifact: {target}");
    }
    println!();

    let mut report = Report::new();
    let outcome = handler(rest, &mut report);
    if let Err(Error::Verification(msg)) = &outcome {
        report.fail("VERIFICATION FAILED", msg.clone());
    }
    print!("{}", report.render());
    println!();
    match outcome {
        Ok(()) => {
            println!(
                "RESULT: PASS ({} checks passed, {} warnings)",
                report.count(Status::Pass),
                report.count(Status::Warn)
            );
            ExitCode::SUCCESS
        }
        Err(Error::Verification(_)) => {
            println!("RESULT: FAIL");
            ExitCode::from(1)
        }
        Err(Error::Input(msg)) => {
            eprintln!("ERROR: {msg}");
            println!("RESULT: ERROR (nothing was verified)");
            ExitCode::from(2)
        }
    }
}
