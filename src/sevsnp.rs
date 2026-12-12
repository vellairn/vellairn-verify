//! AMD SEV-SNP attestation verification for the Vellairn Hop-2 enclave.
//!
//! Report layout (AMD SEV-SNP ABI, `ATTESTATION_REPORT`, 1,184 bytes):
//!
//! ```text
//! 0x000  u32  VERSION                 0x050  [64]  REPORT_DATA
//! 0x004  u32  GUEST_SVN               0x090  [48]  MEASUREMENT (launch digest)
//! 0x008  u64  POLICY (bit 19 = DEBUG) 0x1A0  [64]  CHIP_ID
//! 0x02C  u32  VMPL                    0x2A0  [72]  SIGNATURE.R (little-endian)
//! 0x034  u32  SIGNATURE_ALGO (1)      0x2E8  [72]  SIGNATURE.S (little-endian)
//! 0x038  u64  CURRENT_TCB
//! 0x040  u64  PLATFORM_INFO
//! ```
//!
//! The VCEK signs `report[0x000..0x2A0]` with ECDSA P-384 / SHA-384. The VCEK
//! certificate is issued by the ASK, which is issued by the self-signed ARK,
//! both with RSASSA-PSS / SHA-384.
//!
//! Vellairn binds the enclave's transport keys and its own binary hash into
//! the report:
//!
//! ```text
//! REPORT_DATA = SHA-512( "VELLAIRN-SEV-SNP-V2|" || x25519_pk[32]
//!                        || mlkem1024_ek[1568] || hop2_binary_sha512[64] )
//! ```

use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha512};

use crate::der::{parse_x509, verify_cert_rsa_pss_sha384, X509Parts};
use crate::report::Report;
use crate::util::{b64_any, ct_eq, decode_hex_exact, short_hex};
use crate::{Error, Result};

pub const REPORT_LEN: usize = 1184;
pub const SIGNED_LEN: usize = 0x2A0;
pub const POLICY_DEBUG_BIT: u64 = 1 << 19;
pub const MLKEM1024_EK_LEN: usize = 1568;

/// `SHA-384` of AMD's Milan root certificate (`ARK-Milan`, DER).
pub const ARK_MILAN_SHA384_HEX: &str =
    "2f1316273dade9b896875da0acb6bc1c0547d41320ad323cbfbef6570f0305a3e7f8398d0b44bd1f36075295cefcc0db";

/// Launch digest (`MEASUREMENT`) of the production Vellairn Hop-2 enclave.
pub const PROD_SEV_SNP_LAUNCH_DIGEST_HEX: &str =
    "f67900851e25a378f04b4d4b5f1ea4410c11deb74e97ddcc7e3363a33f6e1dbb7880d304005387bc98e9cbdceec4ea28";

pub const REPORT_DATA_V1_DOMAIN: &[u8] = b"VELLAIRN-SEV-SNP-V1|";
pub const REPORT_DATA_V2_DOMAIN: &[u8] = b"VELLAIRN-SEV-SNP-V2|";

/// What the verifier insists on.
#[derive(Debug, Clone)]
pub struct SevSnpPolicy {
    /// Required `SHA-384` of the ARK certificate, hex.
    pub ark_sha384_hex: String,
    /// Acceptable launch digests. Empty means "report only, do not pin".
    pub allowed_measurements: Vec<[u8; 48]>,
    /// Fail when the ARK and ASK certificates are not supplied.
    pub require_amd_chain: bool,
    /// Accept the legacy V1 binding (keys only) when no binary hash is published.
    pub allow_v1_report_data: bool,
}

impl Default for SevSnpPolicy {
    /// Production policy: pinned Milan root, pinned launch digest, full chain, V2 binding.
    fn default() -> Self {
        let digest = hex::decode(PROD_SEV_SNP_LAUNCH_DIGEST_HEX).expect("constant hex");
        Self {
            ark_sha384_hex: ARK_MILAN_SHA384_HEX.to_string(),
            allowed_measurements: vec![digest.try_into().expect("48 bytes")],
            require_amd_chain: true,
            allow_v1_report_data: false,
        }
    }
}

/// Parses a comma-separated list of 96-hex launch digests.
pub fn parse_measurement_list(csv: &str) -> Result<Vec<[u8; 48]>> {
    let mut out = Vec::new();
    for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let raw = decode_hex_exact(item, 48, "launch digest")?;
        out.push(raw.try_into().expect("length checked"));
    }
    if out.is_empty() {
        return Err(Error::input("no launch digest supplied"));
    }
    Ok(out)
}

/// Everything extracted from a relay `/public-config` response.
#[derive(Debug, Clone)]
pub struct SevSnpBundle {
    pub report: Vec<u8>,
    pub vcek_der: Vec<u8>,
    pub ask_der: Option<Vec<u8>>,
    pub ark_der: Option<Vec<u8>>,
    pub x25519_pk: [u8; 32],
    pub mlkem1024_ek: Vec<u8>,
    pub binary_sha512: Option<[u8; 64]>,
}

fn first_str<'a>(objs: &[&'a Value], keys: &[&str]) -> Option<&'a str> {
    for o in objs {
        for k in keys {
            if let Some(s) = o.get(*k).and_then(Value::as_str) {
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

impl SevSnpBundle {
    /// Parses relay public configuration JSON.
    ///
    /// Two spellings are accepted. The live relay nests the evidence:
    ///
    /// ```text
    /// { "hop2PublicKeyHex", "hop2Mlkem1024EkB64", "hop2BinarySha512Hex",
    ///   "sevSnpAttestation": { "reportB64", "vcekDerB64", "askDerB64", "arkDerB64" } }
    /// ```
    ///
    /// A flat form is also accepted: `hop2X25519PubHex`, `hop2MlKem1024EkB64`,
    /// `hop2BinarySha512Hex`, `sevSnpReportB64`, `sevSnpVcekDerB64`,
    /// `sevSnpAskDerB64`, `sevSnpArkDerB64`.
    pub fn from_public_config_json(json: &str) -> Result<Self> {
        let root: Value = serde_json::from_str(json)
            .map_err(|e| Error::input(format!("public-config is not valid JSON: {e}")))?;
        if !root.is_object() {
            return Err(Error::input("public-config root is not a JSON object"));
        }
        let null = Value::Null;
        let nested = root.get("sevSnpAttestation").unwrap_or(&null);
        let objs = [nested, &root];

        let report_b64 = first_str(&objs, &["reportB64", "sevSnpReportB64"]).ok_or_else(|| {
            Error::verification(
                "public-config carries NO SEV-SNP attestation report (relay is not presenting hardware evidence)",
            )
        })?;
        let vcek_b64 = first_str(&objs, &["vcekDerB64", "sevSnpVcekDerB64"])
            .ok_or_else(|| Error::verification("public-config carries no VCEK certificate"))?;
        let x_hex = first_str(&[&root], &["hop2PublicKeyHex", "hop2X25519PubHex"])
            .ok_or_else(|| Error::input("public-config carries no Hop-2 X25519 public key"))?;
        let ek_b64 = first_str(&[&root], &["hop2Mlkem1024EkB64", "hop2MlKem1024EkB64"])
            .ok_or_else(|| Error::input("public-config carries no Hop-2 ML-KEM-1024 key"))?;

        let x25519_pk: [u8; 32] = decode_hex_exact(x_hex, 32, "Hop-2 X25519 public key")?
            .try_into()
            .expect("length checked");
        let mlkem1024_ek = b64_any(ek_b64, "Hop-2 ML-KEM-1024 encapsulation key")?;
        let binary_sha512 = match first_str(&[&root], &["hop2BinarySha512Hex"]) {
            Some(h) => Some(
                decode_hex_exact(h, 64, "Hop-2 binary SHA-512")?
                    .try_into()
                    .expect("length checked"),
            ),
            None => None,
        };
        let opt_cert = |keys: &[&str], what: &str| -> Result<Option<Vec<u8>>> {
            first_str(&objs, keys).map(|s| b64_any(s, what)).transpose()
        };
        Ok(Self {
            report: b64_any(report_b64, "SEV-SNP report")?,
            vcek_der: b64_any(vcek_b64, "VCEK certificate")?,
            ask_der: opt_cert(&["askDerB64", "sevSnpAskDerB64"], "ASK certificate")?,
            ark_der: opt_cert(&["arkDerB64", "sevSnpArkDerB64"], "ARK certificate")?,
            x25519_pk,
            mlkem1024_ek,
            binary_sha512,
        })
    }
}

/// Legacy V1 binding: transport keys only.
pub fn report_data_v1(x25519_pk: &[u8; 32], mlkem1024_ek: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(REPORT_DATA_V1_DOMAIN);
    h.update(x25519_pk);
    h.update(mlkem1024_ek);
    h.finalize().into()
}

/// V2 binding: transport keys plus the measured Hop-2 binary hash.
pub fn report_data_v2(
    x25519_pk: &[u8; 32],
    mlkem1024_ek: &[u8],
    binary_sha512: &[u8; 64],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(REPORT_DATA_V2_DOMAIN);
    h.update(x25519_pk);
    h.update(mlkem1024_ek);
    h.update(binary_sha512);
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevSnpSummary {
    pub report_version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub smt_enabled: bool,
    pub tsme_enabled: bool,
    pub tcb_bootloader: u8,
    pub tcb_tee: u8,
    pub tcb_snp: u8,
    pub tcb_microcode: u8,
    pub measurement_hex: String,
    pub measurement_pinned: bool,
    pub report_data_hex: String,
    pub binary_sha512_bound: bool,
    pub chip_id_hex: String,
    pub vcek_sha384_hex: String,
    pub amd_chain_verified: bool,
}

fn le_u32(report: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(report[off..off + 4].try_into().expect("in bounds"))
}

fn le_u64(report: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(report[off..off + 8].try_into().expect("in bounds"))
}

fn verify_amd_chain(
    bundle: &SevSnpBundle,
    vcek: &X509Parts,
    policy: &SevSnpPolicy,
    report: &mut Report,
) -> Result<bool> {
    let (ark_der, ask_der) = match (&bundle.ark_der, &bundle.ask_der) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            if policy.require_amd_chain {
                return Err(Error::verification(
                    "ARK and ASK certificates are missing, so the VCEK cannot be chained to AMD",
                ));
            }
            report.warn(
                "ARK -> ASK -> VCEK chain",
                "NOT verified: VCEK is self-asserted by the relay",
            );
            return Ok(false);
        }
    };
    let ark = parse_x509(ark_der)?;
    let ask = parse_x509(ask_der)?;
    if !ct_eq(ark.sha384_hex.as_bytes(), policy.ark_sha384_hex.as_bytes()) {
        return Err(Error::verification(format!(
            "ARK SHA-384 {} does not match the pinned AMD root",
            short_hex(&ark.sha384_hex)
        )));
    }
    report.pass("ARK root pinned (SHA-384)", short_hex(&ark.sha384_hex));
    verify_cert_rsa_pss_sha384(&ark, &ark)
        .map_err(|e| Error::verification(format!("ARK self-signature: {}", e.message())))?;
    verify_cert_rsa_pss_sha384(&ask, &ark)
        .map_err(|e| Error::verification(format!("ASK under ARK: {}", e.message())))?;
    report.pass(
        "ARK -> ASK (RSA-PSS SHA-384)",
        format!("ASK {}", short_hex(&ask.sha384_hex)),
    );
    verify_cert_rsa_pss_sha384(vcek, &ask)
        .map_err(|e| Error::verification(format!("VCEK under ASK: {}", e.message())))?;
    report.pass(
        "ASK -> VCEK (RSA-PSS SHA-384)",
        format!("VCEK {}", short_hex(&vcek.sha384_hex)),
    );
    Ok(true)
}

/// Verifies the certificate chain, the hardware signature, the guest policy,
/// the launch digest and the `REPORT_DATA` key binding.
pub fn verify_sev_snp(
    bundle: &SevSnpBundle,
    policy: &SevSnpPolicy,
    report: &mut Report,
) -> Result<SevSnpSummary> {
    let r = bundle.report.as_slice();
    if r.len() != REPORT_LEN {
        return Err(Error::verification(format!(
            "SEV-SNP report must be {REPORT_LEN} bytes, got {}",
            r.len()
        )));
    }
    if bundle.mlkem1024_ek.len() != MLKEM1024_EK_LEN {
        return Err(Error::verification(format!(
            "ML-KEM-1024 encapsulation key must be {MLKEM1024_EK_LEN} bytes, got {}",
            bundle.mlkem1024_ek.len()
        )));
    }

    // 1. Certificate chain and VCEK key.
    let vcek = parse_x509(&bundle.vcek_der)?;
    let amd_chain_verified = verify_amd_chain(bundle, &vcek, policy, report)?;
    if vcek.public_key.len() != 97 || vcek.public_key[0] != 0x04 {
        return Err(Error::verification(
            "VCEK does not carry a 97-byte uncompressed P-384 public key",
        ));
    }
    let vk = VerifyingKey::from_sec1_bytes(&vcek.public_key)
        .map_err(|_| Error::verification("VCEK public key is not on secp384r1"))?;

    // 2. Hardware signature over the first 0x2A0 bytes.
    let version = le_u32(r, 0x00);
    if !(2..=8).contains(&version) {
        return Err(Error::verification(format!(
            "unsupported SEV-SNP report version {version}"
        )));
    }
    let sig_algo = le_u32(r, 0x34);
    if sig_algo != 1 {
        return Err(Error::verification(format!(
            "unsupported SEV-SNP signature algorithm {sig_algo} (expected 1, ECDSA P-384 SHA-384)"
        )));
    }
    if r[0x2D0..0x2E8].iter().any(|&b| b != 0) || r[0x318..0x330].iter().any(|&b| b != 0) {
        return Err(Error::verification(
            "non-zero padding in the SEV-SNP signature slot",
        ));
    }
    let mut r_be = [0u8; 48];
    let mut s_be = [0u8; 48];
    for i in 0..48 {
        r_be[i] = r[0x2A0 + 47 - i];
        s_be[i] = r[0x2E8 + 47 - i];
    }
    let mut rs_be = [0u8; 96];
    rs_be[..48].copy_from_slice(&r_be);
    rs_be[48..].copy_from_slice(&s_be);
    let sig = Signature::from_slice(&rs_be)
        .map_err(|_| Error::verification("invalid P-384 (r, s) scalars in the SEV-SNP report"))?;
    vk.verify(&r[..SIGNED_LEN], &sig).map_err(|_| {
        Error::verification("VCEK ECDSA P-384 hardware signature over the report is INVALID")
    })?;
    report.pass(
        "VCEK ECDSA P-384 signature",
        "valid over report[0x000..0x2A0] (672 bytes)",
    );

    // 3. Guest policy.
    let guest_policy = le_u64(r, 0x08);
    if guest_policy & POLICY_DEBUG_BIT != 0 {
        return Err(Error::verification(
            "guest POLICY.DEBUG is set: the hypervisor may read enclave memory",
        ));
    }
    report.pass("POLICY.DEBUG == 0", format!("policy 0x{guest_policy:x}"));
    let vmpl = le_u32(r, 0x2C);
    if vmpl != 0 {
        return Err(Error::verification(format!(
            "report VMPL must be 0, got {vmpl}"
        )));
    }
    report.pass(
        "VMPL == 0",
        "report requested from the most privileged guest level",
    );

    // 4. Launch digest.
    let measurement = &r[0x90..0xC0];
    let measurement_hex = hex::encode(measurement);
    let measurement_pinned = if policy.allowed_measurements.is_empty() {
        report.warn(
            "MEASUREMENT [0x90..0xC0]",
            format!("NOT pinned: {measurement_hex}"),
        );
        false
    } else {
        let mut matched = false;
        for allowed in &policy.allowed_measurements {
            matched |= ct_eq(measurement, allowed);
        }
        if !matched {
            return Err(Error::verification(format!(
                "launch digest {measurement_hex} is not an approved enclave image"
            )));
        }
        report.pass(
            "MEASUREMENT [0x90..0xC0]",
            format!("pinned launch digest {}", short_hex(&measurement_hex)),
        );
        true
    };

    // 5. REPORT_DATA binding to the published transport keys.
    let report_data = &r[0x50..0x90];
    let binary_sha512_bound = match &bundle.binary_sha512 {
        Some(bin) => {
            let expected = report_data_v2(&bundle.x25519_pk, &bundle.mlkem1024_ek, bin);
            if !ct_eq(report_data, &expected) {
                return Err(Error::verification(
                    "REPORT_DATA does not bind the published X25519 key, ML-KEM-1024 key and binary SHA-512 (key substitution or modified binary)",
                ));
            }
            report.pass(
                "REPORT_DATA [0x050..0x090]",
                "V2 binding of X25519 + ML-KEM-1024 keys + binary SHA-512",
            );
            true
        }
        None => {
            if !policy.allow_v1_report_data {
                return Err(Error::verification(
                    "public-config publishes no Hop-2 binary SHA-512, so the V2 REPORT_DATA binding cannot be checked",
                ));
            }
            let expected = report_data_v1(&bundle.x25519_pk, &bundle.mlkem1024_ek);
            if !ct_eq(report_data, &expected) {
                return Err(Error::verification(
                    "REPORT_DATA does not bind the published X25519 and ML-KEM-1024 keys (key substitution)",
                ));
            }
            report.warn(
                "REPORT_DATA [0x050..0x090]",
                "legacy V1 binding: keys only, binary hash not bound",
            );
            false
        }
    };

    let tcb = le_u64(r, 0x38);
    let platform_info = le_u64(r, 0x40);
    let summary = SevSnpSummary {
        report_version: version,
        guest_svn: le_u32(r, 0x04),
        policy: guest_policy,
        vmpl,
        smt_enabled: platform_info & 1 != 0,
        tsme_enabled: (platform_info >> 1) & 1 != 0,
        tcb_bootloader: (tcb & 0xFF) as u8,
        tcb_tee: ((tcb >> 8) & 0xFF) as u8,
        tcb_snp: ((tcb >> 48) & 0xFF) as u8,
        tcb_microcode: ((tcb >> 56) & 0xFF) as u8,
        measurement_hex,
        measurement_pinned,
        report_data_hex: hex::encode(report_data),
        binary_sha512_bound,
        chip_id_hex: hex::encode(&r[0x1A0..0x1E0]),
        vcek_sha384_hex: vcek.sha384_hex.clone(),
        amd_chain_verified,
    };
    report.info(
        "Platform TCB",
        format!(
            "report v{} bootloader {} tee {} snp {} microcode {} smt {} tsme {}",
            summary.report_version,
            summary.tcb_bootloader,
            summary.tcb_tee,
            summary.tcb_snp,
            summary.tcb_microcode,
            summary.smt_enabled,
            summary.tsme_enabled
        ),
    );
    report.info("CHIP_ID", short_hex(&summary.chip_id_hex));
    Ok(summary)
}
