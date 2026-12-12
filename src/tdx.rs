//! Intel TDX DCAP quote (version 4, ECDSA P-256) parsing and verification.
//!
//! Layout (Intel TDX DCAP Quoting Library API, quote format 4):
//!
//! ```text
//! 0     Header (48):  u16 version=4, u16 att_key_type=2, u32 tee_type=0x81,
//!                     [4] reserved, [16] qe_vendor_id, [20] user_data
//! 48    TD Report Body (584):
//!         +0   [16] TEE_TCB_SVN      +136 [48] MRTD
//!         +16  [48] MRSEAM           +184 [48] MRCONFIGID
//!         +64  [48] MRSIGNERSEAM     +232 [48] MROWNER
//!         +112 [8]  SEAMATTRIBUTES   +280 [48] MROWNERCONFIG
//!         +120 [8]  TDATTRIBUTES     +328 [48] x4 RTMR0..RTMR3
//!         +128 [8]  XFAM             +520 [64] REPORTDATA
//! 632   u32 signature_data_len
//! 636   Signature data:
//!         [64] quote signature (r || s) by the attestation key over bytes 0..632
//!         [64] attestation public key (x || y)
//!         u16 cert_type = 6, u32 size, then QE report certification data:
//!           [384] QE report, [64] QE report signature by the PCK key,
//!           u16 qe_auth_len, qe_auth_data,
//!           u16 cert_type = 5, u32 size, PCK certificate chain (PEM)
//! ```
//!
//! Trust path: Intel SGX Root CA -> PCK Platform or Processor CA -> PCK leaf
//! -> QE report -> attestation key -> TD report body.
//!
//! Out of scope (needs Intel collateral fetched from the PCS): TCB level
//! evaluation, QE identity allowlisting and certificate revocation.

use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::der::{parse_x509, pem_certificates, verify_cert_ecdsa_p256_sha256};
use crate::report::Report;
use crate::util::{ct_eq, short_hex};
use crate::{Error, Result};

pub const HEADER_LEN: usize = 48;
pub const TD_BODY_LEN: usize = 584;
pub const SIGNED_LEN: usize = HEADER_LEN + TD_BODY_LEN;
pub const QE_REPORT_LEN: usize = 384;
pub const TEE_TYPE_TDX: u32 = 0x81;
pub const ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
pub const CERT_TYPE_PCK_CHAIN_PEM: u16 = 5;
pub const CERT_TYPE_QE_REPORT: u16 = 6;

/// Intel's quoting enclave vendor ID.
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07,
];

/// Uncompressed P-256 public key of the Intel SGX Root CA
/// (`CN=Intel SGX Root CA`), the trust anchor for PCK certificate chains.
pub const INTEL_SGX_ROOT_CA_PUBKEY_HEX: &str = "040ba9c4c0c0c86193a3fe23d6b02cda10a8bbd4e88e48b4458561a36e705525f567918e2edc88e40d860bd0cc4ee26aacc988e505a953558c453f6b0904ae7394";

#[derive(Debug, Clone)]
pub struct TdxPolicy {
    /// Trust anchor for the embedded PCK chain (65-byte SEC1 point).
    pub root_ca_pubkey: Vec<u8>,
    /// When set, this PCK key (65-byte SEC1 point) is trusted directly and
    /// the embedded certificate chain is not consulted.
    pub pck_pubkey: Option<Vec<u8>>,
    pub expected_mrtd: Option<[u8; 48]>,
    pub expected_report_data: Option<[u8; 64]>,
}

impl Default for TdxPolicy {
    fn default() -> Self {
        Self {
            root_ca_pubkey: hex::decode(INTEL_SGX_ROOT_CA_PUBKEY_HEX).expect("constant hex"),
            pck_pubkey: None,
            expected_mrtd: None,
            expected_report_data: None,
        }
    }
}

/// Normalizes a P-256 public key given as 65-byte SEC1 or 64-byte `x || y`.
pub fn normalize_p256_pubkey(raw: &[u8]) -> Result<Vec<u8>> {
    let sec1 = match raw.len() {
        65 if raw[0] == 0x04 => raw.to_vec(),
        64 => {
            let mut v = Vec::with_capacity(65);
            v.push(0x04);
            v.extend_from_slice(raw);
            v
        }
        _ => {
            return Err(Error::input(
                "P-256 public key must be 65 bytes (04 || x || y) or 64 bytes (x || y)",
            ))
        }
    };
    VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|_| Error::input("P-256 public key is not on the curve"))?;
    Ok(sec1)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdxSummary {
    pub tee_tcb_svn_hex: String,
    pub mrseam_hex: String,
    pub td_attributes_hex: String,
    pub xfam_hex: String,
    pub mrtd_hex: String,
    pub mrconfigid_hex: String,
    pub mrowner_hex: String,
    pub rtmr_hex: [String; 4],
    pub report_data_hex: String,
    pub qe_mrsigner_hex: String,
    pub pck_chain_verified: bool,
}

/// Bounds-checked forward reader.
struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Error::input(format!("TDX quote truncated in {what}")));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn u16(&mut self, what: &str) -> Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2, what)?.try_into().expect("2 bytes"),
        ))
    }

    fn u32(&mut self, what: &str) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4, what)?.try_into().expect("4 bytes"),
        ))
    }
}

fn verify_p256_raw(sec1: &[u8], msg: &[u8], sig_rs: &[u8], what: &str) -> Result<()> {
    let vk = VerifyingKey::from_sec1_bytes(sec1)
        .map_err(|_| Error::verification(format!("{what}: key is not a valid P-256 point")))?;
    let sig = Signature::from_slice(sig_rs)
        .map_err(|_| Error::verification(format!("{what}: malformed (r, s) signature")))?;
    vk.verify(msg, &sig)
        .map_err(|_| Error::verification(format!("{what}: ECDSA P-256 signature is INVALID")))
}

/// Verifies leaf <- intermediate <- root and returns the leaf public key.
fn verify_pck_chain(pem: &[u8], root_ca_pubkey: &[u8], report: &mut Report) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| Error::input("PCK certificate chain is not PEM text"))?;
    let ders = pem_certificates(text.trim_end_matches('\0'))?;
    if ders.len() < 2 || ders.len() > 4 {
        return Err(Error::verification(format!(
            "PCK certificate chain must hold a leaf, intermediates and a root, found {} certificates",
            ders.len()
        )));
    }
    let certs = ders
        .iter()
        .map(|d| parse_x509(d))
        .collect::<Result<Vec<_>>>()?;
    let root = certs.last().expect("non-empty");
    if !ct_eq(&root.public_key, root_ca_pubkey) {
        return Err(Error::verification(
            "PCK chain root is not the pinned Intel SGX Root CA key",
        ));
    }
    verify_cert_ecdsa_p256_sha256(root, root_ca_pubkey)
        .map_err(|e| Error::verification(format!("root self-signature: {}", e.message())))?;
    for i in (0..certs.len() - 1).rev() {
        verify_cert_ecdsa_p256_sha256(&certs[i], &certs[i + 1].public_key).map_err(|e| {
            Error::verification(format!("PCK chain certificate {i}: {}", e.message()))
        })?;
    }
    report.pass(
        "PCK chain to pinned Intel SGX Root CA",
        format!(
            "{} certificates, leaf {}",
            certs.len(),
            short_hex(&certs[0].sha256_hex)
        ),
    );
    normalize_p256_pubkey(&certs[0].public_key)
        .map_err(|_| Error::verification("PCK leaf does not carry a P-256 key"))
}

/// Parses and verifies a TDX v4 quote.
pub fn verify_tdx_quote(
    quote: &[u8],
    policy: &TdxPolicy,
    report: &mut Report,
) -> Result<TdxSummary> {
    if quote.len() < SIGNED_LEN + 4 {
        return Err(Error::input(format!(
            "TDX quote too short: {} bytes",
            quote.len()
        )));
    }
    let version = u16::from_le_bytes([quote[0], quote[1]]);
    let att_key_type = u16::from_le_bytes([quote[2], quote[3]]);
    let tee_type = u32::from_le_bytes(quote[4..8].try_into().expect("4 bytes"));
    if version != 4 {
        return Err(Error::verification(format!(
            "unsupported quote version {version} (this verifier handles DCAP v4)"
        )));
    }
    if att_key_type != ATT_KEY_TYPE_ECDSA_P256 {
        return Err(Error::verification(format!(
            "unsupported attestation key type {att_key_type} (expected 2, ECDSA P-256)"
        )));
    }
    if tee_type != TEE_TYPE_TDX {
        return Err(Error::verification(format!(
            "quote TEE type 0x{tee_type:x} is not TDX (0x81)"
        )));
    }
    if quote[12..28] != INTEL_QE_VENDOR_ID {
        return Err(Error::verification(
            "quote was not produced by the Intel quoting enclave vendor ID",
        ));
    }
    report.pass(
        "Quote header",
        "version 4, ECDSA P-256, TEE type TDX (0x81)",
    );

    let body = &quote[HEADER_LEN..SIGNED_LEN];
    let sig_len = u32::from_le_bytes(
        quote[SIGNED_LEN..SIGNED_LEN + 4]
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let sig_start = SIGNED_LEN + 4;
    let sig_end = sig_start
        .checked_add(sig_len)
        .filter(|end| *end <= quote.len())
        .ok_or_else(|| Error::input("TDX quote signature data length exceeds the quote"))?;
    let mut cur = Cursor {
        buf: &quote[sig_start..sig_end],
    };
    let quote_sig = cur.take(64, "quote signature")?;
    let att_key_raw = cur.take(64, "attestation key")?;
    let outer_type = cur.u16("certification data type")?;
    let outer_size = cur.u32("certification data size")? as usize;
    if outer_type != CERT_TYPE_QE_REPORT {
        return Err(Error::verification(format!(
            "unsupported certification data type {outer_type} (expected 6, QE report)"
        )));
    }
    let mut qe = Cursor {
        buf: cur.take(outer_size, "QE report certification data")?,
    };
    let qe_report = qe.take(QE_REPORT_LEN, "QE report")?;
    let qe_report_sig = qe.take(64, "QE report signature")?;
    let auth_len = qe.u16("QE authentication data length")? as usize;
    let qe_auth = qe.take(auth_len, "QE authentication data")?;
    let inner_type = qe.u16("PCK certification data type")?;
    let inner_size = qe.u32("PCK certification data size")? as usize;
    let inner_data = qe.take(inner_size, "PCK certification data")?;

    // 1. Establish the PCK key.
    let (pck_key, pck_chain_verified) = match &policy.pck_pubkey {
        Some(k) => {
            let key = normalize_p256_pubkey(k)?;
            report.info(
                "PCK key",
                "caller-supplied key trusted directly, embedded chain not consulted",
            );
            (key, false)
        }
        None => {
            if inner_type != CERT_TYPE_PCK_CHAIN_PEM {
                return Err(Error::verification(format!(
                    "quote embeds certification data type {inner_type}, not a PCK chain (type 5); supply the PCK key explicitly"
                )));
            }
            (
                verify_pck_chain(inner_data, &policy.root_ca_pubkey, report)?,
                true,
            )
        }
    };

    // 2. PCK signs the QE report.
    verify_p256_raw(
        &pck_key,
        qe_report,
        qe_report_sig,
        "QE report under PCK key",
    )?;
    report.pass("QE report signature", "ECDSA P-256 valid under the PCK key");
    if qe_report[48] & 0x02 != 0 {
        return Err(Error::verification(
            "quoting enclave runs with the SGX DEBUG attribute",
        ));
    }

    // 3. QE report binds the attestation key.
    let mut h = Sha256::new();
    h.update(att_key_raw);
    h.update(qe_auth);
    let binding: [u8; 32] = h.finalize().into();
    let qe_report_data = &qe_report[320..384];
    if !ct_eq(&qe_report_data[..32], &binding) || qe_report_data[32..].iter().any(|&b| b != 0) {
        return Err(Error::verification(
            "QE report does not bind the attestation key (REPORT_DATA != SHA-256(key || auth data))",
        ));
    }
    report.pass(
        "QE report binds attestation key",
        "QE REPORT_DATA == SHA-256(attestation key || QE auth data)",
    );

    // 4. Attestation key signs header and TD report body.
    let att_key = normalize_p256_pubkey(att_key_raw)
        .map_err(|_| Error::verification("attestation key is not a valid P-256 point"))?;
    verify_p256_raw(
        &att_key,
        &quote[..SIGNED_LEN],
        quote_sig,
        "quote under attestation key",
    )?;
    report.pass(
        "Quote signature",
        "ECDSA P-256 valid over header + TD report body (632 bytes)",
    );

    // 5. TD policy.
    let td_attributes = &body[120..128];
    if td_attributes[0] & 0x01 != 0 {
        return Err(Error::verification(
            "TDATTRIBUTES.DEBUG is set: the trust domain is debuggable by the host",
        ));
    }
    report.pass(
        "TDATTRIBUTES.DEBUG == 0",
        format!("attributes {}", hex::encode(td_attributes)),
    );

    let mrtd = &body[136..184];
    match &policy.expected_mrtd {
        Some(expected) => {
            if !ct_eq(mrtd, expected) {
                return Err(Error::verification(format!(
                    "MRTD {} does not match the expected build measurement",
                    hex::encode(mrtd)
                )));
            }
            report.pass(
                "MRTD",
                format!("matches expected {}", short_hex(&hex::encode(mrtd))),
            );
        }
        None => report.warn("MRTD", format!("NOT pinned: {}", hex::encode(mrtd))),
    }
    let report_data = &body[520..584];
    match &policy.expected_report_data {
        Some(expected) => {
            if !ct_eq(report_data, expected) {
                return Err(Error::verification(
                    "REPORTDATA does not match the expected value",
                ));
            }
            report.pass("REPORTDATA", "matches expected value");
        }
        None => report.info("REPORTDATA", hex::encode(report_data)),
    }

    let h48 = |off: usize| hex::encode(&body[off..off + 48]);
    Ok(TdxSummary {
        tee_tcb_svn_hex: hex::encode(&body[0..16]),
        mrseam_hex: h48(16),
        td_attributes_hex: hex::encode(td_attributes),
        xfam_hex: hex::encode(&body[128..136]),
        mrtd_hex: hex::encode(mrtd),
        mrconfigid_hex: h48(184),
        mrowner_hex: h48(232),
        rtmr_hex: [h48(328), h48(376), h48(424), h48(472)],
        report_data_hex: hex::encode(report_data),
        qe_mrsigner_hex: hex::encode(&qe_report[128..160]),
        pck_chain_verified,
    })
}
