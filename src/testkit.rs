//! Ephemeral fixture generators for the self-test and the test suite.
//!
//! Everything here creates fresh random keys in memory, signs synthetic
//! artifacts in the exact production formats, and drops the keys. No key
//! material is embedded in this crate and nothing here can produce an
//! artifact that verifies under a production trust anchor.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer as _};
use rand_core::OsRng;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha384};

use crate::btlog::{compute_entry_sha512, BtLogDoc, BtLogEntry, BTLOG_SUITE};
use crate::ledger::{
    compute_cosign_hash, compute_entry_hash, cosign_pohi_payload, decision_pohi_payload,
    DecisionCosignature, DecisionLedgerEntry, ExportedDecisionLedger, LEDGER_DSA_CTX, LEDGER_SUITE,
};
use crate::manifest::canonical_assets_json;
use crate::mldsa::{
    PostQuantumSignature, ReleaseKey, PK_LEN, RELEASE_CTX, RELEASE_PAYLOAD_PREFIX,
    RELEASE_SIG_STANDARD, SIG_LEN,
};
use crate::pohi::{
    compute_challenge, compute_receipt_hash, PohiReceipt, COSE_ALG_ES256, POHI_DSA_CTX,
    POHI_SUITE_ID,
};
use crate::sevsnp::{report_data_v2, SevSnpBundle, SevSnpPolicy, MLKEM1024_EK_LEN, REPORT_LEN};
use crate::tdx::{TdxPolicy, INTEL_QE_VENDOR_ID, QE_REPORT_LEN};
use crate::util::{sha384_hex, sha512_hex, ZERO_SHA512_HEX};

// ---------------------------------------------------------------- ML-DSA-87

/// An in-memory ML-DSA-87 signing key.
pub struct MlDsaSigner {
    sk: ml_dsa_87::PrivateKey,
    pub public_key: Vec<u8>,
}

impl MlDsaSigner {
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_87::try_keygen().expect("ML-DSA-87 key generation");
        Self {
            sk,
            public_key: pk.into_bytes().to_vec(),
        }
    }

    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        self.sk
            .try_sign(msg, ctx)
            .expect("ML-DSA-87 signing")
            .to_vec()
    }
}

/// A stand-in for the release signing authority.
pub struct ReleaseSigner {
    signer: MlDsaSigner,
    pub key: ReleaseKey,
}

impl Default for ReleaseSigner {
    fn default() -> Self {
        Self::generate()
    }
}

impl ReleaseSigner {
    pub fn generate() -> Self {
        let signer = MlDsaSigner::generate();
        let key = ReleaseKey::from_bytes(signer.public_key.clone()).expect("fresh key is valid");
        Self { signer, key }
    }

    /// A `vellairn-pubkey.json` document for this key.
    pub fn pubkey_json(&self) -> String {
        let doc = json!({
            "organization": "Self-Test Authority",
            "purpose": "Ephemeral self-test release key",
            "standard": "NIST FIPS 204 ML-DSA-87 (NSA CNSA 2.0 Category 5)",
            "domainContext": "VELLAIRN-RELEASE-V1",
            "publicKeyBytes": PK_LEN,
            "signatureBytes": SIG_LEN,
            "fingerprintSha512Prefix": self.key.fingerprint,
            "publicKeyBase64": STANDARD.encode(&self.key.bytes),
        });
        serde_json::to_string_pretty(&doc).expect("JSON") + "\n"
    }

    /// Signs a 128-hex digest exactly the way the production signer does.
    pub fn sign_digest(&self, digest_hex: &str) -> PostQuantumSignature {
        let payload = format!("{RELEASE_PAYLOAD_PREFIX}{digest_hex}");
        let sig = self.signer.sign(payload.as_bytes(), RELEASE_CTX);
        PostQuantumSignature {
            standard: RELEASE_SIG_STANDARD.to_string(),
            domain_context: "VELLAIRN-RELEASE-V1".to_string(),
            signed_payload: payload,
            public_key_url: "https://vellairn.com/.well-known/vellairn-pubkey.json".to_string(),
            public_key_fingerprint: self.key.fingerprint.clone(),
            public_key_bytes: PK_LEN as u64,
            signature_bytes: SIG_LEN as u64,
            signature_base64: STANDARD.encode(sig),
        }
    }
}

// ------------------------------------------------------- manifest and btlog

/// Builds a signed `RELEASE_MANIFEST.json` over `(path, contents)` pairs.
pub fn build_manifest(signer: &ReleaseSigner, version: &str, assets: &[(&str, &[u8])]) -> String {
    let mut map = Map::new();
    let mut wasm = Value::Null;
    for (path, data) in assets {
        let meta = json!({
            "bytes": data.len(),
            "sha256": hex::encode(Sha256::digest(data)),
            "sri": format!("sha384-{}", STANDARD.encode(Sha384::digest(data))),
        });
        if path.ends_with(".wasm") {
            let mut w = Map::new();
            w.insert("path".into(), Value::String((*path).to_string()));
            for (k, v) in meta.as_object().expect("object") {
                w.insert(k.clone(), v.clone());
            }
            wasm = Value::Object(w);
        }
        map.insert((*path).to_string(), meta);
    }
    let digest = sha512_hex(canonical_assets_json(&map).as_bytes());
    let manifest = json!({
        "product": "Self-Test Product",
        "suite": "VELLAIRN-VCNSA2",
        "version": version,
        "algorithms": "ML-DSA-87 / SHA-512",
        "sriStampedTags": 0,
        "assetsCanonicalSha512": digest,
        "postQuantumSignature": signer.sign_digest(&digest),
        "wasmRuntime": wasm,
        "assets": map,
    });
    serde_json::to_string_pretty(&manifest).expect("JSON") + "\n"
}

/// One release to append to a synthetic transparency log.
#[derive(Debug, Clone)]
pub struct LogRelease {
    pub version: String,
    pub assets_canonical_sha512: String,
    pub wasm_sha256: String,
}

/// Deterministic sample releases; different `label`s give different histories.
pub fn sample_releases(count: usize, label: &str) -> Vec<LogRelease> {
    (0..count)
        .map(|i| LogRelease {
            version: format!("9.{i}.0"),
            assets_canonical_sha512: sha512_hex(format!("{label}-assets-{i}").as_bytes()),
            wasm_sha256: hex::encode(Sha256::digest(format!("{label}-wasm-{i}").as_bytes())),
        })
        .collect()
}

/// Builds a signed transparency log document.
pub fn build_btlog_doc(signer: &ReleaseSigner, releases: &[LogRelease]) -> BtLogDoc {
    let mut entries = Vec::with_capacity(releases.len());
    let mut prev = ZERO_SHA512_HEX.to_string();
    for (i, r) in releases.iter().enumerate() {
        let entry_sha512 = compute_entry_sha512(
            i as u64,
            &r.version,
            &r.assets_canonical_sha512,
            &r.wasm_sha256,
            &prev,
        );
        entries.push(BtLogEntry {
            sequence: i as u64,
            version: r.version.clone(),
            recorded_at: format!("2026-01-01T00:{:02}:{:02}.000Z", i / 60, i % 60),
            assets_canonical_sha512: r.assets_canonical_sha512.clone(),
            wasm_sha256: r.wasm_sha256.clone(),
            wasm_sri: String::new(),
            prev_entry_sha512: prev.clone(),
            post_quantum_signature: Some(signer.sign_digest(&entry_sha512)),
            entry_sha512: entry_sha512.clone(),
        });
        prev = entry_sha512;
    }
    let mut doc = BtLogDoc {
        organization: "Self-Test Authority".to_string(),
        suite: BTLOG_SUITE.to_string(),
        purpose: "Self-test transparency log".to_string(),
        public_key_url: String::new(),
        tree_size: 0,
        head_sequence: 0,
        head_entry_sha512: String::new(),
        head_assets_canonical_sha512: String::new(),
        head_wasm_sha256: String::new(),
        entries,
    };
    refresh_btlog_head(&mut doc);
    doc
}

/// Rewrites the head summary fields to describe the current final entry.
pub fn refresh_btlog_head(doc: &mut BtLogDoc) {
    doc.tree_size = doc.entries.len() as u64;
    if let Some(head) = doc.entries.last() {
        doc.head_sequence = head.sequence;
        doc.head_entry_sha512 = head.entry_sha512.clone();
        doc.head_assets_canonical_sha512 = head.assets_canonical_sha512.clone();
        doc.head_wasm_sha256 = head.wasm_sha256.clone();
    }
}

pub fn btlog_json(doc: &BtLogDoc) -> String {
    serde_json::to_string_pretty(doc).expect("JSON") + "\n"
}

// --------------------------------------------------------------- DER writer

/// Encodes one DER TLV.
pub fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(bytes);
    der(0x03, &v)
}

fn der_uint(be: &[u8]) -> Vec<u8> {
    let skip = be.iter().take_while(|b| **b == 0).count();
    let mut v = be[skip..].to_vec();
    if !v.first().is_some_and(|b| b & 0x80 == 0) {
        v.insert(0, 0);
    }
    der(0x02, &v)
}

const OID_RSA_ENCRYPTION: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
];
const OID_RSASSA_PSS: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A,
];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_SECP384R1: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

fn spki_rsa(key: &rsa::RsaPublicKey) -> Vec<u8> {
    use rsa::traits::PublicKeyParts;
    let rsa_key = der_seq(&[
        &der_uint(&key.n().to_bytes_be()),
        &der_uint(&key.e().to_bytes_be()),
    ]);
    der_seq(&[
        &der_seq(&[OID_RSA_ENCRYPTION, &[0x05, 0x00]]),
        &der_bit_string(&rsa_key),
    ])
}

fn spki_ec(curve_oid: &[u8], sec1: &[u8]) -> Vec<u8> {
    der_seq(&[
        &der_seq(&[OID_EC_PUBLIC_KEY, curve_oid]),
        &der_bit_string(sec1),
    ])
}

/// Builds a structurally valid X.509 v3 certificate with empty names.
fn build_cert(
    serial: u8,
    spki: &[u8],
    sig_alg_oid: &[u8],
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let sig_alg = der_seq(&[sig_alg_oid]);
    let empty = der_seq(&[]);
    let tbs = der_seq(&[
        &der(0xA0, &der(0x02, &[2])),
        &der(0x02, &[serial]),
        &sig_alg,
        &empty,
        &empty,
        &empty,
        spki,
    ]);
    let signature = sign(&tbs);
    der_seq(&[&tbs, &sig_alg, &der_bit_string(&signature)])
}

fn pem(der_bytes: &[u8]) -> String {
    let b64 = STANDARD.encode(der_bytes);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

// ------------------------------------------------------------- AMD SEV-SNP

/// A synthetic SEV-SNP platform: RSA root and intermediate, P-384 chip key.
pub struct SevSnpFixture {
    ark_sk: rsa::RsaPrivateKey,
    vcek_sk: p384::ecdsa::SigningKey,
    /// A fully valid bundle.
    pub bundle: SevSnpBundle,
    /// Policy pinned to this fixture's root and launch digest.
    pub policy: SevSnpPolicy,
}

fn rsa_pss_sign(sk: &rsa::RsaPrivateKey, msg: &[u8]) -> Vec<u8> {
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    let signer = rsa::pss::SigningKey::<Sha384>::new_with_salt_len(sk.clone(), 48);
    signer.sign_with_rng(&mut OsRng, msg).to_vec()
}

impl Default for SevSnpFixture {
    fn default() -> Self {
        Self::generate()
    }
}

impl SevSnpFixture {
    pub const MEASUREMENT: [u8; 48] = [0xA7; 48];

    pub fn generate() -> Self {
        // 2048-bit keys keep the self-test fast; the verifier is size-agnostic
        // and production AMD keys are 4096-bit.
        let ark_sk = rsa::RsaPrivateKey::new(&mut OsRng, 2048).expect("RSA key generation");
        let ask_sk = rsa::RsaPrivateKey::new(&mut OsRng, 2048).expect("RSA key generation");
        let vcek_sk = p384::ecdsa::SigningKey::random(&mut OsRng);
        let vcek_point = vcek_sk.verifying_key().to_encoded_point(false);

        let ark_der = build_cert(
            1,
            &spki_rsa(&ark_sk.to_public_key()),
            OID_RSASSA_PSS,
            |tbs| rsa_pss_sign(&ark_sk, tbs),
        );
        let ask_der = build_cert(
            2,
            &spki_rsa(&ask_sk.to_public_key()),
            OID_RSASSA_PSS,
            |tbs| rsa_pss_sign(&ark_sk, tbs),
        );
        let vcek_der = build_cert(
            3,
            &spki_ec(OID_SECP384R1, vcek_point.as_bytes()),
            OID_RSASSA_PSS,
            |tbs| rsa_pss_sign(&ask_sk, tbs),
        );

        let x25519_pk = [0x33u8; 32];
        let mlkem1024_ek = vec![0x77u8; MLKEM1024_EK_LEN];
        let binary_sha512 = [0x5Cu8; 64];
        let policy = SevSnpPolicy {
            ark_sha384_hex: sha384_hex(&ark_der),
            allowed_measurements: vec![Self::MEASUREMENT],
            require_amd_chain: true,
            allow_v1_report_data: false,
        };
        let mut fixture = Self {
            ark_sk,
            vcek_sk,
            bundle: SevSnpBundle {
                report: Vec::new(),
                vcek_der,
                ask_der: Some(ask_der),
                ark_der: Some(ark_der),
                x25519_pk,
                mlkem1024_ek,
                binary_sha512: Some(binary_sha512),
            },
            policy,
        };
        fixture.bundle.report = fixture.signed_report(|_| {});
        fixture
    }

    /// Builds a report bound to the fixture keys, lets `edit` change any
    /// field, then signs it with the chip key (so policy checks, not the
    /// signature check, are what must catch the edit).
    pub fn signed_report(&self, edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let b = &self.bundle;
        let mut r = vec![0u8; REPORT_LEN];
        r[0x00..0x04].copy_from_slice(&5u32.to_le_bytes());
        r[0x08..0x10].copy_from_slice(&0x30000u64.to_le_bytes());
        r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
        let tcb: u64 = 4 | (27 << 48) | (219 << 56);
        r[0x38..0x40].copy_from_slice(&tcb.to_le_bytes());
        r[0x40..0x48].copy_from_slice(&3u64.to_le_bytes());
        let rd = report_data_v2(
            &b.x25519_pk,
            &b.mlkem1024_ek,
            b.binary_sha512
                .as_ref()
                .expect("fixture publishes a binary hash"),
        );
        r[0x50..0x90].copy_from_slice(&rd);
        r[0x90..0xC0].copy_from_slice(&Self::MEASUREMENT);
        r[0x1A0..0x1E0].copy_from_slice(&[0xAB; 64]);
        edit(&mut r);
        self.sign_report(&mut r);
        r
    }

    /// Signs `report[0..0x2A0]` in place with the chip key.
    pub fn sign_report(&self, report: &mut [u8]) {
        use p384::ecdsa::signature::Signer;
        let sig: p384::ecdsa::Signature = self.vcek_sk.sign(&report[..0x2A0]);
        let (r_be, s_be) = sig.split_bytes();
        for i in 0..48 {
            report[0x2A0 + i] = r_be[47 - i];
            report[0x2E8 + i] = s_be[47 - i];
        }
    }

    /// A VCEK certificate for the same chip key that the ASK never issued.
    pub fn vcek_not_issued_by_ask(&self) -> Vec<u8> {
        let point = self.vcek_sk.verifying_key().to_encoded_point(false);
        build_cert(
            9,
            &spki_ec(OID_SECP384R1, point.as_bytes()),
            OID_RSASSA_PSS,
            |tbs| rsa_pss_sign(&self.ark_sk, tbs),
        )
    }

    /// Serializes a bundle in the live relay `/public-config` shape.
    pub fn public_config_json(bundle: &SevSnpBundle) -> String {
        let mut att = Map::new();
        att.insert("architecture".into(), json!("AMD_EPYC_MILAN_SEV_SNP"));
        att.insert("reportB64".into(), json!(STANDARD.encode(&bundle.report)));
        att.insert(
            "vcekDerB64".into(),
            json!(STANDARD.encode(&bundle.vcek_der)),
        );
        if let Some(ask) = &bundle.ask_der {
            att.insert("askDerB64".into(), json!(STANDARD.encode(ask)));
        }
        if let Some(ark) = &bundle.ark_der {
            att.insert("arkDerB64".into(), json!(STANDARD.encode(ark)));
        }
        let doc = json!({
            "suite": "VELLAIRN-VCNSA2",
            "hop2PublicKeyHex": hex::encode(bundle.x25519_pk),
            "hop2Mlkem1024EkB64": STANDARD.encode(&bundle.mlkem1024_ek),
            "hop2BinarySha512Hex": bundle.binary_sha512.map(hex::encode).unwrap_or_default(),
            "sevSnpAttestation": att,
        });
        serde_json::to_string(&doc).expect("JSON")
    }
}

// ---------------------------------------------------------------- Intel TDX

/// Fields of a synthetic TDX quote that tests may vary.
#[derive(Debug, Clone)]
pub struct TdxQuoteParams {
    pub td_attributes: [u8; 8],
    pub mrtd: [u8; 48],
    pub report_data: [u8; 64],
    /// Make the QE report commit to a different attestation key.
    pub break_qe_binding: bool,
}

impl Default for TdxQuoteParams {
    fn default() -> Self {
        Self {
            td_attributes: [0, 0, 0, 0x10, 0, 0, 0, 0],
            mrtd: [0x4D; 48],
            report_data: [0x52; 64],
            break_qe_binding: false,
        }
    }
}

/// A synthetic TDX platform: P-256 root, intermediate, PCK and attestation keys.
pub struct TdxFixture {
    pck_sk: p256::ecdsa::SigningKey,
    att_sk: p256::ecdsa::SigningKey,
    chain_pem: String,
    /// Policy anchored at this fixture's root key.
    pub policy: TdxPolicy,
}

fn p256_point(sk: &p256::ecdsa::SigningKey) -> Vec<u8> {
    sk.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn p256_sign_der(sk: &p256::ecdsa::SigningKey, msg: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let sig: p256::ecdsa::Signature = sk.sign(msg);
    sig.to_der().as_bytes().to_vec()
}

fn p256_sign_raw(sk: &p256::ecdsa::SigningKey, msg: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let sig: p256::ecdsa::Signature = sk.sign(msg);
    sig.to_bytes().to_vec()
}

impl Default for TdxFixture {
    fn default() -> Self {
        Self::generate()
    }
}

impl TdxFixture {
    pub fn generate() -> Self {
        let root_sk = p256::ecdsa::SigningKey::random(&mut OsRng);
        let inter_sk = p256::ecdsa::SigningKey::random(&mut OsRng);
        let pck_sk = p256::ecdsa::SigningKey::random(&mut OsRng);
        let att_sk = p256::ecdsa::SigningKey::random(&mut OsRng);
        let cert =
            |serial: u8, subject: &p256::ecdsa::SigningKey, issuer: &p256::ecdsa::SigningKey| {
                build_cert(
                    serial,
                    &spki_ec(OID_PRIME256V1, &p256_point(subject)),
                    OID_ECDSA_SHA256,
                    |tbs| p256_sign_der(issuer, tbs),
                )
            };
        let chain_pem = [
            pem(&cert(3, &pck_sk, &inter_sk)),
            pem(&cert(2, &inter_sk, &root_sk)),
            pem(&cert(1, &root_sk, &root_sk)),
        ]
        .concat();
        let policy = TdxPolicy {
            root_ca_pubkey: p256_point(&root_sk),
            pck_pubkey: None,
            expected_mrtd: None,
            expected_report_data: None,
        };
        Self {
            pck_sk,
            att_sk,
            chain_pem,
            policy,
        }
    }

    pub fn pck_pubkey(&self) -> Vec<u8> {
        p256_point(&self.pck_sk)
    }

    /// Builds a fully signed v4 quote.
    pub fn build_quote(&self, p: &TdxQuoteParams) -> Vec<u8> {
        let mut q = Vec::with_capacity(4096);
        q.extend_from_slice(&4u16.to_le_bytes());
        q.extend_from_slice(&2u16.to_le_bytes());
        q.extend_from_slice(&0x81u32.to_le_bytes());
        q.extend_from_slice(&[0u8; 4]);
        q.extend_from_slice(&INTEL_QE_VENDOR_ID);
        q.extend_from_slice(&[0u8; 20]);

        let mut body = vec![0u8; 584];
        body[0..16].copy_from_slice(&[0x05; 16]);
        body[16..64].copy_from_slice(&[0x5E; 48]);
        body[120..128].copy_from_slice(&p.td_attributes);
        body[128..136].copy_from_slice(&[0xE7, 0x02, 0x06, 0, 0, 0, 0, 0]);
        body[136..184].copy_from_slice(&p.mrtd);
        body[520..584].copy_from_slice(&p.report_data);
        q.extend_from_slice(&body);

        let quote_sig = p256_sign_raw(&self.att_sk, &q);
        let att_key = &p256_point(&self.att_sk)[1..];
        let qe_auth = [0xA1u8; 32];

        let mut qe_report = vec![0u8; QE_REPORT_LEN];
        qe_report[128..160].copy_from_slice(&[0x8C; 32]);
        let mut h = Sha256::new();
        if p.break_qe_binding {
            h.update([0u8; 64]);
        } else {
            h.update(att_key);
        }
        h.update(qe_auth);
        qe_report[320..352].copy_from_slice(&h.finalize());
        let qe_report_sig = p256_sign_raw(&self.pck_sk, &qe_report);

        let mut qe_cert = Vec::new();
        qe_cert.extend_from_slice(&qe_report);
        qe_cert.extend_from_slice(&qe_report_sig);
        qe_cert.extend_from_slice(&(qe_auth.len() as u16).to_le_bytes());
        qe_cert.extend_from_slice(&qe_auth);
        qe_cert.extend_from_slice(&5u16.to_le_bytes());
        qe_cert.extend_from_slice(&(self.chain_pem.len() as u32).to_le_bytes());
        qe_cert.extend_from_slice(self.chain_pem.as_bytes());

        let mut sig_data = Vec::new();
        sig_data.extend_from_slice(&quote_sig);
        sig_data.extend_from_slice(att_key);
        sig_data.extend_from_slice(&6u16.to_le_bytes());
        sig_data.extend_from_slice(&(qe_cert.len() as u32).to_le_bytes());
        sig_data.extend_from_slice(&qe_cert);

        q.extend_from_slice(&(sig_data.len() as u32).to_le_bytes());
        q.extend_from_slice(&sig_data);
        q
    }
}

// ---------------------------------------------------------- decision ledger

/// A synthetic war-room seat.
pub struct Operator {
    pub id: String,
    pub name: String,
    pub role: String,
    signer: MlDsaSigner,
    pub vk_b64: String,
}

impl Operator {
    pub fn generate(id: &str, name: &str, role: &str) -> Self {
        let signer = MlDsaSigner::generate();
        let vk_b64 = URL_SAFE_NO_PAD.encode(&signer.public_key);
        Self {
            id: id.to_string(),
            name: name.to_string(),
            role: role.to_string(),
            signer,
            vk_b64,
        }
    }
}

/// A synthetic incident room with two seats and one FIDO2 authenticator.
pub struct LedgerFixture {
    pub room_id_hex: String,
    pub commander: Operator,
    pub counsel: Operator,
    authenticator: p256::ecdsa::SigningKey,
}

impl Default for LedgerFixture {
    fn default() -> Self {
        Self::generate()
    }
}

impl LedgerFixture {
    pub fn generate() -> Self {
        Self {
            room_id_hex: "00112233445566778899aabbccddeeff".to_string(),
            commander: Operator::generate("op-commander", "Incident Commander", "Commander"),
            counsel: Operator::generate("op-counsel", "General Counsel", "Counsel"),
            authenticator: p256::ecdsa::SigningKey::random(&mut OsRng),
        }
    }

    /// Mints a receipt for `payload`, signed by the synthetic authenticator
    /// and co-signed by `op`.
    pub fn pohi_receipt(
        &self,
        op: &Operator,
        action_kind: &str,
        payload: &[u8],
        timestamp_ms: u64,
    ) -> PohiReceipt {
        let payload_sha512_hex = sha512_hex(payload);
        let challenge = compute_challenge(
            action_kind,
            &payload_sha512_hex,
            &self.room_id_hex,
            1,
            timestamp_ms,
        );
        let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
        let mut auth_data = Sha256::digest(b"vellairn.com").to_vec();
        auth_data.push(0x05); // User Present + User Verified
        auth_data.extend_from_slice(&7u32.to_be_bytes());
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": "https://vellairn.com",
        }))
        .expect("JSON");
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let fido2_sig = p256_sign_der(&self.authenticator, &signed);

        let mut receipt = PohiReceipt {
            suite: POHI_SUITE_ID.to_string(),
            action_kind: action_kind.to_string(),
            action_summary: "self-test action".to_string(),
            payload_sha512_hex,
            context_id: self.room_id_hex.clone(),
            epoch: 1,
            timestamp_ms,
            expected_challenge_b64: challenge_b64,
            cose_alg: COSE_ALG_ES256,
            authenticator_pk_b64: URL_SAFE_NO_PAD.encode(p256_point(&self.authenticator)),
            aaguid_uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            silicon_class: "Self-Test Authenticator".to_string(),
            auth_data_b64: URL_SAFE_NO_PAD.encode(&auth_data),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(&client_data),
            fido2_signature_b64: URL_SAFE_NO_PAD.encode(&fido2_sig),
            user_present: true,
            user_verified: true,
            device_bound_silicon: true,
            sign_count: 7,
            trusted_hid_event: true,
            webdriver_clean: true,
            receipt_hash_sha512_hex: String::new(),
            signer_mldsa87_vk_b64: op.vk_b64.clone(),
            mldsa87_signature_b64: String::new(),
        };
        self.reseal_receipt(op, &mut receipt);
        receipt
    }

    /// Recomputes the receipt hash and ML-DSA-87 co-signature after an edit.
    pub fn reseal_receipt(&self, op: &Operator, receipt: &mut PohiReceipt) {
        receipt.receipt_hash_sha512_hex = compute_receipt_hash(receipt);
        receipt.mldsa87_signature_b64 = URL_SAFE_NO_PAD.encode(
            op.signer
                .sign(receipt.receipt_hash_sha512_hex.as_bytes(), POHI_DSA_CTX),
        );
    }

    /// Creates a signed decision by `op` that follows `prev`.
    pub fn decision(
        &self,
        op: &Operator,
        prev: Option<&DecisionLedgerEntry>,
        text: &str,
        with_pohi: bool,
    ) -> DecisionLedgerEntry {
        let index = prev.map_or(0, |p| p.index + 1);
        let mut e = DecisionLedgerEntry {
            index,
            epoch: 1,
            timestamp_ms: 1_800_000_000_000 + u64::from(index) * 1000,
            author_id: op.id.clone(),
            author_name: op.name.clone(),
            author_role: op.role.clone(),
            decision_text: text.to_string(),
            action_owner: "SOC Lead".to_string(),
            governance_mode: "LegalHold".to_string(),
            hardware_fido2_bound: with_pohi,
            fido2_digest_hex: hex::encode(Sha256::digest(text.as_bytes())),
            pohi_receipt: None,
            prev_hash_hex: prev.map_or(ZERO_SHA512_HEX.to_string(), |p| p.entry_hash_hex.clone()),
            entry_hash_hex: String::new(),
            signer_mldsa87_vk_b64: op.vk_b64.clone(),
            mldsa87_signature_b64: String::new(),
            cosignatures: Vec::new(),
        };
        if with_pohi {
            let payload = decision_pohi_payload(&e);
            e.pohi_receipt =
                Some(self.pohi_receipt(op, "DECISION", payload.as_bytes(), e.timestamp_ms));
        }
        self.reseal_decision(op, &mut e);
        e
    }

    /// Recomputes the entry hash and author signature after an edit.
    pub fn reseal_decision(&self, op: &Operator, e: &mut DecisionLedgerEntry) {
        e.entry_hash_hex = compute_entry_hash(&self.room_id_hex, e);
        e.mldsa87_signature_b64 =
            URL_SAFE_NO_PAD.encode(op.signer.sign(e.entry_hash_hex.as_bytes(), LEDGER_DSA_CTX));
    }

    /// Creates a co-signature by `op` over `entry`.
    pub fn cosign(
        &self,
        op: &Operator,
        entry: &DecisionLedgerEntry,
        with_pohi: bool,
    ) -> DecisionCosignature {
        let mut c = DecisionCosignature {
            entry_index: entry.index,
            epoch: 1,
            timestamp_ms: entry.timestamp_ms + 500,
            cosigner_id: op.id.clone(),
            cosigner_name: op.name.clone(),
            cosigner_role: op.role.clone(),
            hardware_fido2_bound: with_pohi,
            fido2_digest_hex: hex::encode(Sha256::digest(entry.entry_hash_hex.as_bytes())),
            pohi_receipt: None,
            cosign_hash_hex: String::new(),
            signer_mldsa87_vk_b64: op.vk_b64.clone(),
            mldsa87_signature_b64: String::new(),
        };
        if with_pohi {
            let payload = cosign_pohi_payload(entry.index, &entry.entry_hash_hex);
            c.pohi_receipt =
                Some(self.pohi_receipt(op, "DECISION_COSIGN", payload.as_bytes(), c.timestamp_ms));
        }
        c.cosign_hash_hex =
            compute_cosign_hash(&self.room_id_hex, entry.index, &entry.entry_hash_hex, &c);
        c.mldsa87_signature_b64 =
            URL_SAFE_NO_PAD.encode(op.signer.sign(c.cosign_hash_hex.as_bytes(), LEDGER_DSA_CTX));
        c
    }

    pub fn ledger(&self, entries: Vec<DecisionLedgerEntry>) -> ExportedDecisionLedger {
        ExportedDecisionLedger {
            suite: LEDGER_SUITE.to_string(),
            algorithms: "ML-DSA-87 / SHA-512".to_string(),
            room_id_hex: self.room_id_hex.clone(),
            room_title: "Self-Test Incident".to_string(),
            governance_mode: "LegalHold".to_string(),
            exported_at_ms: 1_800_000_100_000,
            entries,
        }
    }

    /// Two decisions, each co-signed by counsel; the first carries FIDO2
    /// receipts for both the author and the co-signer.
    pub fn four_eyes_ledger(&self) -> ExportedDecisionLedger {
        let mut d0 = self.decision(
            &self.commander,
            None,
            "Isolate the domain controllers",
            true,
        );
        d0.cosignatures.push(self.cosign(&self.counsel, &d0, true));
        let mut d1 = self.decision(
            &self.commander,
            Some(&d0),
            "Notify the regulator within 72 hours",
            false,
        );
        d1.cosignatures.push(self.cosign(&self.counsel, &d1, false));
        self.ledger(vec![d0, d1])
    }
}

pub fn ledger_json(ledger: &ExportedDecisionLedger) -> String {
    serde_json::to_string_pretty(ledger).expect("JSON") + "\n"
}
