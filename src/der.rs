//! Minimal, bounds-checked ASN.1 DER and X.509 handling.
//!
//! Only what certificate-chain verification needs: a strict TLV reader, an
//! RFC 5280 certificate splitter (TBS, SPKI, signature), PEM decoding, and
//! signature checks for the two chain flavours used by silicon vendors
//! (AMD: RSASSA-PSS with SHA-384, Intel: ECDSA P-256 with SHA-256).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use p256::ecdsa::signature::Verifier as _;
use sha2::Sha384;

use crate::util::{sha256_hex, sha384_hex};
use crate::{Error, Result};

/// One decoded DER element.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// Header plus value.
    pub full: &'a [u8],
    pub value: &'a [u8],
    /// Bytes following this element.
    pub rest: &'a [u8],
}

/// Reads one DER TLV. Rejects indefinite, oversized and non-minimal lengths.
pub fn read_tlv(input: &[u8]) -> Result<Tlv<'_>> {
    if input.len() < 2 {
        return Err(Error::input("truncated ASN.1 DER header"));
    }
    let tag = input[0];
    if tag & 0x1F == 0x1F {
        return Err(Error::input("multi-byte ASN.1 tags are not supported"));
    }
    let first = input[1];
    let (hdr, len) = if first & 0x80 == 0 {
        (2usize, first as usize)
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(Error::input("invalid ASN.1 DER length octets"));
        }
        let mut len = 0usize;
        for b in &input[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        if input[2] == 0 || len < 0x80 {
            return Err(Error::input("non-minimal ASN.1 DER length"));
        }
        (2 + n, len)
    };
    let total = hdr
        .checked_add(len)
        .ok_or_else(|| Error::input("ASN.1 DER length overflow"))?;
    if input.len() < total {
        return Err(Error::input("ASN.1 DER element exceeds buffer"));
    }
    Ok(Tlv {
        tag,
        full: &input[..total],
        value: &input[hdr..total],
        rest: &input[total..],
    })
}

fn expect_tag<'a>(input: &'a [u8], tag: u8, what: &str) -> Result<Tlv<'a>> {
    let tlv = read_tlv(input)?;
    if tlv.tag != tag {
        return Err(Error::input(format!(
            "X.509 {what}: expected tag 0x{tag:02x}, found 0x{:02x}",
            tlv.tag
        )));
    }
    Ok(tlv)
}

/// The parts of a certificate that chain verification needs.
#[derive(Debug, Clone)]
pub struct X509Parts {
    /// Complete `tbsCertificate` TLV (the signed bytes).
    pub tbs: Vec<u8>,
    /// Complete `subjectPublicKeyInfo` TLV.
    pub spki: Vec<u8>,
    /// Contents of the `subjectPublicKey` BIT STRING, without the pad octet.
    pub public_key: Vec<u8>,
    /// Contents of the `signatureValue` BIT STRING, without the pad octet.
    pub signature: Vec<u8>,
    /// `SHA-384` of the whole certificate, hex.
    pub sha384_hex: String,
    /// `SHA-256` of the whole certificate, hex.
    pub sha256_hex: String,
}

/// Splits one DER X.509 certificate. Trailing bytes are rejected.
pub fn parse_x509(cert_der: &[u8]) -> Result<X509Parts> {
    let outer = expect_tag(cert_der, 0x30, "certificate")?;
    if !outer.rest.is_empty() {
        return Err(Error::input("trailing bytes after X.509 certificate"));
    }
    let tbs = expect_tag(outer.value, 0x30, "tbsCertificate")?;
    let sig_alg = expect_tag(tbs.rest, 0x30, "signatureAlgorithm")?;
    let sig = expect_tag(sig_alg.rest, 0x03, "signatureValue")?;
    if !sig.rest.is_empty() || sig.value.is_empty() || sig.value[0] != 0 {
        return Err(Error::input(
            "X.509 signatureValue must be a byte-aligned BIT STRING",
        ));
    }

    let mut cur = tbs.value;
    let first = read_tlv(cur)?;
    if first.tag == 0xA0 {
        cur = first.rest;
    }
    // serialNumber, signature, issuer, validity, subject
    for (tag, what) in [
        (0x02u8, "serialNumber"),
        (0x30, "signature"),
        (0x30, "issuer"),
        (0x30, "validity"),
        (0x30, "subject"),
    ] {
        cur = expect_tag(cur, tag, what)?.rest;
    }
    let spki = expect_tag(cur, 0x30, "subjectPublicKeyInfo")?;
    let alg = expect_tag(spki.value, 0x30, "SPKI algorithm")?;
    let key = expect_tag(alg.rest, 0x03, "subjectPublicKey")?;
    if !key.rest.is_empty() || key.value.is_empty() || key.value[0] != 0 {
        return Err(Error::input(
            "X.509 subjectPublicKey must be a byte-aligned BIT STRING",
        ));
    }

    Ok(X509Parts {
        tbs: tbs.full.to_vec(),
        spki: spki.full.to_vec(),
        public_key: key.value[1..].to_vec(),
        signature: sig.value[1..].to_vec(),
        sha384_hex: sha384_hex(cert_der),
        sha256_hex: sha256_hex(cert_der),
    })
}

/// Decodes every `CERTIFICATE` block in a PEM bundle, in order.
pub fn pem_certificates(text: &str) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = after
            .find(END)
            .ok_or_else(|| Error::input("unterminated PEM certificate block"))?;
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = STANDARD
            .decode(body)
            .map_err(|_| Error::input("invalid base64 inside PEM certificate block"))?;
        out.push(der);
        rest = &after[end + END.len()..];
    }
    Ok(out)
}

/// Accepts a certificate file that is either raw DER or PEM (first block).
pub fn certificate_from_file_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.first() == Some(&0x30) {
        return Ok(raw.to_vec());
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| Error::input("certificate is neither DER nor PEM"))?;
    pem_certificates(text)?
        .into_iter()
        .next()
        .ok_or_else(|| Error::input("no CERTIFICATE block found in PEM input"))
}

/// Extracts `(modulus, exponent)` big-endian bytes from an RSA `subjectPublicKey`.
fn rsa_public_key(public_key: &[u8]) -> Result<rsa::RsaPublicKey> {
    let seq = expect_tag(public_key, 0x30, "RSAPublicKey")?;
    let n = expect_tag(seq.value, 0x02, "RSA modulus")?;
    let e = expect_tag(n.rest, 0x02, "RSA exponent")?;
    if !seq.rest.is_empty() || !e.rest.is_empty() {
        return Err(Error::input("trailing bytes in RSAPublicKey"));
    }
    rsa::RsaPublicKey::new(
        rsa::BigUint::from_bytes_be(n.value),
        rsa::BigUint::from_bytes_be(e.value),
    )
    .map_err(|_| Error::verification("certificate carries an unacceptable RSA public key"))
}

/// Verifies `cert` was signed by `issuer` using RSASSA-PSS, SHA-384, MGF1
/// SHA-384 and a 48-byte salt (the profile AMD uses for ARK and ASK).
pub fn verify_cert_rsa_pss_sha384(cert: &X509Parts, issuer: &X509Parts) -> Result<()> {
    let key = rsa_public_key(&issuer.public_key)?;
    let vk = rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(key, 48);
    let sig = rsa::pss::Signature::try_from(cert.signature.as_slice())
        .map_err(|_| Error::verification("malformed RSA-PSS certificate signature"))?;
    rsa::signature::Verifier::verify(&vk, &cert.tbs, &sig)
        .map_err(|_| Error::verification("RSA-PSS SHA-384 certificate signature is INVALID"))
}

/// Verifies `cert` was signed by the P-256 key `issuer_sec1` (65-byte
/// uncompressed point) using ECDSA with SHA-256 and a DER signature.
pub fn verify_cert_ecdsa_p256_sha256(cert: &X509Parts, issuer_sec1: &[u8]) -> Result<()> {
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(issuer_sec1)
        .map_err(|_| Error::verification("issuer key is not a valid P-256 point"))?;
    let sig = p256::ecdsa::Signature::from_der(&cert.signature)
        .map_err(|_| Error::verification("malformed ECDSA certificate signature"))?;
    vk.verify(&cert.tbs, &sig)
        .map_err(|_| Error::verification("ECDSA P-256 certificate signature is INVALID"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_reader_rejects_malformed_lengths() {
        assert!(read_tlv(&[0x30]).is_err());
        assert!(read_tlv(&[0x30, 0x05, 0x00]).is_err());
        assert!(read_tlv(&[0x30, 0x80]).is_err());
        assert!(read_tlv(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).is_err());
        assert!(read_tlv(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_err());
        let ok = read_tlv(&[0x04, 0x02, 0xAA, 0xBB, 0xCC]).unwrap();
        assert_eq!(ok.value, &[0xAA, 0xBB]);
        assert_eq!(ok.rest, &[0xCC]);
    }

    #[test]
    fn pem_decoding_handles_bundles_and_garbage() {
        let pem = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\nx\n-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certificates(pem).unwrap().len(), 2);
        assert!(pem_certificates("-----BEGIN CERTIFICATE-----\nMAA=").is_err());
        assert!(certificate_from_file_bytes(b"not a cert").is_err());
        assert!(parse_x509(&[0x30, 0x00]).is_err());
    }
}
