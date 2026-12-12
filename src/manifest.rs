//! `RELEASE_MANIFEST.json` verification.
//!
//! Production format (written by the release sealer at build time):
//!
//! ```text
//! {
//!   "product": "...", "suite": "VELLAIRN-VCNSA2", "version": "...",
//!   "assetsCanonicalSha512": "<128 hex>",
//!   "postQuantumSignature": { ...ML-DSA-87 signature block... },
//!   "wasmRuntime": { "path": "/assets/x.wasm", "bytes": N, "sha256": "..", "sri": ".." },
//!   "assets": { "/path": { "bytes": N, "sha256": "<64 hex>", "sri": "sha384-<b64>" }, ... }
//! }
//! ```
//!
//! `assetsCanonicalSha512` is `SHA-512` over the compact JSON serialization of
//! the `assets` object in document order. The ML-DSA-87 signature covers the
//! string `VELLAIRN-RELEASE-MANIFEST-V1|<assetsCanonicalSha512>`. Every other
//! top-level field is descriptive and is NOT covered by the signature.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384};

use crate::mldsa::{verify_release_signature, PostQuantumSignature, ReleaseKey};
use crate::report::Report;
use crate::util::{ct_eq, is_lower_hex, sha512_hex, short_hex};
use crate::{Error, Result};

/// Files the sealer deliberately leaves out of the asset map because they are
/// written after (and describe) the sealed asset set.
pub const UNSEALED_PATHS: [&str; 2] = [
    "/RELEASE_MANIFEST.json",
    "/.well-known/vellairn-transparency-log.json",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSummary {
    pub suite: String,
    pub version: String,
    pub asset_count: usize,
    pub total_bytes: u64,
    pub assets_canonical_sha512: String,
    pub wasm_sha256: Option<String>,
    pub key_fingerprint: String,
    pub dist_files_verified: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AssetRecord {
    bytes: u64,
    sha256: String,
    sri: String,
}

/// Compact JSON of the asset map in document order: the exact bytes that are
/// hashed into `assetsCanonicalSha512`.
pub fn canonical_assets_json(assets: &Map<String, Value>) -> String {
    serde_json::to_string(assets).expect("JSON map serialization cannot fail")
}

fn parse_asset(path: &str, v: &Value) -> Result<AssetRecord> {
    let bad = |why: &str| Error::verification(format!("asset {path}: {why}"));
    let obj = v.as_object().ok_or_else(|| bad("entry is not an object"))?;
    let bytes = obj
        .get("bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("missing integer bytes"))?;
    let sha256 = obj
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("missing sha256"))?;
    let sri = obj
        .get("sri")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("missing sri"))?;
    if !is_lower_hex(sha256, 64) {
        return Err(bad("sha256 is not 64 lowercase hex characters"));
    }
    let sri_ok = sri
        .strip_prefix("sha384-")
        .and_then(|b| STANDARD.decode(b).ok())
        .is_some_and(|d| d.len() == 48);
    if !sri_ok {
        return Err(bad("sri is not a sha384 Subresource Integrity value"));
    }
    Ok(AssetRecord {
        bytes,
        sha256: sha256.to_string(),
        sri: sri.to_string(),
    })
}

/// Maps a manifest path such as `/assets/app.js` to a file under `dist`,
/// refusing anything that could escape the directory.
fn resolve_asset_path(dist: &Path, rel: &str) -> Result<PathBuf> {
    let stripped = rel.strip_prefix('/').ok_or_else(|| {
        Error::verification(format!("asset path {rel} does not start with a slash"))
    })?;
    let p = Path::new(stripped);
    if stripped.is_empty()
        || stripped.contains('\\')
        || !p.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(Error::verification(format!(
            "asset path {rel} is not a plain relative path"
        )));
    }
    Ok(dist.join(p))
}

fn walk(
    dir: &Path,
    base: &Path,
    files: &mut BTreeSet<String>,
    odd: &mut Vec<String>,
) -> Result<()> {
    let rd = fs::read_dir(dir)
        .map_err(|e| Error::input(format!("cannot read directory {}: {e}", dir.display())))?;
    for entry in rd {
        let entry = entry.map_err(|e| Error::input(format!("directory walk failed: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| Error::input(format!("cannot stat {}: {e}", path.display())))?;
        let rel = path
            .strip_prefix(base)
            .ok()
            .map(|r| {
                let parts: Vec<String> = r
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                format!("/{}", parts.join("/"))
            })
            .unwrap_or_default();
        if meta.is_dir() {
            walk(&path, base, files, odd)?;
        } else if meta.is_file() {
            files.insert(rel);
        } else {
            odd.push(rel);
        }
    }
    Ok(())
}

fn verify_dist(
    dist: &Path,
    assets: &[(String, AssetRecord)],
    report: &mut Report,
) -> Result<usize> {
    for (rel, expected) in assets {
        let file = resolve_asset_path(dist, rel)?;
        let meta = fs::symlink_metadata(&file).map_err(|_| {
            Error::verification(format!(
                "asset {rel} is listed in the manifest but missing on disk"
            ))
        })?;
        if !meta.is_file() {
            return Err(Error::verification(format!(
                "asset {rel} is not a regular file on disk"
            )));
        }
        let data = fs::read(&file)
            .map_err(|e| Error::input(format!("cannot read {}: {e}", file.display())))?;
        if data.len() as u64 != expected.bytes {
            return Err(Error::verification(format!(
                "asset {rel}: size {} on disk, manifest says {}",
                data.len(),
                expected.bytes
            )));
        }
        let sha256 = hex::encode(Sha256::digest(&data));
        if !ct_eq(sha256.as_bytes(), expected.sha256.as_bytes()) {
            return Err(Error::verification(format!(
                "asset {rel}: SHA-256 on disk is {sha256}, manifest says {}",
                expected.sha256
            )));
        }
        let sri = format!("sha384-{}", STANDARD.encode(Sha384::digest(&data)));
        if !ct_eq(sri.as_bytes(), expected.sri.as_bytes()) {
            return Err(Error::verification(format!(
                "asset {rel}: SHA-384 SRI on disk does not match the manifest"
            )));
        }
    }
    report.pass(
        "Asset bytes on disk",
        format!("{} files match size, SHA-256 and SHA-384 SRI", assets.len()),
    );

    let mut on_disk = BTreeSet::new();
    let mut odd = Vec::new();
    walk(dist, dist, &mut on_disk, &mut odd)?;
    let listed: BTreeSet<&str> = assets.iter().map(|(p, _)| p.as_str()).collect();
    let unlisted: Vec<&String> = on_disk
        .iter()
        .filter(|p| !listed.contains(p.as_str()) && !UNSEALED_PATHS.contains(&p.as_str()))
        .collect();
    if let Some(first) = unlisted.first() {
        return Err(Error::verification(format!(
            "{} file(s) on disk are not covered by the signed manifest, first: {first}",
            unlisted.len()
        )));
    }
    report.pass(
        "No unsigned files on disk",
        "every regular file is covered by the signed asset map",
    );
    if !odd.is_empty() {
        report.warn(
            "Non-regular directory entries",
            format!(
                "{} symlink or special entries ignored, first: {}",
                odd.len(),
                odd[0]
            ),
        );
    }
    Ok(assets.len())
}

/// Verifies a release manifest against `key`. When `dist_dir` is given, every
/// listed asset is re-hashed from disk and unlisted files are rejected.
pub fn verify_manifest(
    json: &str,
    key: &ReleaseKey,
    dist_dir: Option<&Path>,
    report: &mut Report,
) -> Result<ManifestSummary> {
    let doc: Value = serde_json::from_str(json)
        .map_err(|e| Error::input(format!("manifest is not valid JSON: {e}")))?;
    let root = doc
        .as_object()
        .ok_or_else(|| Error::input("manifest root is not a JSON object"))?;
    let text = |k: &str| {
        root.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };

    let assets = root
        .get("assets")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::input("manifest has no assets object"))?;
    if assets.is_empty() {
        return Err(Error::verification("manifest asset map is empty"));
    }
    let mut records = Vec::with_capacity(assets.len());
    let mut total_bytes = 0u64;
    for (path, v) in assets {
        let rec = parse_asset(path, v)?;
        total_bytes = total_bytes.saturating_add(rec.bytes);
        records.push((path.clone(), rec));
    }
    report.pass(
        "Asset map structure",
        format!("{} assets, {} bytes total", records.len(), total_bytes),
    );

    let declared = root
        .get("assetsCanonicalSha512")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::input("manifest has no assetsCanonicalSha512"))?;
    let recomputed = sha512_hex(canonical_assets_json(assets).as_bytes());
    if !ct_eq(recomputed.as_bytes(), declared.as_bytes()) {
        return Err(Error::verification(format!(
            "canonical asset SHA-512 mismatch: recomputed {} but manifest declares {}",
            short_hex(&recomputed),
            short_hex(declared)
        )));
    }
    report.pass("Canonical asset SHA-512", short_hex(&recomputed));

    let mut wasm_sha256 = None;
    match root.get("wasmRuntime") {
        None | Some(Value::Null) => {}
        Some(w) => {
            let path = w.get("path").and_then(Value::as_str).unwrap_or("");
            let listed = records.iter().find(|(p, _)| p == path).map(|(_, r)| r);
            let declared_rec = parse_asset(path, w)?;
            if listed != Some(&declared_rec) {
                return Err(Error::verification(format!(
                    "wasmRuntime {path} does not match its signed asset entry"
                )));
            }
            report.pass(
                "WASM runtime binding",
                format!("{path} sha256 {}", short_hex(&declared_rec.sha256)),
            );
            wasm_sha256 = Some(declared_rec.sha256);
        }
    }

    let sig_value = match root.get("postQuantumSignature") {
        None | Some(Value::Null) => {
            return Err(Error::verification(
                "manifest is UNSIGNED: postQuantumSignature is missing",
            ))
        }
        Some(v) => v.clone(),
    };
    let sig: PostQuantumSignature = serde_json::from_value(sig_value)
        .map_err(|e| Error::input(format!("malformed postQuantumSignature: {e}")))?;
    verify_release_signature(&sig, &recomputed, key)?;
    report.pass(
        "ML-DSA-87 signature (4,627 B)",
        format!("valid under release key {}", key.fingerprint),
    );

    let dist_files_verified = match dist_dir {
        Some(dir) => Some(verify_dist(dir, &records, report)?),
        None => {
            report.info(
                "Asset bytes on disk",
                "not checked (pass --dist-dir to re-hash every asset)",
            );
            None
        }
    };

    report.info(
        "Unsigned descriptive fields",
        "product, suite, version, algorithms, sriStampedTags are outside the signature",
    );

    Ok(ManifestSummary {
        suite: text("suite"),
        version: text("version"),
        asset_count: records.len(),
        total_bytes,
        assets_canonical_sha512: recomputed,
        wasm_sha256,
        key_fingerprint: key.fingerprint.clone(),
        dist_files_verified,
    })
}
