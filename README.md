# vellairn-verify

Standalone, zero-trust verifier for the public cryptographic evidence that
Vellairn Systems publishes: signed release manifests, the binary transparency
log, AMD SEV-SNP silicon attestation of the relay enclave, Intel TDX quotes,
and exported breach decision ledgers.

It exists so that a CISO, auditor or red team can check Vellairn's claims
without trusting Vellairn's servers, Vellairn's web client, or Vellairn's
word. You fetch the artifacts yourself, you build this tool yourself, and the
tool tells you what holds and what does not.

- Pure Rust, `#![forbid(unsafe_code)]`, no network access, no private keys.
- Deterministic and offline: input files in, a check table and an exit code out.
- Trust anchors are compiled in and printed by `--help`. Overrides are explicit
  flags that downgrade the result to a visible `[WARN]`.
- A 10-stage self-test generates throwaway keys and proves every verifier both
  accepts valid artifacts and rejects tampered ones.

Created by Matthew Moser, Founder & Principal Systems Architect,
Vellairn Systems (https://vellairn.com). U.S. Patent Pending.
Correspondence: 447 Broadway, 2nd FL, Suite 978, New York, NY 10013.

- Platform & Live CONUS Silicon Telemetry: https://vellairn.com/
- Vendor Due Diligence & Cryptographic SBOM: https://vellairn.com/diligence/
- Fintech & Financial Institution Brief: https://vellairn.com/fintech/
- Defense Industrial Base & SCIF Enclave Brief: https://vellairn.com/defense/
- Vellairn AgentGate AI & MCP Capability Firewall: https://vellairn.com/agentgate/

## Build

Requires a stable Rust toolchain (https://rustup.rs).

```sh
git clone https://github.com/vellairn/vellairn-verify
cd vellairn-verify
cargo build --release --locked
./target/release/vellairn-verify self-test
```

`Cargo.lock` is committed. `--locked` makes the build fail rather than pick up
a dependency version that was not reviewed.

## Audit live production in five commands

Run from an empty directory. `curl` does the fetching; `vellairn-verify` never
touches the network.

```sh
# 1. Fetch the public evidence
curl -fsSO https://vellairn.com/RELEASE_MANIFEST.json
curl -fsSO https://vellairn.com/.well-known/vellairn-transparency-log.json
curl -fsS  https://hop1.vellairn.com/public-config -o public-config.json

# 2. Release manifest: ML-DSA-87 signature, canonical asset digest,
#    and that this release is the one anchored at the transparency log head
vellairn-verify manifest RELEASE_MANIFEST.json --btlog vellairn-transparency-log.json

# 3. Transparency log: SHA-512 chain from genesis and every checkpoint signature
vellairn-verify btlog vellairn-transparency-log.json

# 4. Relay enclave: AMD SEV-SNP hardware attestation
vellairn-verify sev-snp public-config.json
```

Each command prints one line per check and ends with `RESULT: PASS` (exit 0)
or `RESULT: FAIL` (exit 1). Example:

```text
vellairn-verify 1.0.0 | sev-snp
artifact: public-config.json

  [PASS] ARK root pinned (SHA-384)      2f1316273dade9b8..cefcc0db
  [PASS] ARK -> ASK (RSA-PSS SHA-384)   ASK 40e239f24831bc09..bd37feb7
  [PASS] ASK -> VCEK (RSA-PSS SHA-384)  VCEK a5fb7da78eadeb00..ba61e849
  [PASS] VCEK ECDSA P-384 signature     valid over report[0x000..0x2A0] (672 bytes)
  [PASS] POLICY.DEBUG == 0              policy 0x30000
  [PASS] VMPL == 0                      report requested from the most privileged guest level
  [PASS] MEASUREMENT [0x90..0xC0]       pinned launch digest f67900851e25a378..eec4ea28
  [PASS] REPORT_DATA [0x050..0x090]     V2 binding of X25519 + ML-KEM-1024 keys + binary SHA-512
  [INFO] Platform TCB                   report v5 bootloader 4 tee 0 snp 31 microcode 225 smt true tsme false
  [INFO] CHIP_ID                        0469d754e0d41fea..e3cd3e01

RESULT: PASS (8 checks passed, 0 warnings)
```

### Go further: re-hash every byte the site serves

The manifest signature covers a digest of the asset map. To prove the bytes
actually served match that map, mirror the listed assets and re-hash them
(needs `jq`):

```sh
mkdir dist
jq -r '.assets | keys[]' RELEASE_MANIFEST.json | while IFS= read -r p; do
  curl -fsS --create-dirs -o "dist$p" "https://vellairn.com$p"
done
vellairn-verify manifest RELEASE_MANIFEST.json --dist-dir dist
```

`--dist-dir` checks size, SHA-256 and SHA-384 SRI of every listed asset and
fails if the directory holds any regular file the manifest does not cover.

### Go further: detect a split view or a rollback

A transparency log only helps if everyone sees the same log. Fetch a second
copy from somewhere the operator cannot correlate with you (another network,
a colleague, a copy you archived last week) and compare:

```sh
vellairn-verify btlog vellairn-transparency-log.json --witness witness-transparency-log.json
```

Both copies are fully verified. The command passes only if the audited log is
identical to the witness or a strict append-only extension of it. It fails
with `SPLIT VIEW` when the two histories diverge at any sequence number (even
when both forks carry valid signatures) and with `ROLLBACK` when the audited
log is shorter than what the witness has already seen.

## Commands

### `manifest <RELEASE_MANIFEST.json>`

```text
vellairn-verify manifest <RELEASE_MANIFEST.json>
      [--pubkey <vellairn-pubkey.json>] [--allow-unpinned-pubkey]
      [--dist-dir <dir>] [--btlog <vellairn-transparency-log.json>]
```

| Check | Meaning |
| --- | --- |
| Release key | 2,592-byte ML-DSA-87 key; fingerprint is the first 16 bytes of `SHA-512(key)`. The compiled-in production key is used unless `--pubkey` is given. |
| Asset map structure | Every entry has `bytes`, a 64-hex `sha256` and a `sha384-` SRI value. |
| Canonical asset SHA-512 | `SHA-512` over the compact JSON of the `assets` object in document order equals `assetsCanonicalSha512`. |
| WASM runtime binding | `wasmRuntime` is identical to its entry in the signed asset map. |
| ML-DSA-87 signature | 4,627-byte NIST FIPS 204 signature over `VELLAIRN-RELEASE-MANIFEST-V1\|<digest>` with context `VELLAIRN-RELEASE-V1`. The signed string is rebuilt from the recomputed digest, never read from the file. |
| Asset bytes on disk | With `--dist-dir`: every file re-hashed; unlisted files rejected. |
| Manifest anchored at log head | With `--btlog`: the log is verified and this release must be its head entry. A superseded release is reported as such. |

A `--pubkey` file that is not the pinned production key is refused. Supplying
a key is not a way to make a forged manifest pass. To audit a staging or
self-hosted deployment, add `--allow-unpinned-pubkey`; the result then carries
a `[WARN]` naming the key that was trusted.

### `btlog <vellairn-transparency-log.json>`

```text
vellairn-verify btlog <vellairn-transparency-log.json>
      [--witness <witness-transparency-log.json>]
      [--manifest <RELEASE_MANIFEST.json>]
      [--pubkey <vellairn-pubkey.json>] [--allow-unpinned-pubkey]
```

Each entry commits to its predecessor:

```text
entrySha512 = SHA-512("VELLAIRN-TRANSPARENCY-LOG-V1|" sequence "|" version "|"
                      assetsCanonicalSha512 "|" wasmSha256 "|" prevEntrySha512)
```

The genesis entry points at 128 hex zeros. Verified: contiguous sequence
numbers from 0, every `prevEntrySha512` link, every recomputed `entrySha512`,
one ML-DSA-87 checkpoint signature per entry, and that the head summary fields
describe the final entry. An unsigned entry is a failure.

### `sev-snp <public-config.json>`

```text
vellairn-verify sev-snp <public-config.json>
      [--ark <ark.der|pem>] [--ask <ask.der|pem>]
      [--expected-measurement-hex <96 hex>[,<96 hex>...]]
      [--allow-unchained-vcek] [--allow-v1-report-data]
```

Input is the JSON served by the relay at `/public-config`. Fields read:
`hop2PublicKeyHex`, `hop2Mlkem1024EkB64`, `hop2BinarySha512Hex`, and inside
`sevSnpAttestation`: `reportB64`, `vcekDerB64`, `askDerB64`, `arkDerB64`. A
flat spelling (`hop2X25519PubHex`, `hop2MlKem1024EkB64`, `sevSnpReportB64`,
`sevSnpVcekDerB64`, `sevSnpAskDerB64`, `sevSnpArkDerB64`) is also accepted.
The relay's own `summary` object is ignored; nothing self-reported is trusted.

| Check | Meaning |
| --- | --- |
| ARK root pinned | `SHA-384` of the ARK certificate equals the compiled-in AMD Milan root. |
| ARK -> ASK -> VCEK | ARK self-signature, ASK under ARK, VCEK under ASK: RSASSA-PSS, SHA-384, 48-byte salt. |
| VCEK signature | ECDSA P-384 / SHA-384 by the chip's VCEK over `report[0x000..0x2A0]` of the 1,184-byte report. |
| `POLICY.DEBUG == 0` | Bit 19 of the guest policy at `0x08`: the hypervisor cannot read enclave memory. |
| `VMPL == 0` | Field at `0x2C`: the report was requested by the most privileged guest level. |
| `MEASUREMENT` | 384-bit launch digest at `[0x90..0xC0]` equals the pinned production image. |
| `REPORT_DATA` | 64 bytes at `[0x050..0x090]` equal `SHA-512("VELLAIRN-SEV-SNP-V2\|" \|\| x25519_pk[32] \|\| mlkem1024_ek[1568] \|\| hop2_binary_sha512[64])`. |

The last check is what defeats a key-substitution attack: the transport keys
you are about to encrypt to are the keys the attested enclave generated. If
the front relay swapped in its own keys, this check fails.

Without ARK and ASK certificates the VCEK is only self-asserted, so the
command fails unless `--allow-unchained-vcek` is given. You can supply the
chain yourself from AMD's Key Distribution Service:

```sh
curl -fsS https://kdsintf.amd.com/vcek/v1/Milan/cert_chain -o milan_chain.pem
# the bundle holds two certificates (ASK and ARK); split it into two files
# and pass them with --ask and --ark
```

### `tdx <tdx-quote.bin>`

```text
vellairn-verify tdx <tdx-quote.bin>
      [--pck-pubkey-hex <hex>] [--expected-mrtd-hex <96 hex>]
      [--expected-report-data-hex <128 hex>]
```

Parser and verifier for Intel TDX DCAP quotes, format version 4, ECDSA P-256.

| Check | Meaning |
| --- | --- |
| Quote header | Version 4, attestation key type 2, TEE type `0x81`, Intel QE vendor ID. |
| PCK chain | Embedded PEM chain verified leaf to root (ECDSA P-256 / SHA-256); the root key must equal the compiled-in Intel SGX Root CA key. Skipped when `--pck-pubkey-hex` supplies the PCK key directly. |
| QE report signature | PCK key signs the 384-byte quoting enclave report. QE must not be a debug enclave. |
| QE report binding | QE `REPORT_DATA` equals `SHA-256(attestation key \|\| QE auth data)`. |
| Quote signature | Attestation key signs the 48-byte header plus the 584-byte TD report body. |
| `TDATTRIBUTES.DEBUG == 0` | Bit 0 of the TD attributes. |
| `MRTD`, `REPORTDATA` | Compared when `--expected-...` is given; otherwise printed, with `MRTD` flagged `[WARN]` as unpinned. |

### `ledger <file.vellairn-ledger.json>`

```text
vellairn-verify ledger <file.vellairn-ledger.json> [--min-signatures <n>]
```

Offline verifier for exported incident decision ledgers.

| Check | Meaning |
| --- | --- |
| Decision hash chain | Contiguous indexes from 0; each `entry_hash_hex` is recomputed from the room ID, index, epoch, timestamp, author, decision text, action owner, FIDO2 digest and the previous hash. |
| Author signatures | ML-DSA-87 over the entry hash, context `VELLAIRN-CNSA2-V1`. |
| Four-Eyes co-signatures | Each co-signature binds the entry hash and the co-signer ID, verifies under a different key than the author, and no co-signer appears twice. |
| PoHI receipts | Attached `VELLAIRN-POHI-V1` receipts: WebAuthn challenge recomputed from the action, FIDO2 ES256 or Ed25519 signature, User Present bit read from signed authenticator data, ML-DSA-87 co-signature, and the receipt must commit to this exact decision. |
| Signature threshold | `--min-signatures 2` requires every entry to be 2-of-N. Default is 1. |

### `self-test`

Runs ten stages against artifacts generated in memory with fresh random keys:

```text
  #   RESULT STAGE
  01  [PASS] ML-DSA-87 release manifest: accept valid
  02  [PASS] ML-DSA-87 release manifest: reject tampered
  03  [PASS] BTLOG SHA-512 chain + checkpoints: accept valid
  04  [PASS] BTLOG SHA-512 chain + checkpoints: reject tampered
  05  [PASS] BTLOG split-witness: fork and rollback detection
  06  [PASS] AMD SEV-SNP attestation: accept valid
  07  [PASS] AMD SEV-SNP attestation: reject tampered
  08  [PASS] Intel TDX v4 quote: accept valid
  09  [PASS] Intel TDX v4 quote: reject tampered
  10  [PASS] Four-Eyes decision ledger: accept valid, reject tampered
```

Negative stages do not just expect "an error". Each tamper case must be
rejected by the specific check that is supposed to catch it. Where a naive
verifier would be saved by the signature failing, the fixture re-signs the
tampered artifact with the legitimate key (a validly signed debug-mode
attestation, a validly signed log fork, an author who re-signs a decision
after it was co-signed) so the policy check itself is what is being tested.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every check passed. Warnings, if any, are printed and counted. |
| 1 | A verification check failed. The failing check is the `[FAIL]` row. |
| 2 | Usage error or unreadable or unparseable input. Nothing was verified. |

## Trust anchors

| Anchor | Value | Used by |
| --- | --- | --- |
| Vellairn release key | ML-DSA-87, `SHA-512` prefix `0106d4dd3a2f53bd57bae60ab43dc9de` | `manifest`, `btlog` |
| AMD ARK-Milan | certificate `SHA-384` `2f1316273dade9b8..cefcc0db` | `sev-snp` |
| Production launch digest | `f67900851e25a378..eec4ea28` | `sev-snp` |
| Intel SGX Root CA | P-256 public key `040ba9c4c0c0c861..04ae7394` | `tdx` |

Full values are in the source (see `SECURITY.md` for locations). The release
key is embedded, so `manifest` and `btlog` need no key file. Check the
embedded key against a channel you trust before relying on it; the copy at
`https://vellairn.com/.well-known/vellairn-pubkey.json` should be only one of
your sources.

## What a PASS does not prove

Read this before citing a result.

- **Manifest and log are signed by one key.** The transparency log makes
  releases public and append-only; it does not make them good. A PASS means
  "this is what the release key holder published", not "this code is safe".
- **Descriptive fields are outside the signatures.** In the manifest:
  `product`, `suite`, `version`, `algorithms`, `sriStampedTags`. In the log:
  `recordedAt` and `wasmSri`. In a ledger: names, roles, `room_title`,
  `exported_at_ms`. The tool prints an `[INFO]` row saying so each time.
- **A hash chain cannot reveal withheld tail entries.** Use `--witness` for
  the log, and compare a ledger's head hash out of band.
- **`sev-snp` does not check certificate validity dates, AMD revocation lists,
  or a minimum TCB version.** TCB values are printed for you to judge.
- **The launch digest is pinned, not reproduced.** The tool proves the enclave
  booted the image with that digest. Showing that the digest corresponds to
  reviewed source needs a reproducible build of that image.
- **`tdx` does not evaluate Intel collateral.** TCB status, QE identity and
  PCK revocation need data from the Intel Provisioning Certification Service.
  The TDX verifier is validated against synthetic, specification-conformant
  quotes produced by the test kit; Vellairn production attests with SEV-SNP.
- **PoHI receipts are verified under the default policy only** (User Present,
  trusted input flags, non-synthetic AAGUID). The trusted-input and
  anti-automation flags are asserted by the client that minted the receipt.
- **Attestation is a point-in-time statement** about the enclave that produced
  the report you fetched.

## Test suite

```sh
cargo test --locked
```

- `tests/production_vectors.rs`: snapshots of real production artifacts in
  `tests/vectors/` (release manifest, 28-entry transparency log, relay
  `/public-config` with a genuine AMD Milan certificate chain) verified under
  the compiled-in anchors, plus tamper cases against them.
- `tests/tamper.rs`: negative cases over synthetic artifacts, including path
  traversal in asset names, truncated quotes and cross-room replay.
- `tests/cli.rs`: the compiled binary, its output and its exit codes.
- `tests/hygiene.rs`: repository-wide text hygiene and the `unsafe` ban.

## Library use

The CLI is a thin wrapper over the `vellairn_verify` crate:

```rust
use vellairn_verify::mldsa::ReleaseKey;
use vellairn_verify::manifest::verify_manifest;
use vellairn_verify::report::Report;

fn check(manifest_json: &str) -> vellairn_verify::Result<()> {
    let mut report = Report::new();
    let summary = verify_manifest(manifest_json, &ReleaseKey::pinned(), None, &mut report)?;
    println!("{} assets verified", summary.asset_count);
    Ok(())
}
```

Errors are `Error::Input` (could not parse) or `Error::Verification` (parsed
and rejected). `vellairn_verify::testkit` builds signed fixtures in every
supported format for your own negative tests.

## Dependencies

| Crate | Purpose |
| --- | --- |
| `fips204` | ML-DSA-87 (NIST FIPS 204) |
| `p384`, `p256` | ECDSA for SEV-SNP reports, TDX quotes, FIDO2 ES256 |
| `rsa` | RSASSA-PSS for the AMD certificate chain |
| `ed25519-dalek` | FIDO2 EdDSA receipts |
| `sha2` | SHA-256, SHA-384, SHA-512 |
| `serde`, `serde_json`, `base64`, `hex`, `rand_core` | Encoding; randomness for self-test keys only |

ASN.1 DER, X.509 splitting, PEM, the SEV-SNP report, the TDX quote and
argument parsing are implemented in this repository and are small enough to
read in one sitting (`src/der.rs`, `src/sevsnp.rs`, `src/tdx.rs`,
`src/main.rs`).

## Security

See [SECURITY.md](SECURITY.md). An input that this tool accepts and should not
is a vulnerability; report it to `security@vellairn.com`.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Copyright (c) 2026 Matthew Moser, Vellairn Systems.
