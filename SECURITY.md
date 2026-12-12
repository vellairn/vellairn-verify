# Security Policy

`vellairn-verify` is a verifier. A bug that makes it accept an artifact it
should reject is a security vulnerability and is treated as one.

## Reporting

Email `security@vellairn.com`. The PGP key and the signed policy are published
at:

- https://vellairn.com/.well-known/security.txt
- https://vellairn.com/.well-known/pgp-key.txt

Please include the exact command line, the artifact (or a minimal reproduction
built with `vellairn_verify::testkit`), the output, and the output you expected.
Do not open a public issue for an acceptance bug before it has been fixed.

## In scope

- Any input that produces `RESULT: PASS` or exit code 0 without satisfying the
  checks documented in `README.md`.
- Panics, hangs or unbounded memory use on attacker-controlled input.
- Any way to make a caller-supplied key or certificate be treated as a
  compiled-in trust anchor.

## Trust anchors

The four trust anchors are compiled into the binary and listed by
`vellairn-verify --help`. Changing one is a source change that shows up in
review. Anyone auditing a build should confirm these constants first:

| Anchor | Location |
| --- | --- |
| Release key (ML-DSA-87) | `assets/vellairn-release-pubkey.json`, `PINNED_RELEASE_KEY_SHA512_HEX` in `src/mldsa.rs` |
| AMD ARK-Milan SHA-384 | `ARK_MILAN_SHA384_HEX` in `src/sevsnp.rs` |
| Production launch digest | `PROD_SEV_SNP_LAUNCH_DIGEST_HEX` in `src/sevsnp.rs` |
| Intel SGX Root CA key | `INTEL_SGX_ROOT_CA_PUBKEY_HEX` in `src/tdx.rs` |

## Dependency note

Certificate chains from AMD are RSASSA-PSS, verified with the `rsa` crate.
Advisory RUSTSEC-2023-0071 (timing side channel in RSA private-key operations)
applies to that crate. This tool performs RSA public-key verification only on
audited artifacts; the only private-key use is the self-test signing its own
throwaway certificates with keys generated and discarded in the same process.
