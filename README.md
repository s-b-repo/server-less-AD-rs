# Private Directory (Rust)

A Rust port of the [server-less-AD](https://github.com/s-b-repo/server-less-AD)
private directory: passwordless double-TOTP sign-in, per-resource access
control, post-quantum identity and hybrid TLS 1.3, and a worker-based swarm
peer runtime that builds on **Windows, Linux and macOS** from one source tree.

The Python implementation is the reference; this port keeps its contracts and
wire behavior so both can evolve side by side.

## What is here

| Crate | What it ports |
| --- | --- |
| `pd-common` | Integrity errors, identifier/token validation, constant-time compare |
| `pd-mldsa` | ML-DSA-65 (FIPS 204) keys, signing and verification — replaces `openssl pkeyutl -rawin` |
| `pd-certs` | Self-signed X.509 leaves (ML-DSA-65 identity, Ed25519 handshake), fingerprints, peer IDs, PEM |
| `pd-totp` | RFC 6238 eight-digit codes, 30-second steps, HMAC-SHA-1, seed provisioning |
| `pd-policy` | The signed policy document, its validation and the deny-before-allow decision |
| `pd-store` | HMAC-SHA-384 sealed local state (atomic, 0600) and the AES-256-GCM replica vault |
| `pd-directory` | Double-TOTP sign-in with attempt burning, revocable device sessions, revision guards |
| `pd-transport` | Bounded JSON frames and pinned, mutual TLS 1.3 with X25519MLKEM768 and TLS_AES_256_GCM_SHA384 |
| `pd-workers` | Cross-platform worker pools and bounded-concurrency guards (std threads only) |
| `pd-swarm` | Peer runtime: three-peer quorum, signed journal commits, integrity challenges |
| `pd` (CLI) | `anchor`, `enroll`, `policy`, `release pack` / `release verify` |

## Cross-platform design

- **No OS-specific code in the core.** Workers and pools are `std` threads and
  channels; state and replicas are plain files; time is `SystemTime`. The same
  `cargo test` passes on Windows, Ubuntu and macOS runners.
- **Post-quantum stack in pure Rust.** ML-DSA-65 comes from RustCrypto's
  `fips204`; the hybrid X25519MLKEM768 group comes from rustls' aws-lc-rs
  provider. No `openssl` binary and no Python are needed at build or runtime.
- **Honest TLS pinning.** Each peer's certificate is pinned the way the Python
  policy pins it: the SHA-256 fingerprint of the leaf equals the peer's signed
  identity, the leaf self-verifies, and rustls' own
  `verify_tls13_signature` checks the handshake CertificateVerify signature.
  TLS 1.2 is refused.
- **ML-DSA-65 channel binding.** Today's rustls/webpki cannot carry FIPS 204
  signatures inside X.509 CertificateVerify, so the handshake key is Ed25519
  and each peer *additionally* proves its ML-DSA-65 identity by signing the
  RFC 5709 exported keying material (`prove_identity` / `verify_identity_proof`).
  The signature is real and verified in-process; it is bound to the TLS
  session, so it cannot be replayed to another connection.

## Build and test

```sh
cargo test --workspace
```

## CLI

```sh
# Bootstrap the anchor key pair (kept off the peers)
pd anchor ./trust-root

# Enroll a peer: ML-DSA-65 identity leaf, Ed25519 TLS leaf, prints the peer ID
pd enroll --peer pc1 ./pc1

# Verify a signed policy document
pd policy policy.json policy.json.sig trust-root/anchor-public.pem

# Pack and verify a signed release manifest
pd release pack ./release trust-root/anchor-private.pem
pd release verify ./release <pin> trust-root/anchor-public.pem
```

## Status and gaps against the Python version

Ported and tested: the policy schema and its validation, the double-TOTP
burn/replay semantics, rate limits, session lifecycle and revocation, ACL
decisions with explicit-deny precedence, sealed state, the replica vault,
ML-DSA-65 journal commits with three-peer quorums, integrity challenges,
pinned hybrid TLS with channel binding, and the CLI's release tooling.

Not yet ported (next milestones): the QEMU four-PC lab, the live Windows AD DS
LDAP bridge (`ad_ldap.py`), the Windows smart-card credential provider, and the
systemd socket units. The Python repo remains the reference for those.

## License

AGPL-3.0. See [LICENSE](LICENSE).