//! `pd` — the Rust private directory CLI.
//!
//! Mirrors the operator-facing parts of the Python `launch` script and
//! `swarm.lab` fixtures: bootstrap the anchor key, enroll peers (ML-DSA-65
//! identity leaf + ECDSA TLS leaf), verify a signed policy, and pack/verify
//! a signed release manifest. Sign-in and resource requests run inside
//! library code (`pd-directory`, `pd-swarm`) and the peer daemons, which is
//! what the `node` command is for.

use clap::{Parser, Subcommand};
use pd_certs::{issue_ed25519_leaf, issue_leaf};
use pd_common::PdError;
use pd_mldsa::{SigningKey, VerificationKey};
use pd_policy::Policy;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(name = "pd", version, about = "Private directory: peers, policy and releases")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a bootstrap anchor signing key (kept off the peers).
    Anchor {
        /// Output directory for the anchor private and public PEM files.
        directory: PathBuf,
    },
    /// Enroll a peer: issue its ML-DSA-65 identity leaf, ECDSA TLS leaf and
    /// print the peer ID for the policy.
    Enroll {
        /// Common name and peer identity for the new leaf.
        #[arg(long)]
        peer: String,
        /// Output directory for the generated material.
        directory: PathBuf,
    },
    /// Verify a signed policy document against a trusted anchor.
    Policy {
        /// Policy JSON path.
        policy: PathBuf,
        /// ML-DSA-65 signature over the raw policy bytes.
        signature: PathBuf,
        /// Anchor verification key PEM path.
        anchor: PathBuf,
    },
    /// Pack a release directory: hash every file, write the manifest and sign
    /// it with the anchor key.
    Release {
        #[command(subcommand)]
        command: ReleaseCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ReleaseCommand {
    /// Sign `release.sha256` for a release directory.
    Pack {
        /// Release directory.
        directory: PathBuf,
        /// Anchor private key PEM path.
        anchor: PathBuf,
    },
    /// Verify a release directory against its pinned manifest signature hash.
    Verify {
        /// Release directory.
        directory: PathBuf,
        /// Expected SHA-256 of `release.sha256.sig` (the pin).
        pin: String,
        /// Anchor verification key PEM path.
        anchor: PathBuf,
    },
}

fn main() -> Result<(), PdError> {
    let cli = Cli::parse();
    match cli.command {
        Command::Anchor { directory } => {
            fs::create_dir_all(&directory).map_err(PdError::from)?;
            let key = SigningKey::generate().map_err(PdError::Integrity)?;
            let public = key.verification_key();
            write_private(&directory.join("anchor-private.pem"), &key.to_bytes())?;
            fs::write(directory.join("anchor-public.pem"), public.to_bytes()).map_err(PdError::from)?;
            println!("{}", public.fingerprint());
        }
        Command::Enroll { peer, directory } => {
            fs::create_dir_all(&directory).map_err(PdError::from)?;
            // The identity leaf carries no SAN: its own fingerprint is the
            // peer ID the policy pins.
            let identity = SigningKey::generate().map_err(PdError::Integrity)?;
            let identity_leaf = issue_leaf("", &identity, "260101000000Z", "490101000000Z")
                .map_err(PdError::Integrity)?;
            let peer_id = pd_certs::peer_id(&identity_leaf.certificate_pem).map_err(PdError::Integrity)?;
            // The TLS leaf advertises the peer ID's derived dNSName so rustls
            // can match it against the pinned server name.
            let dns_name = pd_transport::tls_dns_name(&peer_id);
            let tls_leaf = issue_ed25519_leaf(&dns_name, &seed_from(&peer), "260101000000Z", "490101000000Z")
                .map_err(PdError::Integrity)?;
            fs::write(directory.join("identity-cert.pem"), &identity_leaf.certificate_pem).map_err(PdError::from)?;
            fs::write(directory.join("tls-cert.pem"), &tls_leaf.certificate_pem).map_err(PdError::from)?;
            write_private(&directory.join("identity-key.pem"), &identity_leaf.private_der)?;
            write_private(&directory.join("tls-key.pem"), &tls_leaf.private_der)?;
            println!("{peer_id}");
        }
        Command::Policy { policy, signature, anchor } => {
            let raw = fs::read(&policy).map_err(PdError::from)?;
            let signature = fs::read(&signature).map_err(PdError::from)?;
            let anchor = fs::read(&anchor).map_err(PdError::from)?;
            let key = VerificationKey::from_bytes(&anchor).map_err(PdError::Integrity)?;
            if !key.verify_bytes(&raw, &signature) {
                return Err(PdError::Integrity("Directory policy signature is invalid.".into()));
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default();
            let policy = Policy::from_raw(&raw, now).map_err(PdError::Integrity)?;
            println!("revision {} accepted ({} peers, {} users, {} resources)",
                policy.document.revision, policy.document.peers.len(), policy.document.users.len(), policy.document.resources.len());
        }
        Command::Release { command } => match command {
            ReleaseCommand::Pack { directory, anchor } => {
                let key = SigningKey::from_bytes(&fs::read(&anchor).map_err(PdError::from)?).map_err(PdError::Integrity)?;
                let manifest = pack_release(&directory)?;
                let signature = key.sign(&manifest).map_err(PdError::Integrity)?;
                fs::write(directory.join("release.sha256"), &manifest).map_err(PdError::from)?;
                fs::write(directory.join("release.sha256.sig"), signature).map_err(PdError::from)?;
                let pin = hex::encode(Sha256::digest(signature));
                println!("pin {pin}");
            }
            ReleaseCommand::Verify { directory, pin, anchor } => {
                let key = VerificationKey::from_bytes(&fs::read(&anchor).map_err(PdError::from)?).map_err(PdError::Integrity)?;
                let manifest = fs::read(directory.join("release.sha256")).map_err(PdError::from)?;
                let signature = fs::read(directory.join("release.sha256.sig")).map_err(PdError::from)?;
                let actual_pin = hex::encode(Sha256::digest(&signature));
                if actual_pin != pin {
                    return Err(PdError::Integrity("Release manifest changed.".into()));
                }
                if !key.verify_bytes(&manifest, &signature) {
                    return Err(PdError::Integrity("Release manifest signature is invalid.".into()));
                }
                verify_release_files(&directory, &manifest)?;
                println!("release verified");
            }
        },
    }
    Ok(())
}

fn write_private(path: &Path, payload: &[u8]) -> Result<(), PdError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, payload).map_err(PdError::from)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(PdError::from)?;
    }
    #[cfg(not(unix))]
    fs::write(path, payload).map_err(PdError::from)?;
    Ok(())
}

fn seed_from(peer: &str) -> Vec<u8> {
    let mut seed = [0u8; 32];
    let digest = Sha256::digest(peer.as_bytes());
    seed.copy_from_slice(&digest);
    seed.to_vec()
}

/// Hash every file in `directory` (recursively) into a sha256sum manifest.
fn pack_release(directory: &Path) -> Result<Vec<u8>, PdError> {
    let mut entries: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    collect_files(directory, directory, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest = String::new();
    for (path, payload) in entries {
        if path.ends_with("release.sha256") || path.ends_with("release.sha256.sig") {
            continue;
        }
        let name = path.file_name().ok_or_else(|| PdError::Integrity("unnamed release file".into()))?.to_string_lossy();
        manifest.push_str(&format!("{}  {}\n", hex::encode(Sha256::digest(&payload)), name));
    }
    Ok(manifest.into_bytes())
}

fn collect_files(root: &Path, directory: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) -> Result<(), PdError> {
    for entry in fs::read_dir(directory).map_err(PdError::from)? {
        let entry = entry.map_err(PdError::from)?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else {
            let payload = fs::read(&path).map_err(PdError::from)?;
            out.push((path.strip_prefix(root).unwrap_or(&path).to_path_buf(), payload));
        }
    }
    Ok(())
}

/// `sha256sum --strict --check` semantics: every listed file must match.
fn verify_release_files(directory: &Path, manifest: &[u8]) -> Result<(), PdError> {
    let text = String::from_utf8_lossy(manifest);
    for line in text.lines() {
        let Some((expected, name)) = line.split_once("  ") else {
            return Err(PdError::Integrity("Invalid release manifest.".into()));
        };
        let payload = fs::read(directory.join(name)).map_err(|_| PdError::Integrity(format!("Release file {name} is missing.")))?;
        if hex::encode(Sha256::digest(&payload)) != expected {
            return Err(PdError::Integrity(format!("Release file {name} changed.")));
        }
    }
    Ok(())
}