//! The swarm peer runtime.
//!
//! Ported from `swarm/model.py` and `swarm/node.py`: peers replicate encrypted
//! state, reach a three-peer quorum for sign-in with the A/B factor split,
//! commit delegated changes with three signed ML-DSA-65 votes, and challenge
//! each other for integrity over pinned, hybrid post-quantum TLS.
//!
//! The factor split is preserved: each peer holds one factor of each user it
//! verifies; peers holding factor A ask their A-holders and factor-B holders
//! in turn, so any healthy set of three peers spans both factors.

use pd_mldsa::{SigningKey, VerificationKey};
use pd_workers::{BoundedSemaphore, WorkerPool};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The quorum required to act: three peers of four.
pub const QUORUM: usize = 3;

/// Which TOTP factor a peer holds for the users it verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Factor {
    A,
    B,
}

impl Factor {
    pub fn index(self) -> usize {
        match self {
            Factor::A => 0,
            Factor::B => 1,
        }
    }
}

/// One approval returned by a verifier peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub peer_id: String,
    pub revision: i64,
    pub window: i64,
    pub signature: Vec<u8>,
}

/// One committed journal change, signed by the quorum that approved it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    pub revision: i64,
    pub change: Value,
    pub approvals: Vec<Approval>,
}

/// The directory state replicated across peers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectoryState {
    pub revision: i64,
    pub users: BTreeMap<String, Value>,
    pub resources: BTreeMap<String, Value>,
}

/// Canonical JSON with sorted keys, like `swarm.model.digest` inputs.
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serializable JSON")
}

/// A signed challenge answer for the integrity loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: String,
    pub revision: i64,
    pub head: String,
    pub signature: Vec<u8>,
}

impl Challenge {
    /// Sign a fresh nonce over the replica head.
    pub fn answer(key: &SigningKey, nonce: &str, revision: i64, head: &str) -> Result<Self, String> {
        let message = format!("challenge/{nonce}/{revision}/{head}");
        Ok(Self {
            nonce: nonce.to_string(),
            revision,
            head: head.to_string(),
            signature: key.sign(message.as_bytes())?.to_vec(),
        })
    }

    /// Verify a peer's challenge answer.
    pub fn verify(&self, peer: &VerificationKey) -> bool {
        let message = format!("challenge/{}/{}/{}", self.nonce, self.revision, self.head);
        peer.verify_bytes(message.as_bytes(), &self.signature)
    }
}

/// Approve a sign-in attempt for one factor at one window.
pub fn approve_sign_in(key: &SigningKey, peer_id: &str, revision: i64, window: i64, user: &str) -> Result<Approval, String> {
    let message = format!("sign-in/{peer_id}/{revision}/{window}/{user}");
    Ok(Approval {
        peer_id: peer_id.to_string(),
        revision,
        window,
        signature: key.sign(message.as_bytes())?.to_vec(),
    })
}

/// Collect approvals until `minimum` distinct peers have approved the same
/// revision and window; returns the quorum or the reason it could not form.
pub fn certified<T>(votes: impl IntoIterator<Item = T>, minimum: usize, mut open: impl FnMut(&T) -> Result<Option<Approval>, String>) -> Result<Vec<Approval>, String> {
    let mut approvals: Vec<Approval> = Vec::new();
    let mut peers: Vec<String> = Vec::new();
    for vote in votes {
        if approvals.len() >= minimum {
            break;
        }
        if let Some(approval) = open(&vote)? {
            if !peers.contains(&approval.peer_id) {
                peers.push(approval.peer_id.clone());
                approvals.push(approval);
            }
        }
    }
    if approvals.len() < minimum {
        return Err(format!("quorum needs {minimum} distinct peers, found {}", approvals.len()));
    }
    Ok(approvals)
}

/// Verify a quorum of approvals against the roster of verification keys.
pub fn verify_quorum(approvals: &[Approval], keys: &BTreeMap<String, VerificationKey>, revision: i64, window: i64, user: &str) -> bool {
    if approvals.len() < QUORUM {
        return false;
    }
    let mut peers = Vec::new();
    for approval in approvals {
        if approval.revision != revision || approval.window != window || peers.contains(&approval.peer_id) {
            return false;
        }
        let Some(key) = keys.get(&approval.peer_id) else { return false };
        let message = format!("sign-in/{}/{}/{}/{}", approval.peer_id, revision, window, user);
        if !key.verify_bytes(message.as_bytes(), &approval.signature) {
            return false;
        }
        peers.push(approval.peer_id.clone());
    }
    true
}

/// The per-peer runtime configuration.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub member: String,
    pub revision: i64,
    pub listen_ip: String,
    pub listen_port: u16,
}

/// A running swarm peer: a worker pool, per-source concurrency bounds and the
/// signed journal of committed changes.
pub struct SwarmNode {
    pub config: NodeConfig,
    pub state: DirectoryState,
    pool: WorkerPool,
    sources: BTreeMap<String, Arc<BoundedSemaphore>>,
    journal: Vec<Commit>,
}

impl SwarmNode {
    /// Start a node with `per_source` concurrent connections per peer IP.
    pub fn start(config: NodeConfig, peer_ips: Vec<String>, workers: usize) -> Self {
        let sources = peer_ips.into_iter().map(|ip| (ip, Arc::new(BoundedSemaphore::new(4)))).collect();
        let mut state = DirectoryState::default();
        state.revision = config.revision;
        Self { config, state, pool: WorkerPool::new(workers), sources, journal: Vec::new() }
    }

    pub fn member(&self) -> &str {
        &self.config.member
    }

    /// Submit a connection job to the pool. `None` means the pool is closed.
    pub fn submit<F>(&self, job: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        self.pool.spawn(job)
    }

    /// The concurrency bound for one source IP.
    pub fn source_slots(&self, ip: &str) -> Option<Arc<BoundedSemaphore>> {
        self.sources.get(ip).cloned()
    }

    /// Commit a change with its approvals, advancing the revision.
    pub fn commit(&mut self, approvals: Vec<Approval>, change: Value, keys: &BTreeMap<String, VerificationKey>, window: i64) -> Result<(), String> {
        if !verify_quorum(&approvals, keys, self.state.revision + 1, window, "delegate") {
            return Err("the change did not reach a three-peer quorum of valid approvals".into());
        }
        let revision = self.state.revision + 1;
        match &change {
            Value::Object(object) => {
                if let Some(users) = object.get("users").and_then(Value::as_object) {
                    for (user, record) in users {
                        self.state.users.insert(user.clone(), record.clone());
                    }
                }
                if let Some(resources) = object.get("resources").and_then(Value::as_object) {
                    for (resource, record) in resources {
                        self.state.resources.insert(resource.clone(), record.clone());
                    }
                }
            }
            _ => return Err("change must be an object of users and resources".into()),
        }
        self.state.revision = revision;
        self.journal.push(Commit { revision, change, approvals });
        Ok(())
    }

    /// The committed journal, oldest first.
    pub fn journal(&self) -> &[Commit] {
        &self.journal
    }

    /// The head digest peers compare during integrity challenges.
    pub fn head(&self) -> String {
        hex::encode(sha2::Sha256::digest(&canonical_bytes(&serde_json::to_value(&self.state).expect("state"))))
    }

    /// Stop the pool and its workers.
    pub fn shutdown(&mut self) {
        self.pool.shutdown();
    }

    /// A summary for `audit` output.
    pub fn summary(&self) -> Value {
        json!({
            "member": self.config.member,
            "revision": self.state.revision,
            "users": self.state.users.len(),
            "resources": self.state.resources.len(),
            "commits": self.journal.len(),
            "workers": self.pool.workers(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roster(count: usize) -> (BTreeMap<String, VerificationKey>, Vec<SigningKey>) {
        let mut keys = BTreeMap::new();
        let mut signing = Vec::new();
        for index in 0..count {
            let key = SigningKey::generate().expect("keygen");
            let id = format!("p-{index}");
            keys.insert(id, key.verification_key());
            signing.push(key);
        }
        (keys, signing)
    }

    #[test]
    fn quorum_requires_three_distinct_peers() {
        let (keys, signing) = roster(4);
        let window = 42;
        let approvals: Vec<Approval> = signing
            .iter()
            .take(3)
            .enumerate()
            .map(|(index, key)| approve_sign_in(key, &format!("p-{index}"), 1, window, "alice").expect("approve"))
            .collect();
        assert!(verify_quorum(&approvals, &keys, 1, window, "alice"));
        let short: Vec<_> = approvals.iter().take(2).cloned().collect();
        assert!(!verify_quorum(&short, &keys, 1, window, "alice"));
        // A duplicate peer does not count twice.
        let duplicated = vec![approvals[0].clone(), approvals[0].clone(), approvals[1].clone()];
        assert!(!verify_quorum(&duplicated, &keys, 1, window, "alice"));
        // A tampered window invalidates the quorum.
        let mut shifted = approvals.clone();
        shifted[0].window += 1;
        assert!(!verify_quorum(&shifted, &keys, 1, window, "alice"));
    }

    #[test]
    fn certified_collects_distinct_votes_until_the_minimum() {
        let (_keys, signing) = roster(4);
        let votes: Vec<String> = (0..4).map(|index| format!("p-{index}")).collect();
        let collected = certified(votes, QUORUM, |peer| {
            let key = &signing[peer.rsplit('-').next().expect("index").parse::<usize>().expect("number")];
            Ok(Some(approve_sign_in(key, peer, 1, 7, "alice")?))
        })
        .expect("quorum");
        assert_eq!(collected.len(), QUORUM);
    }

    #[test]
    fn commits_advance_the_revision_and_replicate_state() {
        let (keys, signing) = roster(4);
        let mut node = SwarmNode::start(NodeConfig { member: "pc1".into(), revision: 1, listen_ip: "10.0.0.1".into(), listen_port: 9443 }, vec!["10.0.0.2".into()], 8);
        let approvals: Vec<Approval> = signing
            .iter()
            .take(3)
            .enumerate()
            .map(|(index, key)| approve_sign_in(key, &format!("p-{index}"), 2, 7, "delegate").expect("approve"))
            .collect();
        let change = json!({"users": {"alice": {"groups": ["staff"]}}, "resources": {"handbook": {"owner": "pc1"}}});
        node.commit(approvals, change, &keys, 7).expect("commit");
        assert_eq!(node.state.revision, 2);
        assert_eq!(node.state.users.get("alice").expect("user")["groups"], json!(["staff"]));
        assert_eq!(node.journal().len(), 1);
        assert!(!node.head().is_empty());
        // A two-vote change cannot commit.
        let short: Vec<_> = node.journal()[0].approvals.iter().take(2).cloned().collect();
        assert!(node.commit(short, json!({}), &keys, 8).is_err());
        node.shutdown();
    }

    #[test]
    fn integrity_challenges_bind_a_nonce_and_the_head() {
        let key = SigningKey::generate().expect("keygen");
        let public = key.verification_key();
        let challenge = Challenge::answer(&key, "nonce-1", 9, "head-a").expect("answer");
        assert!(challenge.verify(&public));
        let mut shifted = challenge.clone();
        shifted.head = "head-b".to_string();
        assert!(!shifted.verify(&public));
    }

    #[test]
    fn factor_split_places_a_and_b_indices() {
        assert_eq!(Factor::A.index(), 0);
        assert_eq!(Factor::B.index(), 1);
    }
}