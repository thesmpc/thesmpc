//! Knows which signer nodes answer, so that a session asks those first and does not wait for a dead one.

use crate::config::Signer;
use smpc_proto::{client::Link, log, wire::SignerHealth};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};

const INTERVAL: Duration = Duration::from_secs(5);
const ANSWER_LIMIT: Duration = Duration::from_secs(3);
/// How long a node stays behind the others after it spoiled a signing session. REQ-SIGN-047
const DISTRUST: Duration = Duration::from_secs(3600);

/// The last known state of each signer node by name. A node counts as reachable until a check fails.
pub struct Monitor {
    reachable: BTreeMap<String, Arc<AtomicBool>>,
    /// The time of the last failure in a signing session, by key group and node. A client of one key group can cause
    /// failures there, and they must not change the order for another one. REQ-SIGN-051
    failures: Mutex<BTreeMap<(String, String), Instant>>,
    turn: AtomicUsize,
}

impl Monitor {
    /// Starts one check task for each signer node.
    pub fn start(signers: &BTreeMap<String, Signer>) -> Self {
        let mut reachable = BTreeMap::new();
        for (name, signer) in signers {
            let state = Arc::new(AtomicBool::new(true));
            tokio::spawn(watch(Link::new(signer.endpoint.clone()), Arc::clone(&state)));
            reachable.insert(name.clone(), state);
        }
        Self { reachable, failures: Mutex::default(), turn: AtomicUsize::new(0) }
    }

    pub fn count(&self) -> usize {
        self.reachable.values().filter(|state| state.load(Ordering::Relaxed)).count()
    }

    /// Remembers that a node failed in a signing session.
    pub fn failed(&self, key_id: &str, name: &str) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures.insert((key_id.to_owned(), name.to_owned()), Instant::now());
    }

    /// Returns all participant IDs in the order in which a signing session asks them. Each call starts at another
    /// node, so the nodes share the work. Behind them are the nodes that failed in a session, the last one
    /// at the end, and then the unreachable nodes.
    pub fn candidates(&self, key_id: &str, signers: &[String]) -> Vec<u16> {
        self.candidates_at(key_id, signers, Instant::now())
    }

    fn candidates_at(&self, key_id: &str, signers: &[String], now: Instant) -> Vec<u16> {
        let turn = self.turn.fetch_add(1, Ordering::Relaxed) % signers.len().max(1);
        let mut order: Vec<_> = (1..).zip(signers).collect();
        order.rotate_left(turn);
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        order.sort_by_key(|(_, name)| {
            let down = self.reachable.get(*name).is_none_or(|state| !state.load(Ordering::Relaxed));
            let failure = failures.get(&(key_id.to_owned(), (*name).clone()));
            let failure = failure.filter(|time| now.saturating_duration_since(**time) < DISTRUST);
            (down, failure.copied())
        });
        order.into_iter().map(|(id, _)| id).collect()
    }
}

async fn watch(mut link: Link, state: Arc<AtomicBool>) {
    loop {
        let mut answers = false;
        // The second attempt uses a new connection, because the node can have closed the first one.
        for _ in 0..2 {
            let answer = timeout(ANSWER_LIMIT, link.get::<SignerHealth>("/internal/health")).await;
            // A node with a full disk still answers, but it cannot take part in a session. REQ-OPS-019
            answers = matches!(answer, Ok(Ok(health)) if health.storage_ok);
            if answers {
                break;
            }
        }
        if state.swap(answers, Ordering::Relaxed) != answers {
            log::message(if answers { "signer_reachable" } else { "signer_unreachable" }, link.name());
        }
        sleep(INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ-SIGN-047, in both directions: a failed node waits behind the others, but only for one hour.
    #[test]
    fn a_failed_node_comes_last_for_one_hour() {
        let names: Vec<_> = (1..=5).map(|id| format!("signer-{id}")).collect();
        let state = |up| Arc::new(AtomicBool::new(up));
        let reachable = names.iter().map(|name| (name.clone(), state(name != "signer-5"))).collect();
        let monitor = Monitor { reachable, failures: Mutex::default(), turn: AtomicUsize::new(0) };
        let turns = |now| (0..5).map(|_| monitor.candidates_at("key-1", &names, now)).collect::<Vec<_>>();
        let start = Instant::now();
        let firsts: Vec<_> = turns(start).iter().map(|order| order[0]).collect();
        assert_eq!(firsts, [1, 2, 3, 4, 1]);

        monitor.failed("key-1", "signer-1");
        std::thread::sleep(Duration::from_millis(2));
        monitor.failed("key-1", "signer-3");
        let end = Instant::now();
        for order in turns(end).iter().chain(&turns(end + DISTRUST / 2)) {
            assert_eq!(order[2..], [1, 3, 5]);
        }
        let firsts: Vec<_> = turns(end + DISTRUST).iter().map(|order| order[0]).collect();
        assert_eq!(firsts, [1, 2, 3, 4, 1]);
    }
}
