//! Executes the generation rules in every reachable state, with a coordinator that can do anything.
//! REQ-TEST-032, REQ-REFR-008, 013, 015, 017 to 019, 021 to 026, 029, REQ-BKP-001, 004
//!
//! The model holds `n` signer nodes and up to `sessions` share generations. In each state the coordinator
//! can start any session on any base, let any node take part, and deliver any set of messages to any node.
//! Each operator can make a backup, and each node can lose its storage and return from its newest backup.
//! A crash needs no event of its own: every change is one transaction, and a lost session never finishes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use smpc_proto::generation::{Generation, Generations, State};
use std::collections::HashSet;

type Id = u8;

/// One signer node, its newest backup, and every statement that it ever signed, as bit sets of generations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Node {
    held: Generations<Id>,
    backup: Generations<Id>,
    joined: u8,
    confirmed: u8,
    activated: u8,
    receipts: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct World {
    /// The base of each session. Session 0 creates the key group.
    bases: Vec<Option<Id>>,
    nodes: Vec<Node>,
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Start(Option<Id>),
    Join(usize, Id),
    Finalize(usize, Id),
    Commit(usize, Id),
    Purge(usize, Id),
    Backup(usize),
    LoseStorage(usize),
}

/// The rules under test. The variants show that the check finds a wrong rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rules {
    Product,
    /// The approved plan had a limit on the number of held generations.
    Cap(usize),
    /// A refresh starts from a generation that the newest backup does not contain.
    NoBackupCheck,
    /// A purge does not wait for the backup receipts of the other nodes.
    NoReceipts,
    /// A commit deletes the former generation at once, as revision 3 of the specification did.
    DeleteAtCommit,
}

fn all(nodes: &[Node], bit: Id, set: impl Fn(&Node) -> u8) -> bool {
    nodes.iter().all(|node| set(node) >> bit & 1 == 1)
}

impl World {
    fn new(n: usize) -> Self {
        Self { bases: vec![], nodes: vec![Node::default(); n] }
    }

    fn may_use(&self, rules: Rules, at: usize, base: Option<Id>) -> bool {
        let held = &self.nodes[at].held;
        match (rules, base) {
            (Rules::NoBackupCheck, Some(base)) => held.usable(base).is_ok(),
            (Rules::Cap(cap), _) => held.list().len() < cap && held.next_epoch(base).is_ok(),
            _ => held.next_epoch(base).is_ok(),
        }
    }

    /// Applies an event. Returns false if the rules do not allow it.
    fn apply(&mut self, rules: Rules, event: Event) -> bool {
        match event {
            Event::Start(base) => self.bases.push(base),
            Event::Join(at, id) => {
                if !self.may_use(rules, at, self.bases[usize::from(id)]) {
                    return false;
                }
                self.nodes[at].joined |= 1 << id;
            }
            Event::Finalize(at, id) => {
                let base = self.bases[usize::from(id)];
                // The last step needs a share from every node, and a node finishes each session once.
                if self.nodes[at].confirmed >> id & 1 == 1
                    || !all(&self.nodes, id, |node| node.joined)
                    || !self.may_use(rules, at, base)
                {
                    return false;
                }
                let node = &mut self.nodes[at];
                if rules == Rules::NoBackupCheck && node.held.next_epoch(base).is_err() {
                    let mut marked = node.held.backup();
                    marked.finalize(id, base).unwrap();
                    let keep =
                        |old: &Generation<Id>| node.held.get(old.id).is_some_and(|held| held.backed_up);
                    let list = marked.list().iter().map(|old| Generation { backed_up: keep(old), ..*old });
                    node.held = Generations::new(list.collect());
                } else {
                    node.held.finalize(id, base).unwrap();
                }
                node.confirmed |= 1 << id;
            }
            Event::Commit(at, id) => {
                if !all(&self.nodes, id, |node| node.confirmed) || self.nodes[at].held.commit(id).is_err() {
                    return false;
                }
                let node = &mut self.nodes[at];
                if rules == Rules::DeleteAtCommit {
                    let list = node.held.list().iter().filter(|held| held.state != State::Retired);
                    node.held = Generations::new(list.copied().collect());
                }
                node.activated |= 1 << id;
            }
            Event::Purge(at, id) => {
                let receipts = rules == Rules::NoReceipts || all(&self.nodes, id, |node| node.receipts);
                return receipts
                    && all(&self.nodes, id, |node| node.activated)
                    && self.nodes[at].held.purge(id).is_ok();
            }
            Event::Backup(at) => {
                let node = &mut self.nodes[at];
                node.backup = node.held.backup();
                node.held.record_backup(&node.backup);
                node.receipts |= node.backup.list().iter().fold(0, |bits, held| bits | 1 << held.id);
            }
            Event::LoseStorage(at) => {
                let node = &mut self.nodes[at];
                if node.backup.list().is_empty() {
                    return false;
                }
                node.held = node.backup.clone();
                node.held.record_backup(&node.backup);
            }
        }
        true
    }

    fn events(&self, sessions: usize) -> Vec<Event> {
        let known = u8::try_from(self.bases.len()).unwrap();
        let mut events = Vec::new();
        if self.bases.len() < sessions {
            events.push(Event::Start(None));
            events.extend((0..known).map(|base| Event::Start(Some(base))));
        }
        for at in 0..self.nodes.len() {
            events.extend([Event::Backup(at), Event::LoseStorage(at)]);
            for id in 0..known {
                events.extend([
                    Event::Join(at, id),
                    Event::Finalize(at, id),
                    Event::Commit(at, id),
                    Event::Purge(at, id),
                ]);
            }
        }
        events
    }

    /// The generations that every node holds and that every newest backup contains.
    fn common(&self) -> impl Iterator<Item = Id> {
        let known = u8::try_from(self.bases.len()).unwrap();
        (0..known).filter(|id| {
            self.nodes.iter().all(|node| node.held.usable(*id).is_ok() && node.backup.get(*id).is_some())
        })
    }

    /// REQ-REFR-029: the property holds from the moment when every node has a backup of one common generation.
    fn is_safe(&self) -> bool {
        self.common().next().is_some()
    }

    /// Without a loss of storage, the coordinator alone cannot take the key group away.
    fn is_usable(&self) -> bool {
        let known = u8::try_from(self.bases.len()).unwrap();
        (0..known).any(|id| self.nodes.iter().all(|node| node.held.usable(id).is_ok()))
    }

    /// Lets an honest coordinator and honest operators finish the work. Returns the reason if they cannot.
    fn converge(mut self, rules: Rules) -> Result<(), &'static str> {
        let known = u8::try_from(self.bases.len()).unwrap();
        let nodes = 0..self.nodes.len();
        // First deliver the stored confirmations again, newest generation first. REQ-REFR-015
        for id in (0..known).rev() {
            let pending =
                self.nodes.iter().any(|node| node.held.get(id).is_some_and(|g| g.state == State::Pending));
            if pending && self.nodes.iter().all(|node| node.held.get(id).is_some()) {
                nodes.clone().for_each(|at| _ = self.apply(rules, Event::Commit(at, id)));
            }
        }
        let active = |world: &Self| -> HashSet<_> {
            world.nodes.iter().map(|node| node.held.active().map(|g| g.id)).collect()
        };
        if active(&self).len() != 1 {
            let base = self.common().last().ok_or("no common base")?;
            let id = known;
            self.apply(rules, Event::Start(Some(base)));
            for step in [Event::Join, Event::Finalize, Event::Commit] {
                if !nodes.clone().all(|at| self.apply(rules, step(at, id))) {
                    return Err("a node refused the refresh");
                }
            }
        }
        let id = self.nodes[0].held.active().ok_or("no active generation")?.id;
        nodes.clone().for_each(|at| _ = self.apply(rules, Event::Backup(at)));
        // The coordinator asks for lost activation statements again. A repeated commit returns them.
        nodes.clone().for_each(|at| _ = self.apply(rules, Event::Commit(at, id)));
        if !nodes.clone().all(|at| self.apply(rules, Event::Purge(at, id))) {
            return Err("a node refused the purge");
        }
        // An unfinished generation can stay as `PENDING` (REQ-REFR-021), but no other one can sign.
        let single = self.nodes.iter().all(|node| {
            node.held.list().iter().filter(|held| held.state != State::Pending).map(|held| held.id).eq([id])
        });
        if single { Ok(()) } else { Err("the nodes did not converge") }
    }

    /// The nodes are interchangeable, so one order stands for all of them.
    fn sorted(mut self) -> Self {
        for node in &mut self.nodes {
            for held in [&mut node.held, &mut node.backup] {
                let mut list = held.list().to_vec();
                list.sort_unstable_by_key(|generation| generation.id);
                *held = Generations::new(list);
            }
        }
        self.nodes.sort_by_cached_key(Node::pack);
        self
    }

    fn pack(&self) -> u128 {
        let bases = self.bases.iter().fold(0, |bits, base| bits << 3 | base.map_or(7, u128::from));
        let bits = bases << 3 | u128::try_from(self.bases.len()).unwrap();
        self.nodes.iter().fold(bits, |bits, node| bits << 36 | node.pack())
    }
}

impl Node {
    /// Packs a node with at most 4 generations into 36 bits. The epoch follows from the base.
    fn pack(&self) -> u128 {
        let state =
            |list: &Generations<Id>, id| list.get(id).map_or(0, |held| u128::from(held.state.number()));
        let mut bits = 0;
        for id in 0..4 {
            bits = bits << 2 | state(&self.held, id);
            bits = bits << 2 | state(&self.backup, id);
            assert!(self.held.get(id).is_none_or(|held| held.backed_up == self.backup.get(id).is_some()));
        }
        let sets = [self.joined, self.confirmed, self.activated, self.receipts];
        sets.iter().fold(bits, |bits, set| bits << 4 | u128::from(*set))
    }
}

struct Outcome {
    states: usize,
    failure: Option<(&'static str, World)>,
}

/// Visits every reachable state and checks it. Stops at the first failure.
fn explore(rules: Rules, n: usize, sessions: usize) -> Outcome {
    let mut seen = HashSet::new();
    // The two flags tell if each property held before. From then on it must hold in every later state.
    let mut open = vec![(World::new(n), false, false)];
    while let Some((world, was_safe, was_usable)) = open.pop() {
        let reason = if was_safe && !world.is_safe() {
            Some("the common generation is lost")
        } else if was_usable && !world.is_usable() {
            Some("the coordinator destroyed the key group")
        } else if world.is_safe() {
            world.clone().converge(rules).err()
        } else {
            None
        };
        if let Some(reason) = reason {
            return Outcome { states: seen.len(), failure: Some((reason, world)) };
        }
        for event in world.events(sessions) {
            let mut next = world.clone();
            if next.apply(rules, event) {
                let next = next.sorted();
                let safe = was_safe || next.is_safe();
                // Before all backups exist, a lost disk can end the key group. That is not a failure of the rules.
                let usable = next.is_usable() || was_usable && !matches!(event, Event::LoseStorage(_));
                if seen.insert((next.pack(), safe, usable)) {
                    open.push((next, safe, usable));
                }
            }
        }
    }
    Outcome { states: seen.len(), failure: None }
}

fn check(n: usize, sessions: usize) {
    let outcome = explore(Rules::Product, n, sessions);
    println!("{n} nodes, {sessions} sessions: {} states", outcome.states);
    assert!(outcome.failure.is_none(), "{:?}", outcome.failure);
}

#[test]
fn two_nodes_three_sessions() {
    check(2, 3);
}

#[test]
fn two_nodes_four_sessions() {
    check(2, 4);
}

#[test]
fn three_nodes_three_sessions() {
    check(3, 3);
}

#[test]
fn three_nodes_four_sessions() {
    check(3, 4);
}

/// Long random schedules for a 3-of-5 group. Each one ends with a check that honest parties can finish.
#[test]
fn five_nodes_random_schedules() {
    let mut random = 0x9e37_79b9_7f4a_7c15_u64;
    let mut pick = |limit: usize| {
        // xorshift64: the schedules are the same in every run.
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        usize::try_from(random >> 33).unwrap() % limit
    };
    let last_is_done = |world: &World| {
        let last = u8::try_from(world.bases.len() - 1).unwrap();
        all(&world.nodes, last, |node| node.activated)
    };
    let (mut deepest, mut purges) = (0, 0);
    for _ in 0..3000 {
        let mut world = World::new(5);
        let (mut safe, mut usable) = (false, false);
        for _ in 0..1500 {
            // Mostly refreshes on a held base, so that the schedules reach high epochs.
            let event = if world.bases.is_empty() {
                Event::Start(None)
            } else if world.bases.len() < 7 && pick(if last_is_done(&world) { 20 } else { 400 }) == 0 {
                Event::Start(world.nodes[pick(5)].held.active().map(|active| active.id))
            } else {
                let events = world.events(0);
                events[pick(events.len())]
            };
            if matches!(event, Event::LoseStorage(_)) && pick(20) != 0 {
                continue;
            }
            let before = world.clone();
            if !world.apply(Rules::Product, event) {
                world = before;
                continue;
            }
            purges += usize::from(matches!(event, Event::Purge(..)));
            let epochs = world.nodes.iter().filter_map(|node| node.held.active()).map(|active| active.epoch);
            deepest = deepest.max(epochs.max().unwrap_or(0));
            safe |= world.is_safe();
            usable = world.is_usable() || usable && !matches!(event, Event::LoseStorage(_));
            assert!(!safe || world.is_safe(), "{world:?}");
            assert!(!usable || world.is_usable(), "{world:?}");
        }
        if safe {
            world.clone().converge(Rules::Product).unwrap_or_else(|reason| panic!("{reason}: {world:?}"));
        }
    }
    println!("5 nodes: {purges} purges, highest epoch {deepest}");
    assert!(purges > 100 && deepest >= 4, "the schedules were too short: {purges} purges, epoch {deepest}");
}

/// The check must find each wrong rule. Otherwise it proves nothing.
#[test]
fn wrong_rules_are_found() {
    for (rules, sessions, expected) in [
        (Rules::Cap(2), 3, "a node refused the refresh"),
        (Rules::NoBackupCheck, 3, "the coordinator destroyed the key group"),
        (Rules::NoReceipts, 2, "the common generation is lost"),
        (Rules::DeleteAtCommit, 2, "the common generation is lost"),
    ] {
        let outcome = explore(rules, 2, sessions);
        let (reason, world) = outcome.failure.unwrap_or_else(|| panic!("{rules:?} was not found"));
        println!("{rules:?} after {} states: {reason}\n  {world:?}", outcome.states);
        assert_eq!(reason, expected, "{rules:?}");
    }
}
