//! The rules for share generations at one signer node, without input or output.
//!
//! A refresh replaces the shares of all signer nodes, but no two nodes change at the same moment, and each
//! node can lose its storage. These rules keep one generation that every node holds and that every newest
//! backup contains (REQ-REFR-029). `tests/generations.rs` executes them in every reachable state.

use smpc_crypto::Hash;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// Stored, but not yet confirmed by all signer nodes. It cannot sign.
    Pending,
    /// The newest confirmed generation.
    Active,
    /// A former generation. It can still sign until a purge.
    Retired,
}

impl State {
    /// The number of this state in storage and in a signed key status.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Pending => 1,
            Self::Active => 2,
            Self::Retired => 3,
        }
    }

    #[must_use]
    pub const fn from_number(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::Pending),
            2 => Some(Self::Active),
            3 => Some(Self::Retired),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Active => "ACTIVE",
            Self::Retired => "RETIRED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Generation<I = Hash> {
    pub id: I,
    pub epoch: u64,
    pub state: State,
    /// True if the newest backup of this node contains the generation.
    pub backed_up: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The key group already exists.
    KeyExists,
    /// The node does not hold the named generation in a usable state.
    NotHeld,
    /// The newest backup does not contain the needed generation.
    BackupRequired,
}

/// All share generations of one key group at one signer node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Generations<I = Hash>(Vec<Generation<I>>);

impl<I> Default for Generations<I> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<I: Copy + Eq> Generations<I> {
    #[must_use]
    pub const fn new(list: Vec<Generation<I>>) -> Self {
        Self(list)
    }

    #[must_use]
    pub fn list(&self) -> &[Generation<I>] {
        &self.0
    }

    #[must_use]
    pub fn get(&self, id: I) -> Option<&Generation<I>> {
        self.0.iter().find(|generation| generation.id == id)
    }

    #[must_use]
    pub fn active(&self) -> Option<&Generation<I>> {
        self.0.iter().find(|generation| generation.state == State::Active)
    }

    /// Returns the generation if it can sign or can be the base of a refresh. REQ-REFR-022
    pub fn usable(&self, id: I) -> Result<&Generation<I>, Refusal> {
        self.get(id).filter(|generation| generation.state != State::Pending).ok_or(Refusal::NotHeld)
    }

    /// Decides if a creation (`base` is `None`) or a refresh can start or finish now. Returns the new epoch.
    ///
    /// A node asks twice, because another session can remove the base between the first and the last step.
    pub fn next_epoch(&self, base: Option<I>) -> Result<u64, Refusal> {
        let Some(base) = base else {
            let empty = self.0.iter().all(|generation| generation.state == State::Pending);
            return if empty { Ok(1) } else { Err(Refusal::KeyExists) };
        };
        let base = self.usable(base)?;
        if base.backed_up { Ok(base.epoch.saturating_add(1)) } else { Err(Refusal::BackupRequired) }
    }

    /// Adds a generation as `PENDING` and removes an older `PENDING` one. REQ-REFR-013, 024
    pub fn finalize(&mut self, id: I, base: Option<I>) -> Result<(), Refusal> {
        let epoch = self.next_epoch(base)?;
        self.0.retain(|generation| generation.state != State::Pending);
        self.0.push(Generation { id, epoch, state: State::Pending, backed_up: false });
        Ok(())
    }

    /// Makes a generation `ACTIVE` after `n` matching confirmations. REQ-REFR-008, 025
    ///
    /// Returns false if an earlier commit already did that.
    pub fn commit(&mut self, id: I) -> Result<bool, Refusal> {
        match self.get(id).ok_or(Refusal::NotHeld)?.state {
            State::Active | State::Retired => return Ok(false),
            State::Pending => {}
        }
        for generation in &mut self.0 {
            generation.state = if generation.id == id { State::Active } else { State::Retired };
        }
        self.0.retain(|generation| generation.state == State::Active || generation.backed_up);
        Ok(true)
    }

    /// Checks that a purge for this generation can run. REQ-REFR-018
    pub fn check_purge(&self, id: I) -> Result<(), Refusal> {
        let active = self.active().filter(|active| active.id == id).ok_or(Refusal::NotHeld)?;
        if active.backed_up { Ok(()) } else { Err(Refusal::BackupRequired) }
    }

    /// Removes every `RETIRED` generation after `n` activation statements and `n` backup receipts for the
    /// `ACTIVE` one. Returns the number of removed generations.
    pub fn purge(&mut self, id: I) -> Result<usize, Refusal> {
        self.check_purge(id)?;
        let before = self.0.len();
        self.0.retain(|generation| generation.state != State::Retired);
        Ok(before - self.0.len())
    }

    /// Returns the content of a backup that starts now. It has no `PENDING` generation. REQ-BKP-001
    #[must_use]
    pub fn backup(&self) -> Self {
        let held = self.0.iter().filter(|generation| generation.state != State::Pending);
        Self(held.map(|generation| Generation { backed_up: true, ..*generation }).collect())
    }

    /// Records the content of the newest backup. REQ-BKP-004, 010
    pub fn record_backup(&mut self, backup: &Self) {
        for generation in &mut self.0 {
            generation.backed_up = backup.get(generation.id).is_some();
        }
    }
}
