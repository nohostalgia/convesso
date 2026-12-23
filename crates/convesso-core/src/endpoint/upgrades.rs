//! The upgrades in flight, and on a profile that keeps a table of indices
//! ([`Config::INDEXED`]) the index of what is due among them: a poll then
//! costs the upgrades that changed or whose time came, not every upgrade
//! held. A bounded profile holds a few upgrades and walks them.
//!
//! The only way to change an upgrade is through [`Upgrades`]: `get_mut` and
//! `insert_empty` mark what they reach, and the next [`Upgrades::next_due`]
//! looks at it again, with the upgrades whose time came.

use super::{Key, UpgradeOf};
use crate::dos::SourceKey;
use crate::storage::{Config, Maybe, Table};
use crate::time::Instant;

/// What a poll makes of an upgrade it looks at.
pub(super) enum Due {
    /// It has something to do now.
    Acts,
    /// It would act, but its packet waits for the relay's link: it is
    /// looked at again at each poll, until the link takes it.
    Held,
    /// Nothing until its time, or a packet.
    Waits,
}

/// The upgrades in flight, and their index.
pub(super) struct Upgrades<C: Config> {
    table: C::Upgrades<Key, UpgradeOf<C>>,
    /// Upgrades to look at again: changed, due by their time, or held by
    /// the link. Indexed profiles only.
    marked: C::Indices<Key, ()>,
    /// Each upgrade not marked, by the time it wakes. Indexed profiles only.
    due: C::Indices<(Instant, Key), ()>,
    /// The time each upgrade in `due` is filed under. Indexed profiles only.
    filed: C::Indices<Key, Instant>,
    /// How many upgrades this endpoint answers, as the responder.
    answering: usize,
    /// Whether an upgrade changed since a poll last found none to act.
    touched: bool,
    /// The source each answered upgrade came from, counted as its rate is
    /// ([`SourceKey::rate_key`]). Indexed profiles only.
    origins: C::Indices<Key, SourceKey>,
    /// How many answered upgrades each source has in flight. Indexed
    /// profiles only.
    by_source: C::Indices<SourceKey, u32>,
    /// Upgrades looked at, for the tests: what a packet costs.
    #[cfg(any(test, feature = "testing"))]
    visits: core::cell::Cell<usize>,
}

impl<C: Config> Upgrades<C> {
    /// No upgrade, built at compile time.
    #[cfg_attr(
        any(test, feature = "testing"),
        allow(
            clippy::declare_interior_mutable_const,
            reason = "the tests' count of upgrades looked at: each endpoint built has its own"
        )
    )]
    pub(super) const EMPTY: Self = Self {
        table: <C::Upgrades<Key, UpgradeOf<C>> as Table<Key, UpgradeOf<C>>>::EMPTY,
        marked: <C::Indices<Key, ()> as Table<Key, ()>>::EMPTY,
        due: <C::Indices<(Instant, Key), ()> as Table<(Instant, Key), ()>>::EMPTY,
        filed: <C::Indices<Key, Instant> as Table<Key, Instant>>::EMPTY,
        answering: 0,
        touched: false,
        origins: <C::Indices<Key, SourceKey> as Table<Key, SourceKey>>::EMPTY,
        by_source: <C::Indices<SourceKey, u32> as Table<SourceKey, u32>>::EMPTY,
        #[cfg(any(test, feature = "testing"))]
        visits: core::cell::Cell::new(0),
    };

    /// Makes room for `upgrades` upgrades, once.
    pub(super) fn reserve(&mut self, upgrades: usize) {
        self.table.reserve(upgrades);
    }

    #[cfg(any(test, feature = "testing"))]
    fn visit(&self) {
        self.visits.set(self.visits.get() + 1);
    }

    #[cfg(not(any(test, feature = "testing")))]
    #[allow(clippy::unused_self, reason = "counted only in the tests")]
    const fn visit(&self) {}

    /// How many upgrades the index and the walks looked at so far.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn visits(&self) -> usize {
        self.visits.get()
    }

    pub(super) fn get(&self, key: &Key) -> Option<&UpgradeOf<C>> {
        self.table.get(key)
    }

    /// The upgrade for `key`, to change: it is looked at again.
    pub(super) fn get_mut(&mut self, key: &Key) -> Option<&mut UpgradeOf<C>> {
        let upgrade = self.table.get_mut(key)?;
        self.touched = true;
        if C::INDEXED {
            // Unbounded: an index always finds room.
            let _ = self.marked.insert(*key, ());
        }
        Some(upgrade)
    }

    /// The slot for a new upgrade of `key`, none being held; `None` when the
    /// table is full. It is looked at again. `answered`: this endpoint is
    /// the responder, and the upgrade came from that source, if any.
    pub(super) fn insert_empty(
        &mut self,
        key: Key,
        answered: Option<Option<SourceKey>>,
    ) -> Option<&mut UpgradeOf<C>> {
        if self.table.get(&key).is_some() {
            self.discard(&key);
        }
        let upgrade = self.table.insert_empty(key).ok()?;
        self.touched = true;
        if C::INDEXED {
            let _ = self.marked.insert(key, ());
        }
        if let Some(source) = answered {
            self.answering += 1;
            if C::INDEXED
                && let Some(source) = source.map(|source| source.rate_key())
            {
                let _ = self.origins.insert(key, source);
                let count = self.by_source.get(&source).copied().unwrap_or(0);
                let _ = self.by_source.insert(source, count + 1);
            }
        }
        Some(upgrade)
    }

    /// Drops the upgrade for `key`, and its place in the index.
    pub(super) fn discard(&mut self, key: &Key) {
        let Some(upgrade) = self.table.get(key) else {
            return;
        };
        if matches!(upgrade, Maybe::Some(upgrade) if upgrade.is_responder()) {
            self.answering = self.answering.saturating_sub(1);
        }
        if C::INDEXED {
            self.marked.remove(key);
            if let Some(at) = self.filed.remove(key) {
                self.due.remove(&(at, *key));
            }
            if let Some(source) = self.origins.remove(key) {
                match self.by_source.get(&source).copied() {
                    Some(count) if count > 1 => {
                        let _ = self.by_source.insert(source, count - 1);
                    }
                    _ => {
                        self.by_source.remove(&source);
                    }
                }
            }
        }
        self.table.discard(key);
    }

    /// Whether an upgrade changed since a poll last found none to act: one
    /// may ask for a KEM operation.
    pub(super) const fn touched(&self) -> bool {
        self.touched
    }

    /// How many upgrades this endpoint answers, as the responder.
    pub(super) const fn answering(&self) -> usize {
        self.answering
    }

    /// How many of the upgrades this endpoint answers came from `source`,
    /// counted as its rate is. A bounded profile, without an index, walks
    /// its few upgrades and asks `source_of` where each came from.
    pub(super) fn answering_from(
        &self,
        source: &SourceKey,
        source_of: impl Fn(&Key) -> Option<SourceKey>,
    ) -> usize {
        let source = source.rate_key();
        if C::INDEXED {
            return self
                .by_source
                .get(&source)
                .map_or(0, |count| usize::try_from(*count).unwrap_or(usize::MAX));
        }
        let mut count = 0;
        self.for_each(|key, upgrade| {
            if matches!(upgrade, Maybe::Some(upgrade) if upgrade.is_responder())
                && source_of(key).map(|from| from.rate_key()) == Some(source)
            {
                count += 1;
            }
        });
        count
    }

    pub(super) fn len(&self) -> usize {
        self.table.len()
    }

    /// The most upgrades it holds, or `None` when it grows without limit.
    pub(super) fn capacity(&self) -> Option<usize> {
        self.table.capacity()
    }

    /// Every upgrade held: for a bounded profile, which has no index.
    pub(super) fn for_each(&self, mut f: impl FnMut(&Key, &UpgradeOf<C>)) {
        self.table.for_each(|key, upgrade| {
            self.visit();
            f(key, upgrade);
        });
    }

    /// The first upgrade with something to do at `now`, as `judge` says.
    /// Indexed, it looks only at those marked and those whose time came;
    /// each that waits is filed under the time it wakes.
    pub(super) fn next_due(
        &mut self,
        now: Instant,
        mut judge: impl FnMut(&Key, &UpgradeOf<C>) -> Due,
    ) -> Option<Key> {
        if !C::INDEXED {
            let mut found = None;
            self.for_each(|key, upgrade| {
                if found.is_none() && matches!(judge(key, upgrade), Due::Acts) {
                    found = Some(*key);
                }
            });
            self.touched = found.is_some();
            return found;
        }
        while let Some(&(at, key)) = self.due.first().map(|(entry, ())| entry) {
            if at > now {
                break;
            }
            self.due.remove(&(at, key));
            self.filed.remove(&key);
            let _ = self.marked.insert(key, ());
        }
        let mut found = None;
        let (table, due, filed) = (&self.table, &mut self.due, &mut self.filed);
        #[cfg(any(test, feature = "testing"))]
        let visits = &self.visits;
        self.marked.retain(|key, ()| {
            if found.is_some() {
                return true;
            }
            #[cfg(any(test, feature = "testing"))]
            visits.set(visits.get() + 1);
            let Some(upgrade) = table.get(key) else {
                return false;
            };
            match judge(key, upgrade) {
                Due::Acts => {
                    found = Some(*key);
                    true
                }
                Due::Held => true,
                Due::Waits => {
                    if let Maybe::Some(upgrade) = upgrade {
                        let at = upgrade.wakes_at();
                        if filed.get(key) != Some(&at) {
                            if let Some(old) = filed.remove(key) {
                                due.remove(&(old, *key));
                            }
                            let _ = filed.insert(*key, at);
                            let _ = due.insert((at, *key), ());
                        }
                    }
                    false
                }
            }
        });
        self.touched = found.is_some();
        found
    }

    /// The earliest time any upgrade wakes. Indexed: the first filed, and
    /// each marked one, which the last poll held or did not look at.
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        if !C::INDEXED {
            let mut next: Option<Instant> = None;
            self.for_each(|_, upgrade| {
                if let Maybe::Some(upgrade) = upgrade {
                    let at = upgrade.wakes_at();
                    next = Some(next.map_or(at, |n| n.min(at)));
                }
            });
            return next;
        }
        let mut next = self.due.first().map(|(&(at, _), ())| at);
        self.marked.for_each(|key, ()| {
            self.visit();
            if let Some(Maybe::Some(upgrade)) = self.table.get(key) {
                let at = upgrade.wakes_at();
                next = Some(next.map_or(at, |n| n.min(at)));
            }
        });
        next
    }

    /// Asserts that the index holds every upgrade: each marked, or filed
    /// under the time it wakes.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn check(&self) {
        if !C::INDEXED {
            return;
        }
        self.table.for_each(|key, upgrade| {
            if self.marked.get(key).is_some() {
                return;
            }
            let Maybe::Some(upgrade) = upgrade else {
                return;
            };
            let at = upgrade.wakes_at();
            assert_eq!(
                self.filed.get(key),
                Some(&at),
                "{key:?}: filed under its time"
            );
            assert!(self.due.get(&(at, *key)).is_some(), "{key:?}: not due");
        });
        assert_eq!(self.filed.len(), self.due.len(), "one filing each");
    }
}
