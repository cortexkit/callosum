//! Bounded replay history for one peer. A row is both its FIFO position and
//! the data reached by its membership index.

use std::{
    cell::Cell,
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    num::NonZeroU16,
    sync::Arc,
};

use fed_core::frame::EffectRef;
use hashbrown::HashTable;

/// Settled-effect memory per peer: a bounded ring, not a durable ledger.
pub(super) const SETTLED_RING: usize = 4096;
const _: () = assert!(SETTLED_RING <= u16::MAX as usize);

#[derive(Clone, Copy)]
struct Row {
    seq: u64,
    incarnation: NonZeroU16,
    claim: Option<NonZeroU16>,
}

#[derive(Debug)]
pub(super) struct Unavailable;

#[derive(Default)]
pub(super) struct SettledRing {
    rows: Vec<Row>,
    members: HashTable<u16>,
    hash: RandomState,
    oldest: u16,
    incarnations: TextPool,
    claims: TextPool,
    failed: Cell<bool>,
}

impl SettledRing {
    #[cfg(test)]
    pub(super) fn entries(&self) -> impl Iterator<Item = (&str, u64, Option<&str>)> {
        let (newer, older) = self.rows.split_at(usize::from(self.oldest));
        older.iter().chain(newer).map(|row| {
            (
                self.incarnations.get(row.incarnation).unwrap(),
                row.seq,
                row.claim.map(|id| self.claims.get(id).unwrap()),
            )
        })
    }

    pub(super) fn contains(&self, effect: &EffectRef) -> Result<bool, Unavailable> {
        Ok(self.find(effect, self.key_hash(effect))?.is_some())
    }

    /// Outer `None` means there is no row; inner `None` means it had no claim.
    pub(super) fn claim(&self, effect: &EffectRef) -> Result<Option<Option<&str>>, Unavailable> {
        self.find(effect, self.key_hash(effect))?
            .map(|index| {
                self.rows[usize::from(index)]
                    .claim
                    .map(|id| self.claims.get(id).ok_or_else(|| self.fail()))
                    .transpose()
            })
            .transpose()
    }

    pub(super) fn insert(
        &mut self,
        effect: &EffectRef,
        claim: Option<&str>,
    ) -> Result<(), Unavailable> {
        if self.insert_row(effect, claim).is_err() {
            return Err(self.fail());
        }
        self.check()
    }

    fn key_hash(&self, effect: &EffectRef) -> u64 {
        self.hash
            .hash_one((effect.incarnation.as_str(), effect.seq))
    }

    fn find(&self, effect: &EffectRef, hash: u64) -> Result<Option<u16>, Unavailable> {
        self.check()?;
        let found = self.members.find(hash, |&index| {
            if let Some((row, incarnation)) = self.row_key(index) {
                row.seq == effect.seq && incarnation == effect.incarnation
            } else {
                self.fail();
                false
            }
        });
        self.check()?;
        Ok(found.copied())
    }

    fn row_key(&self, index: u16) -> Option<(Row, &str)> {
        let row = *self.rows.get(usize::from(index))?;
        Some((row, self.incarnations.get(row.incarnation)?))
    }

    fn check(&self) -> Result<(), Unavailable> {
        if self.failed.get() || self.members.len() != self.rows.len() {
            Err(self.fail())
        } else {
            Ok(())
        }
    }

    fn fail(&self) -> Unavailable {
        self.failed.set(true);
        Unavailable
    }

    fn insert_row(&mut self, effect: &EffectRef, claim: Option<&str>) -> Result<(), Unavailable> {
        let hash = self.key_hash(effect);
        if self.find(effect, hash)?.is_some() {
            // A replay cannot change the remembered claim or extend its lifetime.
            return Ok(());
        }
        let full = self.rows.len() == SETTLED_RING;
        let index = if full {
            let index = self.oldest;
            let (row, incarnation) = self.row_key(index).ok_or(Unavailable)?;
            let hash = self.hash.hash_one((incarnation, row.seq));
            self.members
                .find_entry(hash, |&member| member == index)
                .map_err(|_| Unavailable)?
                .remove();
            self.incarnations.release(row.incarnation)?;
            if let Some(claim) = row.claim {
                self.claims.release(claim)?;
            }
            self.oldest = ((usize::from(index) + 1) % SETTLED_RING) as u16;
            index
        } else {
            self.rows.len() as u16
        };
        let row = Row {
            seq: effect.seq,
            incarnation: self.incarnations.acquire(&effect.incarnation)?,
            claim: claim.map(|text| self.claims.acquire(text)).transpose()?,
        };
        if full {
            self.rows[usize::from(index)] = row;
        } else {
            self.rows.push(row);
        }
        self.members.insert_unique(hash, index, |&index| {
            let key = self
                .rows
                .get(usize::from(index))
                .and_then(|row| Some((self.incarnations.get(row.incarnation)?, row.seq)));
            if let Some(key) = key {
                self.hash.hash_one(key)
            } else {
                // Rehashing cannot return a Result. Keep the error sticky so
                // no lookup can use the incomplete index to admit a call.
                self.failed.set(true);
                0
            }
        });
        Ok(())
    }
}

enum TextSlot {
    Used { text: Arc<str>, refs: u16 },
    Free(Option<NonZeroU16>),
}

/// A claim or incarnation is owned once, even though it can be found by text
/// or by its row's compact ID. The last row returns the slot to a free list.
#[derive(Default)]
struct TextPool {
    ids: HashMap<Arc<str>, NonZeroU16>,
    slots: Vec<TextSlot>,
    free: Option<NonZeroU16>,
}

impl TextPool {
    fn get(&self, id: NonZeroU16) -> Option<&str> {
        match self.slots.get(usize::from(id.get() - 1))? {
            TextSlot::Used { text, .. } => Some(text),
            TextSlot::Free(_) => None,
        }
    }

    fn acquire(&mut self, text: &str) -> Result<NonZeroU16, Unavailable> {
        if let Some(&id) = self.ids.get(text) {
            let Some(TextSlot::Used { text: stored, refs }) =
                self.slots.get_mut(usize::from(id.get() - 1))
            else {
                return Err(Unavailable);
            };
            if stored.as_ref() != text {
                return Err(Unavailable);
            }
            *refs = refs.checked_add(1).ok_or(Unavailable)?;
            return Ok(id);
        }
        let text: Arc<str> = text.into();
        let used = TextSlot::Used {
            text: Arc::clone(&text),
            refs: 1,
        };
        let id = if let Some(id) = self.free {
            let slot = self
                .slots
                .get_mut(usize::from(id.get() - 1))
                .ok_or(Unavailable)?;
            let TextSlot::Free(next) = slot else {
                return Err(Unavailable);
            };
            self.free = *next;
            *slot = used;
            id
        } else {
            if self.slots.len() == SETTLED_RING {
                return Err(Unavailable);
            }
            self.slots.push(used);
            NonZeroU16::new(self.slots.len() as u16).ok_or(Unavailable)?
        };
        self.ids.insert(text, id);
        Ok(id)
    }

    fn release(&mut self, id: NonZeroU16) -> Result<(), Unavailable> {
        let slot = self
            .slots
            .get_mut(usize::from(id.get() - 1))
            .ok_or(Unavailable)?;
        let TextSlot::Used { text, refs } = slot else {
            return Err(Unavailable);
        };
        *refs = refs.checked_sub(1).ok_or(Unavailable)?;
        if *refs == 0 {
            if self.ids.remove(text.as_ref()) != Some(id) {
                return Err(Unavailable);
            }
            *slot = TextSlot::Free(self.free);
            self.free = Some(id);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "settled_ring_tests.rs"]
mod tests;
