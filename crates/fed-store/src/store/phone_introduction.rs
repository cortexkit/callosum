use super::{
    made_conn, make_tx, running_conn, sweep_tx, working_computer, Made, MadeFrom, LIFETIME_MS,
};
use crate::store::phone_management::{current_device_conn, current_phone_conn, CurrentPhoneStatus};
use crate::store::{with_write_transaction, DeviceClass, FedStore, PublicKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneIntroductionError {
    SameComputer,
    PairingChanged,
    NotAvailable,
    /// The introduction was ready to commit, but the store did not confirm the commit.
    Unknown,
}

impl FedStore {
    /// Store a new introduction after confirmation. The caller and both computers are
    /// identified by their keys and the ceremony counters frozen before the question.
    /// Before calling, runtime checks that these computers still need to pair
    /// with each other and that local policy permits the introduction. `allowed`
    /// reads the live policy again after any wait for the writer. It must not
    /// block or call back into the store.
    pub fn guarded_phone_introduction_make(
        &self,
        caller: (PublicKey, u64),
        left: (PublicKey, u64),
        right: (PublicKey, u64),
        now: u64,
        allowed: impl FnOnce() -> bool,
    ) -> Result<Made, PhoneIntroductionError> {
        use PhoneIntroductionError::*;

        if left.0 == right.0 {
            return Err(SameComputer);
        }
        let incarnation = self.incarnation();
        let mut committing_introduction = false;
        let made = with_write_transaction(self, |tx| {
            match current_phone_conn(tx, incarnation, caller.0, caller.1)? {
                CurrentPhoneStatus::Current => {}
                CurrentPhoneStatus::PairingChanged => return Ok(Err(PairingChanged)),
                CurrentPhoneStatus::NotCurrent => return Ok(Err(NotAvailable)),
            }
            for (key, counter) in [left, right] {
                let current = current_device_conn(tx, incarnation, key)?;
                if !current.is_some_and(|device| {
                    device.class == Some(DeviceClass::Computer)
                        && device.ceremony_counter == counter
                }) {
                    return Ok(Err(PairingChanged));
                }
            }
            for (key, _) in [left, right] {
                if !working_computer(tx, key)?.is_some_and(|working| working.machine_id.is_some()) {
                    return Ok(Err(NotAvailable));
                }
            }
            // An expired row does not block a new introduction. Sweep only after
            // the guards succeed so a refusal does not change any introduction.
            if running_conn(tx, left.0, right.0)?
                .is_some_and(|running| running.created_ms > now.saturating_sub(LIFETIME_MS))
            {
                return Ok(Err(NotAvailable));
            }
            if !allowed() {
                return Ok(Err(NotAvailable));
            }
            sweep_tx(tx, now)?;
            let id = make_tx(tx, left, right, MadeFrom::Request, now)?
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let made = made_conn(tx, id)?.ok_or(rusqlite::Error::InvalidQuery)?;
            committing_introduction = true;
            Ok(Ok(made))
        })
        .map_err(|_| {
            if committing_introduction {
                Unknown
            } else {
                NotAvailable
            }
        })??;
        self.management_signals.introductions_changed();
        Ok(made)
    }
}
