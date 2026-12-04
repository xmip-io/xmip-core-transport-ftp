//! A session's arrivals: a file stored under its own name, handed up as it
//! is stored, and a sent file stored beside its target, handed up as it is
//! renamed into place (`crate::placing`; ADR-0024 clause 5, amendment
//! 2026-12-05) — never under the name it was stored as, which no listing
//! takes. A rename onto a name that exists is refused, as the claim needs.

use net::read;
use transport::claim::{is_unfinished, may_arrive};
use transport::error::{Result, protocol_error};
use transport::taken::Taken;

use super::{Event, Session};

impl Session {
    /// `STOR`: the file, whole or not at all, and handed up where it may
    /// arrive.
    pub(super) fn store(&mut self, name: &str) -> Result<Option<Event>> {
        if self.passive.is_none() {
            self.reply(425, "use PASV first")?;
            return Err(protocol_error("a STOR without PASV"));
        }
        self.reply(150, "ok to send data")?;
        let mut data = self.data()?;
        let bytes = read::to_end(&mut data, net::MAX_BODY)?;
        drop(data);
        // Whole or not at all: nothing lists it half stored.
        self.store.write(name, bytes);
        self.reply(226, "transfer complete")?;
        Ok(may_arrive(name).then(|| self.arrived(name)))
    }

    /// `RNTO`: the file `RNFR` named renamed to `to`, refused onto a name
    /// that exists; a sent file renamed into place handed up.
    pub(super) fn rename_to(&mut self, to: &str) -> Result<Option<Event>> {
        let Some(from) = self.renaming.take() else {
            self.reply(503, "RNFR first")?;
            return Ok(None);
        };
        if !self.store.rename(&from, to) {
            self.reply(553, "the new name is taken, or the file is gone")?;
            return Ok(None);
        }
        self.reply(250, "renamed")?;
        Ok((is_unfinished(&from) && may_arrive(to)).then(|| self.arrived(to)))
    }

    /// The file `name` as it arrived.
    fn arrived(&self, name: &str) -> Event {
        let bytes = self.store.read(name).unwrap_or_default();
        Event::Stored(Taken::new(format!("ftp://{}/{name}", self.peer), bytes))
    }
}
