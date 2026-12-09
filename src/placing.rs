//! A sent file put in place over FTP: stored beside its target under a name
//! no receive takes, and renamed over it (`RNFR`, `RNTO`) once whole and
//! kept, as the file family puts every sent file in place
//! (`transport::claim::Claimant::place`; ADR-0024 clause 5, amendment
//! 2026-12-05). A reader at the far end, Xmip's receive or a Party's own
//! poller, finds the target as it was or whole, never in between. Until
//! 2026-12-05 a send stored its target's name, so a poller could take it
//! half stored and a send that failed left a part under the real name (open
//! problem 276).
//!
//! **What `RNTO` does onto a name that exists each server decides**: RFC
//! 959 says nothing of it. Many replace it, as `rename(2)` does; some refuse
//! it, Xmip's own far end among them, as the claim needs. An `RNTO` refused
//! where the target lies there deletes the target (`DELE`) and renames
//! again: a moment with no file under its name, never a part of one.
//!
//! A send that fails deletes what it stored. Where the connection broke
//! first, the file stays under the mark, and a Receive Location of the node
//! over that directory removes it as the node starts again
//! (`transport::claim::Claimant::recover`).

use transport::Outgoing;
use transport::claim::{Claimant, Placing};
use transport::error::Result;

use crate::client::{Client, refused};

impl Client {
    /// `outgoing`'s body put in place as `name` in the current directory:
    /// stored beside it under the name `claimant` gives, and renamed over
    /// it once whole and kept ([`Outgoing::kept`]).
    ///
    /// # Errors
    /// Where the body could not be read, the Ledger did not keep it, or the
    /// server refused a step; the target is left as it was.
    pub fn place(
        &mut self,
        claimant: &Claimant,
        name: &str,
        outgoing: &Outgoing<'_>,
    ) -> Result<()> {
        claimant.place(
            name,
            &mut Beside {
                client: self,
                outgoing,
            },
            || outgoing.kept(),
        )
    }

    /// `written` renamed over `target`: where the server refuses `RNTO`
    /// onto the target lying there, the target deleted and the rename made
    /// again.
    ///
    /// # Errors
    /// Where the server refused `RNFR`, or `RNTO` with no target to delete
    /// or after it was deleted.
    pub fn replace(&mut self, written: &str, target: &str) -> Result<()> {
        let mut deleted = false;
        loop {
            let from = self.command(format_args!("RNFR {written}"))?;
            if !from.is_intermediate() {
                return Err(refused("the rename", &from));
            }
            let to = self.command(format_args!("RNTO {target}"))?;
            if to.is_completion() {
                return Ok(());
            }
            if deleted || !self.command(format_args!("DELE {target}"))?.is_completion() {
                return Err(refused("the rename", &to));
            }
            deleted = true;
        }
    }
}

/// A send's file at the far end: the control connection it is stored over,
/// and the body it is stored from.
struct Beside<'c, 'o, 'b> {
    client: &'c mut Client,
    outgoing: &'o Outgoing<'b>,
}

impl Placing for Beside<'_, '_, '_> {
    fn write(&mut self, written: &str) -> Result<()> {
        self.client.store(written, self.outgoing)
    }

    fn replace(&mut self, written: &str, target: &str) -> Result<()> {
        self.client.replace(written, target)
    }

    fn discard(&mut self, written: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a file the delete leaves stays under the mark no receive takes, and the \
                      node's Receive Location over the directory removes it as the node starts \
                      again"
        )]
        let _ = self.client.delete(written);
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::collections::BTreeMap;
    use std::time::Duration;

    use transport::claim::is_unfinished;
    use transport::{Configured as _, Transport};

    use crate::{Event, FtpTransport};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Open problem 276, 2026-12-05: a send stored its target's name, so a
    /// reader could take it half stored. It is stored beside the target and
    /// renamed over it, the target deleted first where the server refuses a
    /// rename onto it, as Xmip's own far end does; the far end hands up each
    /// file under its name as it is renamed into place, and a send that
    /// fails leaves the target as it was and nothing beside it.
    #[test]
    fn a_sent_file_is_renamed_into_place_whole_or_not_at_all() {
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let near = FtpTransport::new(address)
            .logging_in(crate::fixture::login())
            .timing_out_after(secs(2));
        assert_matches!(near.holds_back(), Some(_));
        let sender = std::thread::spawn(move || {
            near.send("1.edi", b"UNB old")?;
            near.send("1.edi", b"UNB new")?;
            let short = transport::Outgoing::new(100_000, || Ok(Box::new(&b"UNB"[..])));
            Ok::<_, transport::TransportError>(near.send_from("1.edi", short).is_err())
        });
        let files = BTreeMap::from([("0.edi".to_string(), b"UNA".to_vec())]);
        let mut session = far_end
            .accept_one(&listener, crate::fixture::check())
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("serving") {
            events.push(event);
        }
        assert!(
            sender.join().expect("thread").expect("sent"),
            "the short one"
        );
        let stored: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Stored(taken) => Some((taken.origin_uri.as_str(), taken.bytes.as_slice())),
                _ => None,
            })
            .collect();
        let [(old_at, old), (new_at, new)] = stored.as_slice() else {
            panic!("two stored: {events:?}");
        };
        assert!(
            [old_at, new_at]
                .iter()
                .all(|origin| origin.ends_with("/1.edi"))
        );
        assert_eq!((*old, *new), (&b"UNB old"[..], &b"UNB new"[..]));
        assert!(
            events.contains(&Event::Deleted("1.edi".to_string())),
            "the target deleted before the second rename: {events:?}"
        );
        let left = session.files();
        assert!(left.keys().all(|name| !is_unfinished(name)), "{left:?}");
        assert_eq!(left.get("1.edi").map(Vec::as_slice), Some(&b"UNB new"[..]));
    }
}
