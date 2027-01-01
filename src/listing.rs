//! A directory as an FTP server lists it: each entry's name, whether it is
//! a file, and what says it is unchanged — its size and modification time
//! (RFC 3659), from `MLSD`'s facts or from `SIZE` and `MDTM`, which write
//! them alike, so the two compare.

use std::io::{self, BufRead};

use net::{ceiling, read};
use transport::error::Result;

/// The lines `reader` carries to its end, each with its line end taken off:
/// those that are UTF-8, and beside them, as far as each reads, those that
/// are not, whose names no command could give back. Each is under
/// [`net::read::MAX_LINE`], and all of them, with what holding each takes,
/// under `most` bytes.
///
/// # Errors
/// Where the connection broke, or a line or the whole listing is over its
/// ceiling.
pub fn lines(reader: &mut impl BufRead, most: usize) -> Result<(Vec<String>, Vec<String>)> {
    let (mut lines, mut unreadable, mut held) = (Vec::new(), Vec::new(), 0usize);
    let mut line = Vec::new();
    while read::until(reader, b'\n', read::MAX_LINE, &mut line)? > 0 {
        held = held
            .saturating_add(size_of::<String>())
            .saturating_add(line.len());
        ceiling::within(held, most, "Xmip reads in one listing")?;
        line.pop_if(|last| *last == b'\n');
        line.pop_if(|last| *last == b'\r');
        match String::from_utf8(std::mem::take(&mut line)) {
            Ok(line) => lines.push(line),
            Err(e) => unreadable.push(String::from_utf8_lossy(e.as_bytes()).into_owned()),
        }
    }
    Ok((lines, unreadable))
}

/// What says a listed file is unchanged: its size and its modification
/// time, as the server writes them; either may be missing where the server
/// does not say.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Stamp {
    pub size: Option<String>,
    pub modified: Option<String>,
}

impl Stamp {
    /// The stamp of a size and a time; `None` where neither was given.
    #[must_use]
    pub fn of(size: Option<String>, modified: Option<String>) -> Option<Self> {
        (size.is_some() || modified.is_some()).then_some(Self { size, modified })
    }

    /// When it was last written, in nanoseconds since the Unix epoch: the
    /// server's `time-val`, `20261004080000` or `20261004080000.250`, which is
    /// UTC (RFC 3659 section 2.3). Nothing where it gave none, or no time.
    #[must_use]
    pub fn modified_at(&self) -> Option<i128> {
        let text = self.modified.as_deref()?;
        let part = |from: usize, to: usize| text.get(from..to);
        codec::civil::read_rfc3339(&format!(
            "{}-{}-{}T{}:{}:{}{}Z",
            part(0, 4)?,
            part(4, 6)?,
            part(6, 8)?,
            part(8, 10)?,
            part(10, 12)?,
            part(12, 14)?,
            text.get(14..)?
        ))
    }
}

/// One entry of a listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub name: String,
    /// A file, not a directory.
    pub file: bool,
    pub stamp: Option<Stamp>,
}

impl Entry {
    /// A file named `name`, stamped `stamp`.
    #[must_use]
    pub fn file(name: String, stamp: Option<Stamp>) -> Self {
        Self {
            name,
            file: true,
            stamp,
        }
    }
}

/// One line of `MLSD`: `fact=value;…; name`. `None` for `.` and `..`, and a
/// line that is not one.
#[must_use]
pub fn fact_line(line: &str) -> Option<Entry> {
    let (facts, name) = line.split_once(' ')?;
    let mut kind = "file";
    let (mut size, mut modified) = (None, None);
    // A fact's name and the type's value are compared in any case, as they
    // stand rather than lowered into a copy.
    for fact in facts.split(';').filter(|fact| !fact.is_empty()) {
        let (key, value) = fact.split_once('=')?;
        if key.eq_ignore_ascii_case("type") {
            kind = value;
        } else if key.eq_ignore_ascii_case("size") {
            size = Some(value.to_string());
        } else if key.eq_ignore_ascii_case("modify") {
            modified = Some(value.to_string());
        }
    }
    if kind.eq_ignore_ascii_case("cdir") || kind.eq_ignore_ascii_case("pdir") || name.is_empty() {
        return None;
    }
    Some(Entry {
        name: name.to_string(),
        file: kind.eq_ignore_ascii_case("file"),
        stamp: Stamp::of(size, modified),
    })
}

/// The name a line of `NLST` gives: past any folder the server writes before
/// it.
#[must_use]
pub fn named(line: &str) -> &str {
    line.rsplit_once('/').map_or(line, |(_, name)| name)
}

/// What a server lists: a file of its size, or a directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    File(usize),
    Directory,
}

/// The `MLSD` line of an entry, as a server writes it, its line end
/// included, onto `out`.
///
/// # Errors
/// Where `out` could not be written.
pub fn write_facts(
    out: &mut impl io::Write,
    name: &str,
    kind: Kind,
    modified: &str,
) -> io::Result<()> {
    match kind {
        Kind::File(size) => write!(out, "type=file;size={size};modify={modified}; {name}\r\n"),
        Kind::Directory => write!(out, "type=dir;modify={modified}; {name}\r\n"),
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_line_or_a_listing_that_never_ends_is_refused_at_its_ceiling() {
        let endless = lines(&mut io::BufReader::new(io::repeat(b'a')), usize::MAX)
            .expect_err("a line without an end");
        assert!(endless.message.contains("is over the"), "{endless}");
        // Empty lines take room as well.
        let whole = lines(&mut io::BufReader::new(io::repeat(b'\n')), 1000)
            .expect_err("a listing without an end");
        assert!(whole.message.contains("one listing"), "{whole}");
        assert!(!whole.retryable, "{whole}");
    }

    /// The line `write_facts` writes, its line end taken off as a client
    /// reads it.
    fn written(name: &str, kind: Kind, modified: &str) -> String {
        let mut out = Vec::new();
        write_facts(&mut out, name, kind, modified).expect("written");
        let line = String::from_utf8(out).expect("text");
        line.trim_end().to_string()
    }

    #[test]
    fn a_line_that_is_no_text_is_set_aside_and_the_rest_are_read() {
        let mut listing = &b"type=file; a.edi\r\ntype=file; \xe5.edi\r\nin/b.edi\n"[..];
        let (read, unreadable) = lines(&mut listing, 1000).expect("read");
        assert_eq!(read, ["type=file; a.edi", "in/b.edi"]);
        assert_eq!(unreadable, ["type=file; \u{fffd}.edi"]);
        assert_eq!(named("in/b.edi"), "b.edi");
        assert_eq!(named("b.edi"), "b.edi");
    }

    #[test]
    fn a_fact_line_reads_back_as_written_and_a_directory_is_no_file() {
        let line = written("order.edi", Kind::File(12), "20261013120000");
        let file = fact_line(&line).expect("a file");
        assert_eq!(file.name, "order.edi");
        assert!(file.file);
        assert_eq!(
            file.stamp,
            Stamp::of(Some("12".into()), Some("20261013120000".into()))
        );
        let at = |modified: &str| Stamp::of(None, Some(modified.into()))?.modified_at();
        assert_eq!(at("20261004080000"), Some(1_791_100_800_000_000_000));
        assert_eq!(at("20261004080000.250"), Some(1_791_100_800_250_000_000));
        assert_eq!(at("1"), None, "no time");
        let turn = fact_line(&written("a.xmip-claim", Kind::Directory, "1")).expect("a directory");
        assert!(!turn.file);
        assert_matches!(fact_line("type=cdir; ."), None);
        assert_matches!(fact_line("nonsense"), None);
        assert_eq!(
            fact_line("Type=File;Size=3; spaced name.edi").map(|entry| entry.name),
            Some("spaced name.edi".to_string())
        );
    }
}
