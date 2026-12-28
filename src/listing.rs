//! A directory as an FTP server lists it: each entry's name, whether it is
//! a file, and what says it is unchanged — its size and modification time
//! (RFC 3659), from `MLSD`'s facts or from `SIZE` and `MDTM`, which write
//! them alike, so the two compare.

use std::io::{self, BufRead};

use net::{ceiling, read};
use transport::error::Result;

/// The lines `reader` carries to its end, each under
/// [`net::read::MAX_LINE`] and all of them, with what holding each takes,
/// under `most` bytes.
///
/// # Errors
/// Where the connection broke, a line is not UTF-8, or a line or the whole
/// listing is over its ceiling.
pub fn lines(reader: &mut impl BufRead, most: usize) -> Result<Vec<String>> {
    let (mut lines, mut held) = (Vec::new(), 0usize);
    while let Some(line) = read::line(reader)? {
        held = held
            .saturating_add(size_of::<String>())
            .saturating_add(line.len());
        ceiling::within(held, most, "Xmip reads in one listing")?;
        lines.push(line);
    }
    Ok(lines)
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
        let named = lines(&mut &b"a.edi\r\nb.edi\n"[..], 1000).expect("two names");
        assert_eq!(named, ["a.edi", "b.edi"]);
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
    fn a_fact_line_reads_back_as_written_and_a_directory_is_no_file() {
        let line = written("order.edi", Kind::File(12), "20261013120000");
        let file = fact_line(&line).expect("a file");
        assert_eq!(file.name, "order.edi");
        assert!(file.file);
        assert_eq!(
            file.stamp,
            Stamp::of(Some("12".into()), Some("20261013120000".into()))
        );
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
