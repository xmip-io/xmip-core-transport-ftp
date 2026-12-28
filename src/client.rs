//! The client's side: a control connection, kept between transfers, and a
//! passive data connection per transfer — stream mode says a file has
//! ended by closing its data connection, so that one is the protocol's to
//! open each time. Either is guarded where the client speaks FTPS
//! (`secure.rs`).

use std::fmt;
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use transport::error::{Result, TransportError, classify};
use transport::one_line::one_line;
use transport::pool::{Pooled, alive};
use transport::{Login, Zeroizing, login_line, socket};

use crate::listing::{self, Stamp};
use crate::reply::{self, Reply};
#[cfg(feature = "tls")]
use crate::secure;
use crate::wire::{Data, Line};

/// One logged-in control connection, kept between transfers while the
/// server keeps it open.
#[derive(Debug)]
pub struct Client {
    line: Line,
    /// The server a guarded transfer checks the certificate of.
    #[cfg(feature = "tls")]
    server: String,
    timeout: Option<Duration>,
    /// Whether the server answers `MLSD`; asked once, by the first listing.
    listing: Option<bool>,
    /// The files the last listing named in no UTF-8, as far as each reads.
    pub(crate) passed_over: Vec<String>,
    /// The login's own TLS settings, where it speaks FTPS.
    #[cfg(feature = "tls")]
    secured: Option<tls::ClientSettings>,
    /// A command as it goes out, written whole here first so it leaves in
    /// one write; kept for the next, emptied once sent, and wiped once the
    /// `PASS` has gone out of it ([`login_line`]).
    sent: Zeroizing<Vec<u8>>,
}

impl Client {
    /// Connect to `server`, log in, and switch to binary. With no `login`
    /// it presents nothing, which a server that checks who logs in refuses.
    ///
    /// # Errors
    /// Where the server could not be reached, did not greet, or refused the
    /// login.
    pub fn connect(server: &str, login: Option<&Login>, timeout: Option<Duration>) -> Result<Self> {
        let mut client = Self::greeted(server, timeout)?;
        client.logged_in(login)?;
        Ok(client)
    }

    /// The control connection to `server`, in the clear, its greeting read.
    fn greeted(server: &str, timeout: Option<Duration>) -> Result<Self> {
        let stream = socket::connect_tcp(server, timeout)?;
        let mut client = Self {
            line: Line::plain(stream)?,
            #[cfg(feature = "tls")]
            server: server.to_string(),
            timeout,
            listing: None,
            passed_over: Vec::new(),
            #[cfg(feature = "tls")]
            secured: None,
            sent: login_line(),
        };
        client.completion("the greeting")?;
        Ok(client)
    }

    /// Connect to `server` as FTPS: `AUTH TLS` before the login, then every
    /// transfer guarded (RFC 4217).
    ///
    /// # Errors
    /// As [`Self::connect`], and where the server refused TLS or the
    /// handshake failed.
    #[cfg(feature = "tls")]
    pub fn connect_secured(
        server: &str,
        login: Option<&Login>,
        timeout: Option<Duration>,
        secured: &tls::ClientSettings,
    ) -> Result<Self> {
        let secured = secured.login()?;
        let mut plain = Self::greeted(server, timeout)?;
        let auth = plain.command(format_args!("AUTH TLS"))?;
        if auth.code != 234 {
            return Err(refused("TLS", &auth));
        }
        let mut client = Self {
            line: secure::control(&secured, server, plain.line)?,
            secured: Some(secured),
            ..plain
        };
        client.logged_in(login)?;
        for command in ["PBSZ 0", "PROT P"] {
            client.completed(format_args!("{command}"), "data protection")?;
        }
        Ok(client)
    }

    fn logged_in(&mut self, login: Option<&Login>) -> Result<()> {
        if let Some(login) = login {
            self.presented(login)?;
        }
        self.completed(format_args!("TYPE I"), "binary mode")
    }

    /// `USER`, and `PASS` where the server asks for one.
    fn presented(&mut self, login: &Login) -> Result<()> {
        let user = self.command(format_args!("USER {}", login.user))?;
        if user.is_intermediate() {
            let admitted = self.completed(
                format_args!("PASS {}", login.password.as_str()),
                "the login",
            );
            self.sent = login_line();
            admitted?;
        } else if !user.is_completion() {
            return Err(refused("the user", &user));
        }
        Ok(())
    }

    /// Send one command and read its reply. A reply waits on each command,
    /// so each is flushed as it is written.
    ///
    /// # Errors
    /// Where `command` holds a line end or a NUL, and nothing is sent, or the
    /// control connection broke.
    pub fn command(&mut self, command: fmt::Arguments<'_>) -> Result<Reply> {
        let failed = |e| classify("sending a command", &e);
        let sent = write!(self.sent, "{command}")
            .map_err(failed)
            .and_then(|()| one_line(&self.sent, "an ftp command"))
            .and_then(|()| {
                self.sent.extend_from_slice(b"\r\n");
                self.line.writer.write_all(&self.sent).map_err(failed)
            })
            .and_then(|()| self.line.writer.flush().map_err(failed));
        self.sent.clear();
        sent?;
        reply::read(&mut self.line.reader)
    }

    /// Change to `directory` (`CWD`), where a Location's address names one.
    ///
    /// # Errors
    /// Where the server refused the directory or the connection broke.
    pub fn change_directory(&mut self, directory: &str) -> Result<()> {
        self.completed(format_args!("CWD {directory}"), "the directory")
    }

    /// Send `command` and hold its reply to a completion.
    fn completed(&mut self, command: fmt::Arguments<'_>, what: &str) -> Result<()> {
        let reply = self.command(command)?;
        reply.is_completion().ok_or_else(|| refused(what, &reply))
    }

    /// Store `outgoing`'s body as `name` in the current directory, written
    /// to the data connection as it is read, never whole in memory. A send
    /// stores it beside its target and renames it over it
    /// ([`Self::place`]).
    ///
    /// # Errors
    /// Where the server refused the store, or the body or the data
    /// connection broke.
    pub fn store(&mut self, name: &str, outgoing: &transport::Outgoing<'_>) -> Result<()> {
        let mut data = self.opened(format_args!("STOR {name}"), "the store")?;
        let written = outgoing.write_to(&mut data).and_then(|_| data.finish());
        // Its completion read either way, so the control connection stays
        // in step and what a failed store left can be deleted.
        let completed = self.completion("the store");
        written.and(completed)
    }

    /// Start retrieving `name` from the current directory: the data
    /// connection to read it from, to its end. The control connection is
    /// the transfer's until [`Self::retrieved`] reads its completion.
    ///
    /// # Errors
    /// Where the file is not there or the data connection could not open.
    pub fn retrieving(&mut self, name: &str) -> Result<Data> {
        self.opened(format_args!("RETR {name}"), "the retrieve")
    }

    /// The server's completion of a retrieve whose data connection was read
    /// to its end and closed.
    ///
    /// # Errors
    /// Where the server said the transfer failed.
    pub fn retrieved(&mut self) -> Result<()> {
        self.completion("the retrieve")
    }

    /// The names `NLST` gives, of the current directory or of `directory`.
    ///
    /// # Errors
    /// Where the listing was refused or the data connection broke.
    pub fn names_in(&mut self, directory: Option<&str>) -> Result<Vec<String>> {
        let data = match directory {
            Some(directory) => self.opened(format_args!("NLST {directory}"), "the listing")?,
            None => self.opened(format_args!("NLST"), "the listing")?,
        };
        let (lines, unreadable) = self.listed(data)?;
        let names = |lines: Vec<String>| {
            let named = lines.iter().filter(|line| !line.is_empty());
            named.map(|line| listing::named(line).to_string()).collect()
        };
        self.passed_over = names(unreadable);
        Ok(names(lines))
    }

    /// The lines a listing's data connection carries, read to its end, those
    /// that are no UTF-8 beside the rest ([`listing::lines`]), and
    /// the server's completion after them, read either way so the control
    /// connection stays in step. A connection that broke is an error, never
    /// a shorter listing.
    fn listed(&mut self, data: Data) -> Result<(Vec<String>, Vec<String>)> {
        let lines = listing::lines(&mut BufReader::new(data), net::MAX_BODY);
        let completed = self.completion("the listing");
        lines.and_then(|lines| completed.map(|()| lines))
    }

    /// The names in the current directory, one per line of `NLST`.
    ///
    /// # Errors
    /// Where the listing was refused or the data connection broke.
    pub fn names(&mut self) -> Result<Vec<String>> {
        self.names_in(None)
    }

    /// Every entry of the current directory with its kind and stamp:
    /// `MLSD` (RFC 3659) where the server answers it, else `NLST` and each
    /// name's [`Self::stamp`], every name then taken for a file.
    ///
    /// # Errors
    /// Where the listing was refused or the data connection broke.
    pub fn listing(&mut self) -> Result<Vec<listing::Entry>> {
        if self.listing != Some(false) {
            let data = self.passive()?;
            let opened = self.command(format_args!("MLSD"))?;
            if opened.is_preliminary() {
                self.listing = Some(true);
                let data = self.guarded(data)?;
                let (lines, unreadable) = self.listed(data)?;
                let entries = |lines: Vec<String>| -> Vec<listing::Entry> {
                    let read = lines.iter().filter_map(|line| listing::fact_line(line));
                    read.collect()
                };
                let left = entries(unreadable).into_iter().filter(|entry| entry.file);
                self.passed_over = left.map(|entry| entry.name).collect();
                return Ok(entries(lines));
            }
            if opened.is_transient() {
                return Err(refused("the listing", &opened));
            }
            self.listing = Some(false);
        }
        let names = self.names()?;
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let stamp = self.stamp(&name)?;
            entries.push(listing::Entry::file(name, stamp));
        }
        Ok(entries)
    }

    /// What says `name` is unchanged: its length (`SIZE`) and its
    /// modification time (`MDTM`), RFC 3659, as the server writes them.
    /// `None` where the server answers neither — it is gone, or cannot say.
    ///
    /// # Errors
    /// Where the control connection broke.
    pub fn stamp(&mut self, name: &str) -> Result<Option<Stamp>> {
        let size = self.command(format_args!("SIZE {name}"))?;
        let time = self.command(format_args!("MDTM {name}"))?;
        let answered = |reply: &Reply| (reply.code == 213).then(|| reply.text.trim().to_string());
        Ok(Stamp::of(answered(&size), answered(&time)))
    }

    /// Delete `name`.
    ///
    /// # Errors
    /// Where the server refused.
    pub fn delete(&mut self, name: &str) -> Result<()> {
        self.completed(format_args!("DELE {name}"), "the delete")
    }

    /// Rename `from` to `to`: `RNFR`, then `RNTO`. The reply that ended it:
    /// `RNFR`'s where it was refused, `RNTO`'s otherwise.
    ///
    /// # Errors
    /// Where the control connection broke.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<Reply> {
        let asked = self.command(format_args!("RNFR {from}"))?;
        if !asked.is_intermediate() {
            return Ok(asked);
        }
        self.command(format_args!("RNTO {to}"))
    }

    /// Say goodbye.
    ///
    /// # Errors
    /// Where the control connection was already gone.
    pub fn quit(mut self) -> Result<()> {
        self.command(format_args!("QUIT")).map(|_| ())
    }

    /// A data connection for `command`, opened once the server said it is
    /// about to transfer.
    fn opened(&mut self, command: fmt::Arguments<'_>, what: &str) -> Result<Data> {
        let data = self.passive()?;
        let opened = self.command(command)?;
        if !opened.is_preliminary() {
            return Err(refused(what, &opened));
        }
        self.guarded(data)
    }

    fn passive(&mut self) -> Result<TcpStream> {
        let reply = self.command(format_args!("PASV"))?;
        if reply.code != 227 {
            return Err(refused("passive mode", &reply));
        }
        // The connect is bounded as well as the reads. It was bare until
        // 2026-09-21, and a machine out of ephemeral ports waited without end.
        // The address is written out here, where the socket helper reads one.
        let address = reply.passive_address()?.to_string();
        socket::connect_tcp(&address, self.timeout)
    }

    /// `socket` as this client's transfers speak: guarded where it speaks
    /// FTPS.
    #[cfg_attr(
        not(feature = "tls"),
        expect(
            clippy::unnecessary_wraps,
            clippy::unused_self,
            reason = "the build with tls guards the socket where this client speaks FTPS, and \
                      both builds share one signature"
        )
    )]
    fn guarded(&self, socket: TcpStream) -> Result<Data> {
        #[cfg(feature = "tls")]
        if let Some(settings) = &self.secured {
            return Ok(Data::over(secure::data(settings, &self.server, socket)?));
        }
        Ok(Data::plain(socket))
    }

    /// The reply the server sends unasked — its greeting, a transfer's
    /// completion — held to a completion.
    fn completion(&mut self, what: &str) -> Result<()> {
        let reply = reply::read(&mut self.line.reader)?;
        reply.is_completion().ok_or_else(|| refused(what, &reply))
    }
}

impl Pooled for Client {
    /// While the server has not closed the control connection — an idle
    /// timeout closes it, with a 421 first.
    fn usable(&mut self) -> bool {
        alive(&self.line.socket)
    }
}

/// The server's `reply` to `what`, as a failure: retryable where the reply
/// is transient.
#[must_use]
pub fn refused(what: &str, reply: &Reply) -> TransportError {
    let message = format!(
        "the server answered {what} with {} {}",
        reply.code, reply.text
    );
    if reply.is_transient() {
        TransportError::retryable(message)
    } else {
        TransportError::permanent(message)
    }
}
