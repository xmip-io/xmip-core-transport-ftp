//! FTPS: FTP over the estate's TLS (RFC 4217, explicit), behind the `tls`
//! feature.
//!
//! The client asks `AUTH TLS` in the clear; on `234` both ends hand the
//! control connection to TLS in place (`xmip-core-library-tls`, ADR-0033),
//! and the login follows guarded. `PBSZ 0` and `PROT P` then guard every
//! data connection: each is its own TLS session over the login's own
//! client configuration (`tls::ClientSettings::login`), so it
//! resumes the control connection's session where the server keeps one —
//! what a server that insists on session reuse checks (vsftpd's
//! `require_ssl_reuse`) — and no connection of another login does.
//! A transfer ends with TLS's own close before the socket's, so a
//! connection cut short is never read as a whole file.

use std::io::{self, BufReader, Write};
use std::net::TcpStream;
use std::sync::Arc;

use tls::duplex::{Reading, Split, Writing, split};
use transport::connected::nothing_ahead;
use transport::error::Result;

use crate::wire::{DataStream, Line};

/// `socket`, a connection to `server`, guarded as `settings` say — the
/// estate's one pair of trust store and name (`tls::ClientSettings`) — and
/// its handshake begun.
fn guard(settings: &tls::ClientSettings, server: &str, socket: TcpStream) -> Result<tls::Guarded> {
    Ok(settings.client(net::authority::host_of(server), socket)?)
}

/// The control connection to `server`, turned over to TLS once the server
/// agreed to `AUTH TLS`, its certificate checked as `settings` say — a
/// login's own (`tls::ClientSettings::login`).
///
/// # Errors
/// Where the server said more in the clear than its answer, or the handshake
/// failed, the server's certificate among the reasons.
pub fn control(settings: &tls::ClientSettings, server: &str, line: Line) -> Result<Line> {
    nothing_ahead(&line.reader)?;
    let socket = line.socket;
    let guarded = guard(settings, server, clone(&socket)?)?;
    Ok(over(split(guarded)?, socket))
}

/// The control connection on `socket`, read and written through TLS's
/// `halves` of it.
fn over<C>(halves: Split<C>, socket: TcpStream) -> Line
where
    Reading<C>: io::Read + Send + 'static,
    Writing<C>: Write + Send + 'static,
{
    Line {
        reader: BufReader::new(Box::new(halves.reading)),
        writer: Box::new(halves.writing),
        socket,
    }
}

/// A data connection to `server`, guarded as the login's `settings` say.
///
/// # Errors
/// Where the handshake could not be started.
pub fn data(
    settings: &tls::ClientSettings,
    server: &str,
    socket: TcpStream,
) -> Result<Box<dyn DataStream>> {
    Ok(Box::new(guard(settings, server, socket)?))
}

/// The server's side of `AUTH TLS`: the control connection on `line`,
/// guarded with `config`.
///
/// # Errors
/// Where the client said more in the clear than `AUTH TLS`, or the handshake
/// failed.
pub fn answered(config: &Arc<tls::ServerConfig>, line: Line) -> Result<Line> {
    nothing_ahead(&line.reader)?;
    let socket = line.socket;
    let guarded = tls::server(clone(&socket)?, Arc::clone(config))?;
    Ok(over(split(guarded)?, socket))
}

/// The server's side of a guarded data connection.
///
/// # Errors
/// Where the handshake could not be started.
pub fn served(config: &Arc<tls::ServerConfig>, socket: TcpStream) -> Result<Box<dyn DataStream>> {
    Ok(Box::new(tls::server(socket, Arc::clone(config))?))
}

/// Either end of a guarded transfer, ended alike: its handshake finished
/// first, since one that wrote nothing has not shaken hands yet, and a
/// close sent before the handshake is one TLS 1.3 does not trust, so the
/// peer reads the end as a cut; then TLS's close, then the socket's.
macro_rules! finished_by_tls {
    ($($guarded:ty),+) => {$(
        impl DataStream for $guarded {
            fn finish(&mut self) -> io::Result<()> {
                while self.conn.is_handshaking() {
                    self.conn.complete_io(&mut self.sock)?;
                }
                self.conn.send_close_notify();
                self.flush()?;
                drained(self, &self.sock.try_clone()?);
                Ok(())
            }
        }
    )+};
}

finished_by_tls!(tls::Guarded, tls::GuardedServer);

/// The writing half shut once TLS said the transfer is over, and whatever
/// the peer still sends read until it closes — a session ticket sent after
/// the handshake among it. Closed with that unread, a socket is reset
/// rather than closed (Windows does so), and the reset can take the last of
/// the file with it before the peer reads it. A read that fails ends the
/// draining as the peer's close does: the transfer was said over already.
fn drained(stream: &mut impl io::Read, socket: &TcpStream) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a peer that shut its end already is read to its close all the same"
    )]
    let _ = socket.shutdown(std::net::Shutdown::Write);
    let mut sink = [0; 512];
    while let Ok(read) = stream.read(&mut sink) {
        if read == 0 {
            break;
        }
    }
}

fn clone(socket: &TcpStream) -> Result<TcpStream> {
    socket
        .try_clone()
        .map_err(|e| transport::error::classify("cloning the control connection", &e))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use provision::{Order, Purpose, Source};
    use provision_self_signed::{SETTINGS, SelfSigned, TECHNOLOGY};
    use transport::Configured;
    use xcore::settings::given;

    /// A server's configuration for `localhost`, signed by the estate's own
    /// self-signed source, and a client's trusting it.
    pub(crate) fn certificate() -> (Arc<tls::ServerConfig>, Arc<tls::ClientConfig>) {
        let given = [
            given("source", TECHNOLOGY),
            given("names", "localhost"),
            given("lifetime", "1h"),
        ];
        let read = provision::read("node", &given, &[SETTINGS]).expect("read");
        let names = vec!["localhost".to_string()];
        let order = Order {
            purpose: Purpose::Node,
            names: &names,
            keep: std::path::Path::new("."),
        };
        let held = SelfSigned::configured(&read.settings)
            .obtain(&order)
            .expect("signed");
        let server = tls::server_config(held.chain.as_bytes(), held.key.as_bytes())
            .expect("a server configuration");
        let anchors = held.anchors.as_deref().unwrap_or_default();
        let client = tls::trusting(anchors.as_bytes()).expect("a client configuration");
        (Arc::new(server), Arc::new(client))
    }

    #[test]
    fn a_store_and_a_retrieve_cross_ftps_whole() {
        use std::net::TcpListener;
        use std::time::Duration;

        use transport::Transport;

        let (server, client) = certificate();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let store = crate::Store::default();
        let timeout = Some(Duration::from_secs(5));
        let serving = crate::serving(
            listener,
            store.clone(),
            (timeout, crate::fixture::check()),
            Some(server),
        )
        .expect("serving");
        let near = crate::FtpTransport::new(serving.address())
            .logging_in(crate::fixture::login())
            .timing_out_after(Duration::from_secs(5))
            .secured(tls::ClientSettings::trusting(client).named("localhost"));
        near.send("order.edi", b"UNB+UNOC").expect("stored");
        assert!(near.receive().expect("found").is_empty());
        let taken = near
            .receive()
            .expect("claimed")
            .remove(0)
            .taken()
            .expect("read");
        assert_eq!(taken.bytes, b"UNB+UNOC");
        assert!(store.files().is_empty(), "accepted, deleted");
        serving.stop().expect("stopped");
    }

    /// A server demanding a client certificate its anchor takes admits a
    /// Party's `mutual-tls` identity, its certificate read through its
    /// secret at each login and never said, and refuses a login presenting
    /// none (ADR-0019, clause 3, amendment 2026-12-03).
    #[test]
    fn a_partys_certificate_is_presented_where_the_server_demands_one_and_none_is_refused() {
        use std::net::TcpListener;
        use std::time::Duration;

        use transport::Transport;
        use transport::secured::Kept;

        let server = tls::fixture::signed("localhost");
        let party = tls::fixture::signed("party-x");
        let kept = Arc::new(Kept::default());
        kept.set("party-x.tls", xcore::SecretKind::Certificate, &party.1);
        let secret = server.1.as_bytes();
        let identity = tls::Identity::from_pem(secret, secret, party.0.as_bytes())
            .expect("the server's identity");
        let demanding = Arc::new(identity.server().expect("verifying clients"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let store = crate::Store::default();
        let timeout = Some(Duration::from_secs(5));
        let serving = crate::serving(
            listener,
            store.clone(),
            (timeout, crate::fixture::check()),
            Some(demanding),
        )
        .expect("serving");
        let checked = tls::ClientSettings::anchored(server.0.as_bytes())
            .expect("anchored")
            .named("localhost");
        let near = || {
            crate::FtpTransport::new(serving.address())
                .logging_in(crate::fixture::login())
                .timing_out_after(Duration::from_secs(5))
                .secured(checked.clone())
        };
        let refused = near()
            .send("none.edi", b"UNB")
            .expect_err("no certificate presented");
        assert!(store.files().is_empty(), "{refused}");

        let presenting = kept.party(
            "party-x",
            &[(transport::Frame::Certificate, "CN=party-x", "party-x.tls")],
        );
        assert!(!format!("{presenting:?}").contains(&party.1));
        let near = near().presenting(presenting).expect("kept");
        near.send("order.edi", b"UNB+UNOC")
            .expect("stored, the Party's certificate presented");
        assert_eq!(store.read("order.edi").as_deref(), Some(&b"UNB+UNOC"[..]));
        serving.stop().expect("stopped");
    }

    /// What was said in the clear behind `AUTH TLS` is never lost to the
    /// handshake nor taken for a command: the far end closes.
    #[test]
    fn a_client_that_says_more_than_auth_tls_in_the_clear_is_let_go() {
        use std::io::{Read, Write};
        let (server, _) = certificate();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        let timeout = Some(std::time::Duration::from_secs(5));
        let checks = (timeout, crate::fixture::check());
        let serving = crate::serving(listener, crate::Store::default(), checks, Some(server))
            .expect("serving");
        let mut client =
            transport::socket::connect_tcp(serving.address(), timeout).expect("connected");
        client
            .write_all(b"AUTH TLS\r\nNOOP\r\n")
            .expect("both at once");
        let mut said = String::new();
        client.read_to_string(&mut said).expect("closed");
        assert!(said.contains("234 "), "{said}");
        assert!(!said.contains("200 "), "the command is not taken: {said}");
        serving.stop().expect("stopped");
    }

    /// A server, or somebody on the path, that says more than its answer
    /// before TLS is refused, its words never read as said inside TLS.
    #[test]
    fn a_server_that_says_more_than_its_answer_in_the_clear_is_refused() {
        use std::io::{BufRead, Write};
        use transport::Transport;
        let (_, client) = certificate();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        let address = listener.local_addr().expect("address").to_string();
        let far = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepted");
            (&stream).write_all(b"220 ready\r\n").expect("greeted");
            let mut asked = String::new();
            std::io::BufReader::new(&stream)
                .read_line(&mut asked)
                .expect("asked");
            (&stream)
                .write_all(b"234 go\r\n230 logged in\r\n")
                .expect("answered");
            asked
        });
        let refused = crate::FtpTransport::new(address)
            .logging_in(crate::fixture::login())
            .timing_out_after(std::time::Duration::from_secs(5))
            .secured(tls::ClientSettings::trusting(client).named("localhost"))
            .send("order.edi", b"UNB")
            .expect_err("more before TLS");
        assert!(refused.message.contains("more before TLS"), "{refused}");
        assert_eq!(far.join().expect("the server"), "AUTH TLS\r\n");
    }
}
