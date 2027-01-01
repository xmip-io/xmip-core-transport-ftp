#![forbid(unsafe_code)]
// FTP replies and listings from the far end are wire input: arithmetic and
// indexing on them are checked.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that arrive as files over FTP. One file is one Stream, its name
//! kept beside it.
//!
//! FTP is the Party drop box that predates every other one: a control
//! connection on port 21, a data connection per transfer, files in
//! directories. A Receive Location logs in, lists a directory and hands each
//! file back unread: the runtime reads its transfer as it asks, and the file
//! is deleted only when the receive cycle accepted it; a Send Location logs
//! in and stores each Message under the name the file family names it by
//! (`transport::file_name::Naming`; ADR-0024, amendment 2026-12-02): the
//! name it was received under, else its `name` pattern or the identifier,
//! stored beside it and renamed into place once whole ([`placing`]), so a
//! Party's poller never takes it half stored.
//! [`Session`] is one client's worth of server over one directory, the far
//! end a test stands up (ADR-0051); no Location accepts clients through it.
//! It admits a login only where the check it is handed admits it
//! (`net::login::Check`) and refuses anonymous FTP.
//!
//! What is here is RFC 959 in passive mode and binary type — the shape a
//! firewall lets through — and, behind the `tls` feature, FTPS: RFC 4217's
//! `AUTH TLS` and `PROT P` over the estate's TLS (`xmip-core-library-tls`,
//! ADR-0033), the control connection and every data connection guarded
//! ([`FtpTransport::secured`], an `ftps://` address), a client certificate
//! presented where the server asks for one and the Location is handed one
//! (`transport::Configured::FRAMES`).
//!
//! **A file is taken once it is finished, and by one node** (ADR-0024,
//! amendment 2026-10-13): the file family's claim, written once in the
//! transport capability (`transport::claim`), in FTP's words (`control.rs`)
//! — a listing takes a file whose size and modification time are what the
//! listing before found, takes its turn with `MKD`, and claims it with
//! `RNFR` and `RNTO` to a name recording the node and the time. Several
//! nodes may poll one directory; whichever rename succeeds has the file.
//! `Accepted` deletes the claimed file; `Refused` and `Failed` rename it
//! back under its dropped name, never over a file dropped there since.
//!
//! The origin URI carries what the server knew: `ftp://server/orders/1.edi`.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "default")]
pub mod control;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(test)]
mod fixture;
#[cfg(feature = "default")]
pub mod listing;
#[cfg(feature = "default")]
mod loopback;
#[cfg(feature = "default")]
pub mod placing;
#[cfg(feature = "default")]
pub mod reply;
#[cfg(feature = "tls")]
pub mod secure;
#[cfg(feature = "default")]
pub mod serving;
#[cfg(feature = "default")]
pub mod session;
#[cfg(feature = "default")]
pub mod store;
#[cfg(feature = "default")]
pub mod wire;

#[cfg(feature = "default")]
use std::borrow::Cow;
#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::sync::LazyLock;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::Client;
#[cfg(feature = "default")]
pub use control::Control;
#[cfg(feature = "default")]
use net::{Target, login::Check};
#[cfg(feature = "default")]
pub use reply::Reply;
#[cfg(feature = "default")]
pub use serving::{Guard, serving};
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
pub use store::Store;
#[cfg(feature = "default")]
use transport::claim::{Claimant, Claiming, Held, Site, Sited};
#[cfg(feature = "default")]
use transport::error::Result;
#[cfg(feature = "default")]
use transport::file_name::Naming;
#[cfg(feature = "default")]
use transport::socket;
#[cfg(feature = "default")]
use transport::{
    Arrived, Configured, Directions, Login, NodeStart, Pool, Presenting, ResourceClaim, Transport,
};
#[cfg(feature = "default")]
use xcore::settings::Settings;

/// The control port an address that names none is reached on, FTPS as FTP
/// (RFC 959, RFC 4217).
#[cfg(feature = "default")]
pub const PORT: u16 = 21;

/// Nobody: the login a password identity fills where the address names no
/// user, the identity's value naming one.
#[cfg(feature = "default")]
static NOBODY: LazyLock<Login> = LazyLock::new(Login::default);

#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct FtpTransport {
    server: String,
    /// Who it logs in as; nothing where it was given no one, which a server
    /// that checks who logs in refuses.
    login: Option<Login>,
    /// The identity it is handed, read at each login: the password its
    /// login presents and, over FTPS, the client certificate its
    /// handshakes present — the Location's own secret, a Party's or Xmip's
    /// own (ADR-0019, amendment 2026-10-29, and clause 3, amendment
    /// 2026-12-03).
    presenting: Option<Presenting>,
    /// The directory it lists and stores in, where the address names one.
    directory: Option<String>,
    /// How a send names the file it stores: its Location's `name` pattern.
    naming: Naming,
    timeout: Option<Duration>,
    /// The control connections a send stores on and a receive retrieves on,
    /// logged in once per server and kept, shared with what a receive
    /// handed back until each is acknowledged.
    controls: Pool<Control>,
    /// The claims made here, the stability check's memory, the refused
    /// files and those waiting to go back. Cloned, the same memory.
    claiming: Claiming<listing::Stamp>,
    /// FTPS, where given.
    #[cfg(feature = "tls")]
    secured: Option<tls::ClientSettings>,
}

#[cfg(feature = "default")]
impl FtpTransport {
    /// Speak to the server at `server`, presenting nothing until
    /// [`Self::logging_in`] or the identity it is handed
    /// ([`Configured::presenting`]).
    #[must_use]
    pub fn new(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            login: None,
            presenting: None,
            directory: None,
            naming: Naming::default(),
            timeout: None,
            controls: Pool::new(),
            claiming: Claiming::new(Claimant::process()),
            #[cfg(feature = "tls")]
            secured: None,
        }
    }

    /// Speak FTPS: `AUTH TLS` on the control connection and `PROT P` on
    /// every transfer, the server's certificate checked as `secured` says.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn secured(mut self, secured: tls::ClientSettings) -> Self {
        self.secured = Some(secured);
        self
    }

    /// The claimed files this Location could not return yet: each by its
    /// claimed name, and why. Each goes back as soon as its name is free.
    #[must_use]
    pub fn held(&self) -> Vec<Held> {
        self.claiming.held()
    }

    /// Log in as this.
    #[must_use]
    pub fn logging_in(mut self, login: Login) -> Self {
        self.login = Some(login);
        self
    }

    /// List and store in `directory` rather than where the login lands.
    #[must_use]
    pub fn in_directory(mut self, directory: impl Into<String>) -> Self {
        self.directory = Some(directory.into());
        self
    }

    /// Connect and log in.
    ///
    /// # Errors
    /// Where the server could not be reached or refused the login.
    pub fn connect(&self) -> Result<Client> {
        self.connect_to(&self.server)
    }

    /// Connect to `server` and log in, as FTPS where this transport speaks it,
    /// in the directory its address names where `server` is its own.
    fn connect_to(&self, server: &str) -> Result<Client> {
        let presenting = self.presenting.as_ref();
        let login = match (&self.login, presenting.and_then(Presenting::password)) {
            (None, None) => None,
            (login, _) => Some(transport::presenting::logged_in(
                login.as_ref().unwrap_or(&NOBODY),
                presenting,
                &self.channel(),
                "ftp",
            )?),
        };
        let login = login.as_ref();
        let connected = cfg_select! {
            feature = "tls" => match self.guard()? {
                Some(secured) => Client::connect_secured(server, login, self.timeout, &secured),
                None => Client::connect(server, login, self.timeout),
            },
            _ => Client::connect(server, login, self.timeout),
        };
        let mut client = connected?;
        if let Some(directory) = self.directory.as_deref().filter(|_| server == self.server) {
            client.change_directory(directory)?;
        }
        Ok(client)
    }

    /// Bind as the far end clients connect to, and report the address.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        socket::bind_tcp(&self.server)
    }

    /// Accept one client on an already-bound listener, its login admitted
    /// where `check` admits it.
    ///
    /// # Errors
    /// Where the connection could not be accepted.
    pub fn accept_one(&self, listener: &TcpListener, check: Check) -> Result<Session> {
        Session::accept(listener, self.timeout, check)
    }

    /// Where a target names the server and file itself — `ftp://host/name`
    /// — or is a name alone on this transport's server; the empty target, a
    /// Send Location's, names its server alone. This transport's server is
    /// borrowed; only one a target names is written out.
    fn resolve<'a>(&'a self, target: &'a str) -> (Cow<'a, str>, &'a str) {
        Target::under(Self::SCHEMES, target).map_or(
            (Cow::Borrowed(self.server.as_str()), target),
            |named| {
                let server = net::authority::with_default_port(named.authority(), PORT);
                (Cow::Owned(server), named.path())
            },
        )
    }
}

#[cfg(feature = "default")]
impl Transport for FtpTransport {
    fn name(&self) -> &'static str {
        "ftp"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("a receive lists again what is not yet told")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Polled("a receive lists the directory and returns")
    }

    /// The files a listing left where they lie ([`Claiming::turned_away`]).
    fn turned_away(&self) -> transport::Turned {
        self.claiming.turned_away()
    }

    /// Every file in the directory that is finished, not refused as it
    /// lies, and won — listed and claimed on the control connection kept
    /// for the server, logged in on the first receive — handed back unread,
    /// observed under the name it was dropped with, which a send writes it by.
    /// Each body is the claimed file's `RETR`, read as the runtime asks, and
    /// its server's completion. The verdict decides what becomes of it:
    /// `Accepted` deletes it (`DELE`), `Refused` renames it back and
    /// remembers it, `Failed` renames it back for the next receive.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        self.controls.exchange(
            self.server.as_str(),
            || self.connect().map(Control::new),
            |control| {
                Ok(self
                    .claiming
                    .take(&*control, most)?
                    .into_iter()
                    .map(|taken| {
                        let origin = match &self.directory {
                            Some(directory) => {
                                format!("ftp://{}/{directory}/{}", self.server, taken.dropped)
                            }
                            None => format!("ftp://{}/{}", self.server, taken.dropped),
                        };
                        let told = self
                            .claiming
                            .acknowledgement(control.clone(), taken.claimed.clone());
                        control
                            .arrival(origin, taken.claimed, told)
                            .named(taken.dropped)
                            .written_at(taken.modified)
                    })
                    .collect())
            },
        )
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Streamed("the data connection carries the body as it is read")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Streamed("the data connection is read as the runtime asks")
    }

    /// STOR on the control connection kept for the server, logged in on
    /// the first send to it; the data connection is the transfer's own. The
    /// file is named as the file family names one ([`Naming::placed`]), in
    /// the folder a target names, kept as a path from where the send lands
    /// — the Location's directory on its own server — or there. It is
    /// stored beside its target and renamed over it once whole and kept
    /// ([`Client::place`]).
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let (server, path) = self.resolve(target);
        let name = &self.naming.placed(&outgoing, path, "", &server)?;
        let claimant = self.claiming.claimant();
        self.controls.exchange(
            &*server,
            || self.connect_to(&server).map(Control::new),
            |control| control.with(|client| client.place(claimant, name, &outgoing)),
        )
    }

    fn holds_back(&self) -> Option<&'static str> {
        Some("the file is stored beside its target and renamed into place once kept")
    }

    /// The file family's claim, in FTP's words (ADR-0024, amendment
    /// 2026-10-13).
    fn claims(&self) -> Option<&dyn ResourceClaim> {
        Some(self)
    }
}

#[cfg(feature = "default")]
impl Sited for FtpTransport {
    type Stamp = listing::Stamp;

    fn claiming(&self) -> &Claiming<listing::Stamp> {
        &self.claiming
    }

    fn with_site<T>(
        &self,
        act: &mut dyn FnMut(Site<'_, listing::Stamp>) -> Result<T>,
    ) -> Result<T> {
        self.controls.exchange(
            self.server.as_str(),
            || self.connect().map(Control::new),
            |control| act(&*control),
        )
    }
}

#[cfg(feature = "default")]
impl Configured for FtpTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// The whole address: its scheme says FTPS, its user part who logs in.
    fn own_terms(address: &str) -> &str {
        address
    }

    /// The empty target: the server and directory the address names, each
    /// Message a file there named as it says (ADR-0024, amendment
    /// 2026-12-02).
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    /// A named user's password is the secret the Location names, never a
    /// setting; the login is built without it.
    fn configured(address: &str, settings: &xcore::settings::Read) -> Result<Self> {
        let named = Target::under(Self::SCHEMES, address);
        let server = net::authority::with_default_port(
            named.map_or(address, |named| named.authority()),
            PORT,
        );
        let mut transport = Self::new(server);
        if named.is_some_and(|named| named.is(&["ftps"])) {
            transport = transport.ftps(settings.optional_text(transport::TLS_NAME.name))?;
        }
        if let Some(user) = named.and_then(|named| named.user()) {
            transport = transport.logging_in(Login::new(user, ""));
        }
        if let Some(directory) = named
            .map(|named| named.path())
            .filter(|path| !path.is_empty())
        {
            transport = transport.in_directory(directory);
        }
        transport.naming = Naming::read(settings);
        Ok(transport)
    }

    /// Claims made in the name of `node`, its node and that start of it,
    /// from here on; what the node's earlier starts still hold on the
    /// server is returned by the first receive that reaches it, and what
    /// this start holds through another Location is left (ADR-0024,
    /// amendments 2026-10-13 and 2026-11-22).
    fn on_node(mut self, node: &NodeStart) -> Result<Self> {
        self.claiming = Claiming::recovering(Claimant::of(node));
        Ok(self)
    }

    /// A password, the login's, for the user the identity's value names,
    /// else the address's; and a client certificate, presented by FTPS
    /// where the server asks for one and passed over by plain FTP, which
    /// has no handshake to present it in.
    const FRAMES: &'static [transport::Frame] =
        &[transport::Frame::Login, transport::Frame::Certificate];

    /// The password and the client certificate the identity it is handed
    /// holds, read at each login.
    fn presenting(mut self, presenting: Presenting) -> Result<Self> {
        self.presenting = Some(presenting);
        Ok(self)
    }
}

#[cfg(feature = "default")]
impl FtpTransport {
    cfg_select! {
        feature = "tls" => {
            /// FTPS, for an `ftps://` address: the server's certificate
            /// checked for `name` where one is given.
            #[expect(
                clippy::unnecessary_wraps,
                reason = "the build without tls refuses ftps:// here, and both builds share \
                          one signature"
            )]
            fn ftps(self, name: Option<&str>) -> Result<Self> {
                let native = tls::ClientSettings::native();
                let secured = match name {
                    Some(name) => native.named(name),
                    None => native,
                };
                Ok(self.secured(secured))
            }

            /// The FTPS settings a login connects with, where it speaks
            /// FTPS: presenting the client certificate the identity it is
            /// handed holds, read now, where the server asks for one.
            fn guard(&self) -> Result<Option<tls::ClientSettings>> {
                let Some(secured) = &self.secured else {
                    return Ok(None);
                };
                let framed = self.presenting.as_ref().and_then(|held| {
                    held.framed(transport::Frame::Certificate)
                });
                let Some((held, form)) = framed else {
                    return Ok(Some(secured.clone()));
                };
                let user = self.login.as_ref().map_or("", |login| login.user.as_str());
                let certificate = held.said(form, user, &self.channel(), "ftp")?;
                Ok(Some(secured.presenting(certificate.bytes())?))
            }

            /// The channel a login goes over: one TLS protects under FTPS.
            fn channel(&self) -> transport::Channel {
                transport::presenting::channel_to(&self.server, self.secured.is_some())
            }
        }
        _ => {
            /// The channel a login goes over: clear, in a build without TLS.
            fn channel(&self) -> transport::Channel {
                transport::presenting::channel_to(&self.server, false)
            }

            /// An `ftps://` address, refused: this build carries no TLS.
            fn ftps(self, _name: Option<&str>) -> Result<Self> {
                Err(transport::TransportError::permanent(format!(
                    "FTPS to {} needs the ftp transport built with its tls feature",
                    self.server
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use transport::loopback::Loopback;
    use transport::payload::edge_payloads;
    use xcore::settings::Applies;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// What two listings take: a file is taken by the listing after the
    /// one that found it unchanged.
    fn settled(near: &FtpTransport) -> Result<Vec<Arrived>> {
        let first = near.receive()?;
        if !first.is_empty() {
            return Ok(first);
        }
        near.receive()
    }

    #[test]
    fn ftp_declares_its_settings_and_reads_through_them() {
        use xcore::settings::given;
        FtpTransport::SETTINGS.assert_sound();
        let settings = [given("timeout", "30s")];
        let built =
            FtpTransport::open("ftp://party@ftp.example:21/in", Applies::Receive, &settings)
                .expect("built");
        assert_eq!(built.server, "ftp.example:21");
        assert_eq!(
            built.login.as_ref().map(|login| login.user.as_str()),
            Some("party")
        );
        assert_eq!(built.directory.as_deref(), Some("in"));
        assert_eq!(built.timeout, Some(secs(30)));
        let plain = FtpTransport::open("ftp.example:21", Applies::Send, &[]).expect("plain");
        assert_matches!(plain.login, None, "no one, where the address names no one");
        assert_eq!(plain.directory, None);
        for gone in ["user", "tls", "delete_after_retrieve"] {
            let setting = [given(gone, "x")];
            let Err(refused) = FtpTransport::open("ftp.example:21", Applies::Receive, &setting)
            else {
                panic!("{gone} is the address's, or the verdict's");
            };
            assert!(refused.message.contains(gone), "{}", refused.message);
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn an_ftps_address_is_ftps_and_an_ftp_one_is_not() {
        let secure = FtpTransport::open("ftps://ftp.example", Applies::Send, &[]).expect("ftps");
        assert_matches!(secure.secured, Some(_));
        assert_eq!(secure.server, "ftp.example:21");
        let plain = FtpTransport::open("FTP://ftp.example", Applies::Send, &[]).expect("ftp");
        assert_matches!(plain.secured, None);
    }

    #[test]
    fn the_loopback_stores_one_file_and_takes_it() {
        let arrived = FtpTransport::loopback().round(b"UNA:+.? '").expect("round");
        assert_eq!(arrived.bytes, b"UNA:+.? '");
        assert!(arrived.origin_uri.starts_with("ftp://127.0.0.1:"));
        assert!(arrived.origin_uri.ends_with("/probe.bin"));
        let long = vec![0x2a; 100_000];
        assert_eq!(
            FtpTransport::loopback().round(&long).expect("long").bytes,
            long
        );
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let transport = FtpTransport::loopback();
        assert_matches!(transport.ceiling(), None);
        for (name, bytes) in edge_payloads() {
            assert_matches!(transport.refuses(&bytes), None, "{name}");
            let arrived = transport
                .round(&bytes)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(arrived.bytes, bytes, "{name}");
        }
    }

    #[test]
    fn a_client_stores_into_a_session_and_the_session_serves_it_back() {
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            let near = FtpTransport::new(address.clone())
                .logging_in(fixture::login())
                .timing_out_after(secs(2));
            near.send("1.edi", b"UNA:+.? '")?;
            near.send(&format!("ftp://{address}/2.edi"), b"")?;
            let mut arrived = settled(&near)?;
            arrived.sort_by(|a, b| a.origin_uri.cmp(&b.origin_uri));
            arrived
                .into_iter()
                .map(Arrived::taken)
                .collect::<Result<Vec<_>>>()
        });
        // One server, so one control connection for both stores and the
        // receive that takes them back.
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting");
        let first = session.next_store().expect("first").expect("one");
        assert_eq!(first.bytes, b"UNA:+.? '");
        assert!(first.origin_uri.ends_with("/1.edi"));
        let second = session.next_store().expect("second").expect("one");
        assert_eq!(second.bytes, [] as [u8; 0]);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("serving") {
            events.push(event);
        }
        assert_eq!(events.len(), 4, "two retrieves and two deletes: {events:?}");
        let arrived = sender.join().expect("thread").expect("round trip");
        let [whole, empty] = arrived.as_slice() else {
            panic!("two arrived: {arrived:?}");
        };
        assert_eq!(whole.bytes, b"UNA:+.? '");
        assert_eq!(empty.bytes, b"");
        assert!(empty.origin_uri.ends_with("/2.edi"));
        assert!(session.files().is_empty(), "deleted after retrieve");
    }

    /// Two Messages sent to one Location are stored as two files under
    /// their own names, one carrying none under the Location's pattern, and
    /// a folder a target names is kept, bare or under the scheme; held bytes
    /// sent to the Location's own target name nothing, and are refused
    /// before the server is reached (ADR-0024, amendment 2026-12-02).
    #[test]
    fn each_message_is_stored_under_its_own_name_and_a_folder_named_is_kept() {
        use transport::file_name::received_as;
        use xcore::settings::given;
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let given = [given("name", "order-{message}.edi")];
        let location = format!("ftp://{address}");
        let near = FtpTransport::open(&location, Applies::Send, &given)
            .expect("built")
            .logging_in(fixture::login())
            .timing_out_after(secs(2));
        let refused = near
            .send(FtpTransport::own_target(&location), b"held")
            .expect_err("names nothing");
        assert!(refused.message.contains("names no file"), "{refused}");
        let message = "0199f0a1-7c2e";
        let sender = std::thread::spawn(move || {
            for name in [Some("1.edi"), Some("2.edi"), None] {
                let context = received_as(name);
                let body = name.unwrap_or("patterned").as_bytes();
                let outgoing = transport::Outgoing::held(body).carrying(&context);
                near.send_from(
                    FtpTransport::own_target(&location),
                    outgoing.of_message(message),
                )?;
            }
            near.send("out/3.edi", b"3.edi")?;
            near.send(&format!("{location}/out/4.edi"), b"4.edi")
        });
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting");
        let stored: Vec<transport::Taken> = (0..5)
            .map(|_| session.next_store().expect("stored").expect("one"))
            .collect();
        sender.join().expect("thread").expect("sent");
        let patterned = format!("order-{message}.edi");
        let expected = [
            ("1.edi", "1.edi"),
            ("2.edi", "2.edi"),
            (patterned.as_str(), "patterned"),
            ("out/3.edi", "3.edi"),
            ("out/4.edi", "4.edi"),
        ];
        for (taken, (name, bytes)) in stored.iter().zip(expected) {
            let written = format!("/{name}");
            assert!(taken.origin_uri.ends_with(&written), "{}", taken.origin_uri);
            assert_eq!(taken.bytes, bytes.as_bytes());
        }
        assert_eq!(session.files().len(), 5, "none written over another");
    }

    #[test]
    fn a_file_received_is_sent_on_under_its_own_name() {
        use transport::file_name::received_as;
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let relay = std::thread::spawn(move || {
            let near = FtpTransport::new(address)
                .logging_in(fixture::login())
                .timing_out_after(secs(2));
            let taken = transport::arrived::one_arrival(settled(&near)?, "listed")?.taken()?;
            let received = received_as(taken.observation(transport::file_name::FILE_NAME));
            let outgoing = transport::Outgoing::held(&taken.bytes).carrying(&received);
            near.send_from("", outgoing.of_message("0199f0a1-7c2e"))
        });
        let files =
            std::collections::BTreeMap::from([("order 1.edi".to_string(), b"UNB".to_vec())]);
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting")
            .with_files(files);
        while session.next_event().expect("serving").is_some() {}
        relay.join().expect("thread").expect("relayed");
        let held: Vec<String> = session.files().keys().cloned().collect();
        assert_eq!(held, ["order 1.edi"], "taken, then stored under its name");
    }

    #[test]
    fn a_failed_file_stays_on_the_server_and_an_accepted_one_is_deleted() {
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = FtpTransport::new(address)
                .logging_in(fixture::login())
                .timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(settled(&near)?, "listed")?;
            assert!(first.defers());
            let (_, mut body, acknowledgement) = first.into_parts();
            let mut read = Vec::new();
            std::io::Read::read_to_end(&mut body, &mut read).expect("reading");
            drop(body);
            acknowledgement.acknowledge(transport::Verdict::Failed)?;
            let again = transport::arrived::one_arrival(settled(&near)?, "listed again")?;
            Ok::<_, transport::TransportError>((read, again.taken()?))
        });
        let files = std::collections::BTreeMap::from([("1.edi".to_string(), b"UNB".to_vec())]);
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("serving") {
            events.push(event);
        }
        let (read, taken) = receiver.join().expect("thread").expect("received");
        assert_eq!(
            (read.as_slice(), taken.bytes.as_slice()),
            (&b"UNB"[..], &b"UNB"[..])
        );
        let claimed = |name: &String| name.starts_with("1.edi.xmip-claim.");
        assert_matches!(
            events.as_slice(),
            [Event::Retrieved(a), Event::Retrieved(b), Event::Deleted(c)]
                if claimed(a) && claimed(b) && b == c,
            "the failed retrieve deleted nothing, each read claimed: {events:?}"
        );
        assert!(session.files().is_empty(), "deleted once accepted");
    }

    #[test]
    fn a_refused_file_is_left_and_not_listed_again_until_stored_again() {
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let receiver = std::thread::spawn(move || {
            let near = FtpTransport::new(address)
                .logging_in(fixture::login())
                .timing_out_after(secs(2));
            let first = transport::arrived::one_arrival(settled(&near)?, "listed")?;
            first.refused(transport::Refusal::Unacceptable)?;
            let unchanged = near.receive()?.len() + near.receive()?.len();
            near.send("1.edi", b"UNB again")?;
            let again = transport::arrived::one_arrival(settled(&near)?, "stored again")?;
            again.refused(transport::Refusal::Unacceptable)?;
            Ok::<_, transport::TransportError>(unchanged)
        });
        let files = std::collections::BTreeMap::from([("1.edi".to_string(), b"UNB".to_vec())]);
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting")
            .with_files(files);
        let mut events = Vec::new();
        while let Some(event) = session.next_event().expect("serving") {
            events.push(event);
        }
        assert_eq!(receiver.join().expect("thread").expect("received"), 0);
        // The send deletes the refused file as it renames its own over it,
        // where the server refuses a rename onto it (`placing.rs`); a
        // refusal deletes nothing.
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Deleted(name) if name != "1.edi")),
            "nothing claimed deleted: {events:?}"
        );
        assert_eq!(
            session.files().get("1.edi").map(Vec::as_slice),
            Some(&b"UNB again"[..]),
            "the refused file is still there"
        );
    }

    #[test]
    fn a_hundred_stores_log_in_once_and_a_connection_the_server_closed_is_replaced() {
        // A hundred rather than a thousand: each store opens its own data
        // connection, which is the protocol's, and spends a local port.
        const SENDS: usize = 100;
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = FtpTransport::new(address)
            .logging_in(fixture::login())
            .timing_out_after(secs(5));
        let sending = near.clone();
        let sender = std::thread::spawn(move || {
            for n in 0..SENDS {
                sending.send(&format!("{n}.edi"), n.to_string().as_bytes())?;
            }
            sending.send("last.edi", b"after the close")
        });
        // One USER and PASS for every store: one control connection.
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting");
        for n in 0..SENDS {
            let stored = session.next_store().expect("store").expect("one");
            assert_eq!(stored.bytes, n.to_string().as_bytes());
        }
        drop(session);
        let mut again = far_end
            .accept_one(&listener, fixture::check())
            .expect("a new connection");
        let last = again.next_store().expect("store").expect("one");
        assert_eq!(last.bytes, b"after the close");
        sender.join().expect("thread").expect("sending");
        assert_eq!(near.controls.opened(), 2);
    }

    #[test]
    fn a_hundred_receives_log_in_once_and_a_connection_the_server_closed_is_replaced() {
        // Each receive lists the directory on a data connection of its own,
        // which is the protocol's; the control connection is kept.
        const RECEIVES: usize = 100;
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(5));
        let (listener, address) = far_end.bind().expect("binding");
        let near = FtpTransport::new(address)
            .logging_in(fixture::login())
            .timing_out_after(secs(5));
        let (go, going) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            for _ in 0..RECEIVES {
                assert!(near.receive()?.is_empty());
            }
            // A store on the same kept connection says the listings are done.
            near.send("listed.edi", b"listed")?;
            going.recv().expect("go");
            Ok::<_, transport::TransportError>((near.receive()?, near.controls.opened()))
        });
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting");
        let marker = session.next_store().expect("served").expect("the store");
        assert_eq!(marker.bytes, b"listed");
        drop(session);
        go.send(()).expect("went");
        let mut again = far_end
            .accept_one(&listener, fixture::check())
            .expect("a new connection");
        assert_matches!(again.next_event(), Ok(None));
        let (arrived, opened) = receiver.join().expect("thread").expect("listed");
        assert!(arrived.is_empty());
        assert_eq!(opened, 2);
    }

    #[test]
    fn a_refusal_is_permanent_and_a_transient_one_is_retryable() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            std::io::Write::write_all(&mut stream, b"421 too busy\r\n").expect("write");
        });
        let Err(error) = FtpTransport::new(address)
            .timing_out_after(secs(2))
            .connect()
        else {
            panic!("connected");
        };
        assert!(error.retryable, "{error}");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;
            std::io::Write::write_all(&mut writer, b"220 hi\r\n").expect("write");
            let mut line = String::new();
            std::io::BufRead::read_line(&mut reader, &mut line).expect("USER");
            std::io::Write::write_all(&mut writer, b"530 not welcome\r\n").expect("write");
        });
        let Err(error) = FtpTransport::new(address)
            .timing_out_after(secs(2))
            .connect()
        else {
            panic!("connected");
        };
        assert!(!error.retryable, "{error}");
        assert!(FtpTransport::new("127.0.0.1:0").claims().is_some());
    }

    #[test]
    fn the_password_is_the_locations_secret_read_at_each_login() {
        use transport::secured::Kept;
        let kept = std::sync::Arc::new(Kept::default());
        let near = FtpTransport::new("127.0.0.1:9")
            .logging_in(Login::new("party", ""))
            .presenting(kept.presenting("partner-x.ftp"))
            .expect("kept");
        let refused = near.connect().expect_err("not set");
        assert!(
            refused.message.contains("'partner-x.ftp' is not set"),
            "{refused}"
        );
        assert!(refused.retryable, "asked again at the next connection");

        kept.set(
            "partner-x.ftp",
            xcore::SecretKind::Key,
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        );
        let wrong = near.connect().expect_err("a key");
        assert!(
            wrong
                .message
                .contains("is a key, and ftp presents a password"),
            "{wrong}"
        );

        let drawn = Kept::drawn();
        kept.set("partner-x.ftp", xcore::SecretKind::Password, &drawn);
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let presenting = kept.presenting("partner-x.ftp");
        let sender = std::thread::spawn(move || {
            let near = FtpTransport::new(address)
                .logging_in(Login::new("party", ""))
                .timing_out_after(secs(2))
                .presenting(presenting)?;
            near.send("in.edi", b"UNA")
        });
        let mut session = far_end
            .accept_one(&listener, net::login::only("party", drawn))
            .expect("accepting");
        let stored = session.next_store().expect("stored").expect("one");
        assert_eq!(stored.bytes, b"UNA");
        sender
            .join()
            .expect("thread")
            .expect("logged in and stored");

        // A Party's password identity logs in as the user its value names,
        // never the address's, and is never said (ADR-0019, clause 3,
        // amendment 2026-12-03).
        let theirs = Kept::drawn();
        kept.set("party-x.ftp", xcore::SecretKind::Password, &theirs);
        let party = kept.party(
            "party-x",
            &[(transport::Frame::Login, "party-x-user", "party-x.ftp")],
        );
        assert!(!format!("{party:?}").contains(&theirs), "{party:?}");
        let (listener, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            let near = FtpTransport::new(address)
                .logging_in(Login::new("party", ""))
                .timing_out_after(secs(2))
                .presenting(party)?;
            near.send("in.edi", b"UNB")
        });
        let mut session = far_end
            .accept_one(&listener, net::login::only("party-x-user", theirs))
            .expect("accepting");
        let stored = session.next_store().expect("stored").expect("one");
        assert_eq!(stored.bytes, b"UNB");
        sender
            .join()
            .expect("thread")
            .expect("logged in as the Party's user");
    }

    /// Whether the server kept what `near` stored, and the error `near`
    /// was refused with, if it was.
    fn storing(near: FtpTransport) -> (bool, Option<transport::TransportError>) {
        let far_end = FtpTransport::new("127.0.0.1:0").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        let near = FtpTransport {
            server: address,
            ..near
        };
        let sender = std::thread::spawn(move || near.send("in.edi", b"UNA").err());
        let mut session = far_end
            .accept_one(&listener, fixture::check())
            .expect("accepting");
        let stored = session.next_store().is_ok_and(|stored| stored.is_some());
        (stored, sender.join().expect("thread"))
    }

    /// The error `near` was refused with, nothing stored.
    fn refused(near: FtpTransport) -> transport::TransportError {
        let (stored, refused) = storing(near);
        assert!(!stored, "nothing is stored by a client not logged in");
        refused.expect("refused")
    }

    #[test]
    fn a_password_the_check_refuses_anonymous_ftp_and_no_login_are_all_refused() {
        let wrong = Login::new(fixture::USER, "guessed");
        let wrong = refused(FtpTransport::new("").logging_in(wrong));
        assert!(wrong.message.contains("530"), "{wrong}");
        assert!(!wrong.retryable, "{wrong}");

        let anonymous = Login::new("anonymous", fixture::SECRET.as_str());
        let anonymous = refused(FtpTransport::new("").logging_in(anonymous));
        assert!(anonymous.message.contains("anonymous"), "{anonymous}");

        let nothing = refused(FtpTransport::new(""));
        assert!(nothing.message.contains("log in first"), "{nothing}");

        let (stored, admitted) = storing(FtpTransport::new("").logging_in(fixture::login()));
        assert!(stored, "{admitted:?}");
        assert_matches!(admitted, None);
    }
}
