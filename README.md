# xmip-core-transport-ftp

FTP transport: one file is one Stream, its name beside it; a Location lists, claims and retrieves, or stores, in passive binary mode, or serves clients directly. RFC 959; FTPS (RFC 4217) behind the `tls` feature. A technology of [xmip-core-transport](https://github.com/IlleNilsson/xmip-core-transport).

A Send Location stores on a control connection logged in once per server and kept (`transport::Pool`); the data connection is each transfer's own, which is how stream mode ends a file. The login is the transport capability's `Login`: the address's user with the password the Location's secret holds, and nothing where it names neither, which Xmip's server refuses. Until 2026-11-01 a Location naming no user logged in as `anonymous` (`anonymous()`, deleted). Until 2026-09-27 every store logged in and quit. A store writes the Message to its data connection as it is read from the Ledger, a piece at a time, never whole in memory (`Sending::Streamed`, 2026-10-19), and a receive claims no more files of a listing than the runtime has room for, the rest left for the next listing.

A Receive Location lists, claims, retrieves and deletes on the same kept control connection. Until 2026-09-28 every receive logged in and quit.

## The claim

A file is taken once it is finished, and by one node (ADR-0024, amendment 2026-10-13): several receiving nodes may poll one directory, and whichever claims a file has it. The claim is the file family's, written once in the transport capability (`transport::claim`), in FTP's words (`src/control.rs`):

- A listing is `MLSD` (RFC 3659), its facts giving each entry's kind, size and modification time; a server that does not answer it is listed by `NLST`, each name stamped by `SIZE` and `MDTM`. A file is taken by the listing after the one that found its stamp unchanged — the stability check — so a file still being stored is left.
- Its turn is `MKD <name>.xmip-claim`, which a server refuses where anything of that name exists, and inside it `MKD <name>.xmip-claim/<node and start>`, so a starting node finds the turns its earlier starts left. The claim is `RNFR` and `RNTO` to `<name>.xmip-claim.<node location, percent-encoded>~<start>.<nanoseconds>`; the turn is removed with `RMD`.
- A node built by the runtime (`Configured::on_node`) returns every claim its earlier starts still hold on the server, and removes their turns, at its first receive that reaches the server, never what its own start holds through another Location (ADR-0024, amendment 2026-11-22), so a server out of reach never stops a node starting, and a Send Location never connects for it.

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle. A receive hands each claimed file back unread; its body is its `RETR`, the data connection read as the runtime asks, never whole in memory, and then the server's `226`. `Accepted` sends `DELE` of the claimed name: the verdict decides, never a setting (ADR-0024, amendment 2026-10-28). `Refused` renames it back under its dropped name: a refusal is not a consumption — a Stream refused at a transport gate was never written to the Ledger, so the file is the only copy — and remembers its stamp (`transport::Refused`), so a later listing leaves it out while it is unchanged; one stored again under its name is a new arrival. `Failed`, or an arrival let go without a verdict, renames it back, and a later receive lists it again. A return asks `SIZE` of the dropped name first and renames back only where nothing lies there; otherwise the file is held under its claimed name, with why (`FtpTransport::held`), and goes back once the name is free. A server whose `RNTO` replaces an existing file could still lose one a producer drops between the `SIZE` and the `RNTO`, which no FTP command prevents; Xmip's own server refuses such an `RNTO`. The memory of refusals is the node process's: a node that starts again receives a refused file once more. The control connection stays in the pool, shared with the arrivals until each is acknowledged; a send that finds a transfer running on it opens a connection of its own. Until 2026-10-02 a receive retrieved and deleted every file before handing it back; until 2026-10-13 it claimed nothing, and two nodes on one directory could both take a file.

## FTPS

With the `tls` feature, `FtpTransport::secured` with the estate's `tls::ClientSettings` — or an address entered as `ftps://`, the server checked against the operating system's trust store for the address's host or `tls_name` — speaks FTPS: `AUTH TLS` turns the control connection over to the estate's TLS (`xmip-core-library-tls`, ADR-0033) before the login, and `PBSZ 0` and `PROT P` guard every data connection, each resuming the control connection's session where the server keeps one, as vsftpd's `require_ssl_reuse` insists. Each login has client settings of its own (`tls::ClientSettings::login`), so only its own data connections resume its session; every other TLS connection of the estate makes a full handshake and checks the certificate as it stands (ADR-0033, amendment 2026-11-10). A transfer ends with TLS's own close, and the closing side reads what the peer still sends before it closes, so a socket is never reset with the end of a file unread. Without the feature, an `ftps://` address is refused.

## The far end

`Session` serves one client over a directory held in memory (`Store`), with `MKD`, `RMD`, `RNFR`, `RNTO`, `DELE`, `MLSD`, `SIZE` and `MDTM` as the claim needs, and FTPS where it is given a certificate. It links no authenticator — identity presentation is not a transport's (`architecture.toml`) — and is handed the check a login is asked of (`net::login::Check`; `Session::accept`, `Session::serving`, `serving` and `FtpTransport::accept_one` each take one): `PASS` is answered 230 only where the check admits the user `USER` named, `anonymous` and `ftp` are refused before any check is asked, and every command but `USER`, `PASS`, `AUTH`, `PBSZ`, `PROT`, `NOOP` and `QUIT` is answered 530 until a login is admitted. The loopback logs in as `xmip` with a password it mints and checks that one login (`net::login::only`); the System Tests' far ends ask `authenticate/password`. Until 2026-11-01 any `PASS` was answered 230 (open problem 59; ADR-0019, amendment 2026-11-01). `serving` serves every client a listener accepts at once over one shared `Store` (`transport::concurrent`): what several receiving nodes race at, as the System Tests' drop box does.

A send target is read by `net::Target` in [xmip-core-library-net](https://github.com/IlleNilsson/xmip-core-library-net), the one reading of a URI every technology calls: scheme, authority, path and decoded query. Until 2026-09-28 it was read through the transport capability's `socket::target`, which split it on its first slash and left the query in the path.

## What a send writes

A Send Location names the empty target (`Configured::own_target`, `transport::destination::OWN`): the server and directory its address names, which the kept control connection changes to (`CWD`). Each Message is stored there as one file, named as the file family names a file, written once in the transport capability (`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02): the name the Message was received under, `file.name` in its context; where it carries none, the Send Location's `name` pattern, `{message}` in it the Message's identifier; or the identifier alone. A name naming a path rather than a file (`..`, `C:x`) is refused in words, permanently, and nothing is stored. A test or a tool that sends bytes it holds names the file itself, a name alone or `ftp://host:21/name`; a folder it names, `out/order.edi` or `ftp://host:21/out/order.edi`, is kept, a path from where the send lands — the Location's directory on its own server, where the login lands on another — which `STOR` takes and which must exist there. Until 2026-12-02 a Send Location had no pattern, a Message carrying no `file.name` was named by its identifier alone, and a folder a target named was dropped, its file stored where the send landed.

```toml
[[applications.send_ports]]
name = "Billing"
address = "ftp://xmip@files.example:21/billing"   # billing/order-1001.edi, for order-1001.edi dropped in
secret = "billing-ftp"
[applications.send_ports.settings]
name = "order-{message}.edi"     # billing/order-<identifier>.edi, for one received otherwise
```

## The declaration

What a Location of this technology is configured with is two `const`s in its `declaration` module, `src/declaration.rs`, beside the code, which `Configured` reads (ADR-0064, amendment 2026-11-26): `declaration::SETTINGS`, `timeout`, `tls_name` and the capability's `name` (`transport::file_name::PATTERN`), and `SCHEMES`, `ftp` and `ftps`. Built with its `declaration` feature alone (`--no-default-features --features declaration`), the crate is those and nothing more: its code and every crate the code is built on are behind the default feature, and `tls`, which is code, turns the default on with it. So the library the surfaces load carries it without the code, through the gathering crate xmip-core-declaration (open problem 48), and the language server and the desktop suggest and check an FTP Location's settings though no node in their process loaded the technology. `test/Declaration.Test.ps1` in the estate holds that the declaration builds nothing the transport capability does not.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.

## The address alone

A Location is entered by its address (ADR-0064, amendment 2026-10-28): `ftp://user@host:21/dir` or `ftps://user@host/dir`; an address without a scheme is a path, the file transport's, though `FtpTransport::open` still takes `host:21` bare where code builds it. The scheme says FTPS, the user part who logs in — no one where it names none, which a server that checks who logs in refuses, the password the secret the Location names (`secret = "<name>"`, set with `Set-XmipSecret`) — the port is 21 where it names none (`PORT`), and the path the directory a Location lists and stores in (`CWD`). The `user`, `tls` and `delete_after_retrieve` settings are deleted; `timeout` and `tls_name` remain, and a Send Location's `name` pattern is taken since 2026-12-02.
