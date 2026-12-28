# xmip-core-transport-ftp

FTP (File Transfer Protocol, RFC 959) in passive mode and binary type, and FTPS (FTP over TLS, RFC 4217) behind the `tls` feature: one file is one Stream, its name beside it. A Receive Location lists a directory, claims each finished file, retrieves it and deletes it once the runtime accepts it; a Send Location stores each Message as a file and renames it into place. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Location is entered by its address (ADR-0064, amendment 2026-10-28): `ftp://user@host:21/dir` or `ftps://user@host/dir`. The scheme says FTPS; the user part says who logs in, no one where it names none, which a server that checks who logs in refuses; the port is 21 where it names none (`PORT`); the path is the directory a Location lists and stores in (`CWD`). An address without a scheme is a path, the file transport's, though `FtpTransport::open` still takes a bare `host:21` where code builds it. The origin URI (Uniform Resource Identifier) carries what the server knew: `ftp://server/orders/1.edi`.

Both sides work on a control connection logged in once per server and kept (`transport::Pool`); the data connection is each transfer's own, which is how stream mode ends a file. A receive's arrivals share the control connection until each is acknowledged; the lock is held for one command and its reply, and a send or a receive that finds a transfer running on it is given a connection of its own.

## The claim

A file is taken once it is finished, and by one node (ADR-0024, amendment 2026-10-13): several nodes may poll one directory, and whichever claims a file has it. The sequence is the capability's (`transport::claim`); this crate says each step in FTP's words (`src/control.rs`, `src/client.rs`):

- A listing is `MLSD` (RFC 3659), its facts giving each entry's kind, size and modification time; a server that does not answer it is listed by `NLST`, each name stamped by `SIZE` and `MDTM`. A file is taken by the listing after the one that found its stamp unchanged, so a file still being stored is left.
- Its turn is `MKD <name>.xmip-claim`, which a server refuses where anything of that name exists, and inside it `MKD` of a directory named for its holder, so a starting node finds the turns its earlier starts left. The claim is `RNFR` and `RNTO` to the claimed name; the turn is removed with `RMD`.
- A node built by the runtime (`Configured::on_node`) returns every claim its earlier starts still hold on the server, and removes their turns, at its first receive that reaches the server, never what its own start holds through another Location (ADR-0024, amendment 2026-11-22).

## Acknowledgement

A file is consumed only after the runtime's whole receive cycle. A receive hands each claimed file back unread; its body is its `RETR`, the data connection read as the runtime asks, then the server's `226`.

- `Accepted` sends `DELE` of the claimed name: the verdict decides, never a setting (ADR-0024, amendment 2026-10-28).
- `Refused` renames it back under its dropped name and remembers its stamp, so a later listing leaves it out while it is unchanged; one stored again under its name is a new arrival. A refusal is not a consumption: the file is the only copy. The memory is the node process's.
- `Failed`, or an arrival let go without a verdict, renames it back, and a later receive lists it again.

A return asks `SIZE` of the dropped name first and renames back only where nothing lies there; otherwise the file is held under its claimed name, with why (`FtpTransport::held`), and goes back once the name is free. A server whose `RNTO` replaces an existing file could still lose one a producer drops between the `SIZE` and the `RNTO`, which no FTP command prevents; Xmip's own server refuses such an `RNTO`.

## What a send writes

A Send Location names the empty target (`Configured::own_target`, `transport::destination::OWN`): the server and directory its address names. Each Message is stored there as one file, named as the file family names a file (`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02): the name the Message was received under, else the Location's `name` pattern, `{message}` in it the Message's identifier, else the identifier alone. A name naming a path rather than a file (`..`, `C:x`) is refused in words, and nothing is stored. A test or a tool that sends bytes it holds names the file itself, a name alone or `ftp://host:21/name`; a folder it names, `out/order.edi`, is kept as a path from where the send lands, and must exist there. The body goes to the data connection as it is read from the Ledger, never whole in memory (`Sending::Streamed`).

A file is put in place whole or not at all (`transport::claim::Claimant::place`, `src/placing.rs`; ADR-0024 clause 5, amendment 2026-12-05): stored beside its target under a name no receive takes, `<name>.xmip-sending.<node>~<start>.<count>.<nanoseconds>`, then renamed over the target with `RNFR` and `RNTO` once whole and kept in the Ledger (`Transport::holds_back`, `Outgoing::kept`), so a Party's poller never takes it half stored. What `RNTO` does onto a name that exists each server decides; where it is refused and the target lies there, the target is deleted (`DELE`) and the rename made again, a moment with no file under its name. A send that fails deletes what it stored; one whose connection broke first leaves it under the mark, and a Receive Location of the node over that directory removes it as the node starts again (`Claimant::recover`).

```toml
[[applications.send_ports]]
name = "Billing"
node = "<node>"
address = "ftp://xmip@files.example:21/billing"   # billing/order-1001.edi, for order-1001.edi dropped in
secret = "billing-ftp"
[applications.send_ports.settings]
name = "order-{message}.edi"     # billing/order-<identifier>.edi, for one received otherwise
```

## Security

- **The wire.** Xmip's TLS (Transport Layer Security, [xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls); ADR-0033) both ways where the address is `ftps://`, which the service links: `AUTH TLS` turns the control connection over before the login, whatever more either end said in the clear before it refused, and `PBSZ 0` and `PROT P` guard every data connection. The server's certificate is checked against the operating system's trust store for the address's host or `tls_name`. Each login has client settings of its own (`tls::ClientSettings::login`), so its data connections resume its control connection's session where the server keeps one, as vsftpd's `require_ssl_reuse` insists, and no other connection does (ADR-0033, amendment 2026-11-10). A transfer ends with TLS's own close. An `ftp://` address is in the clear, and a build without `tls` refuses `ftps://`.
- **What it presents.** A login and, over FTPS, a client certificate (`Configured::FRAMES`: `Login`, `Certificate`), the identity read at each login (ADR-0019 clause 3). The login is the capability's `Login`: the address's user with the password the Location's own `secret` holds, or a Party's `password` identity, presented by [xmip-core-authenticate-password](https://github.com/xmip-io/xmip-core-authenticate-password), logging in as the user its identity names rather than the address's. The service links that presenter wherever it links ftp (ADR-0019, amendment 2026-12-05). A client certificate, a Party's `mutual-tls` identity or Xmip's own, is presented in every handshake of the login where the server asks for one (`tls::ClientSettings::presenting`), by [xmip-core-authenticate-mutual-tls](https://github.com/xmip-io/xmip-core-authenticate-mutual-tls)'s presenter, which the service also links wherever it links ftp; plain FTP has no handshake to present it in and passes it over.
- **Not spoken yet.** Nothing RFC 959 or RFC 4217 defines; open problem 278.

## The far end

`Session` serves one client over a directory held in memory (`Store`), with what the claim needs (`MKD`, `RMD`, `RNFR`, `RNTO`, `DELE`, `MLSD`, `SIZE`, `MDTM`) and FTPS where it is given a certificate; `serving` serves every client a listener accepts at once over one shared `Store` (`transport::concurrent`), what several receiving nodes race at in the System Tests. It links no authenticator and is handed the check a login is asked of (`net::login::Check`): `PASS` is answered 230 only where the check admits the user `USER` named, `anonymous` and `ftp` are refused before any check is asked, and every command but `USER`, `PASS`, `AUTH`, `PBSZ`, `PROT`, `NOOP` and `QUIT` is answered 530 until a login is admitted (ADR-0019, amendment 2026-11-01). The loopback logs in as `xmip` with a password it mints and checks that one login (`net::login::only`). A sent file is handed up as it is renamed into place, never under the name it was stored as.

## Not built yet

- A Send Location removing the files its node's earlier starts left beside their targets: only a Receive Location of the node over that directory does (open problem 293).
- A Send Location writing in a folder of its own and moving the file in, for a Party whose poller takes every name it lists (open problem 294).

## The declaration

`src/declaration.rs` declares the settings below and the schemes `ftp` and `ftps`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). `name` is the capability's pattern, `transport::file_name::PATTERN`. The user is the address's and the password the Location's `secret`: neither is a setting.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `timeout` | both | optional | the wait on a server that stops mid-transfer |
| `tls_name` | both | optional | the name an `ftps://` server's certificate must carry; the host if absent |
| `name` | send | optional | the pattern a file is named by, `{message}` its identifier |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
