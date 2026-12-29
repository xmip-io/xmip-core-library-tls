# xmip-core-library-tls

Transport Layer Security (TLS) for every transport that needs it: a
connection this node opens, one it answers, and one upgraded in place where
a protocol negotiates first (STARTTLS, STLS, FTPS). The certificate and the
trust store are here; when to upgrade and what to send before the handshake
stay with the protocol. Every transport reaches it, those riding on HTTP and
the twenty that do not — SMTP and IMAP with STARTTLS, MQTT, AMQP, Kafka, the
databases, syslog — alike.

**Hybrid first.** The key exchange offers X25519MLKEM768 — X25519 and
ML-KEM-768 together — ahead of X25519, P-256 and P-384, so a session is as
safe as the stronger of the two and a recording kept for a quantum computer
is no easier to read later than it is today. A peer that knows only classical
groups is served with X25519, and the handshake says which was agreed
(ADR-0033, amended 2026-09-22). The other two hybrid groups and a
post-quantum signature are open problem 283.

**The protocol inside, agreed in the handshake.** Application-Layer Protocol
Negotiation (ALPN), RFC 7301 (`alpn`): `client_offering` offers the
protocols a client speaks, in its order of preference; `alpn::selecting`
lets a server pick the first of its own it was offered; `alpn::agreed`
finishes the handshake on either side and says which was chosen, or none
where a side offered nothing. HTTP agrees `h2` or `http/1.1` this way — the
identifiers are HTTP's (`net::http::Version`), not this crate's.

## The server's side

**Who the client is, before its content** (`peer`). `peer::answered`
finishes a server's handshake on an accepted socket and reports the
certificate its client presented, `Peer`: its subject and issuer as `Name`
writes them and its SHA-256 fingerprint (`peer::fingerprint`), the whole
handshake within the bound it is given (`bounded`).
`peer::authenticates_servers` says whether a certificate's extended key
usage names `serverAuth` — a node's does, a person's does not — which the
Storage wire admits by (ADR-0009, amendment 2026-10-29). A server that
verifies clients has refused one whose chain does not reach its anchors by
then. `Name` is a distinguished name as its attributes, written in one
order, so `CN=x,O=y` and `O = y, cn = x` are one name, and the name a
transport writes and the name the identity gates compare are one reading
(ADR-0033, amendment 2026-10-19); `Name::common_name` is the one reading of
its `CN`, the node a node certificate is issued for, which a Storage node
counts a node's traffic against (ADR-0052, amendment 2026-11-11).
`peer::Unanswered` says of a handshake that did not finish whether the client's certificate was refused — one that does
not reach the anchors, or none where one is required — or the client merely
stopped, so a host tells its audit of the first alone;
`peer::presented` hands the client's leaf over whole, DER;
`peer::indicated` reads the Server Name Indication (SNI) a client sent.

**A handshake bounded in all** (`bounded`). `bounded::handshaken` drives a
server's handshake to its end within one deadline, each read and write of
it waiting only what is left, so a client dribbling a byte at a time is cut
when one saying nothing is; each read is made through the connection's
`net::reads`, so its listener's stop ends one that waits at once and never
waits out a handshake (ADR-0018, amendment 2026-12-28). It
says of one that did not finish why (`peer::Unanswered`), and that it
took longer than its deadline where it did. `bounded::handshaken_by` does
the same by a deadline the connection was given as it was taken, through
`bounded::deadline`, the one reading a connection's deadline is set by, so
its request and answer share it (`Bounded`, `Exchange`). Every listener of Xmip's own
parts — the operate plane's, Xmip Storage's and the sync plane's — finishes
a handshake so before it reads a request, counted in progress by
`net::accepting::Counts` until it has (ADR-0031, amendment 2026-12-02).

**A server a browser reaches.** `Identity::server_asking` presents the
identity and asks the client for a certificate, verifying one presented
against the anchors and refusing one that does not reach them, but lets a
client that presents none through: a browser may decline, and is then no
one, who only watches. A web host's HTTPS is this, through the runtime's
`xmip_operate.h` section 21 (ADR-0009, amendment 2026-10-21);
`Identity::server` refuses a client without a certificate, as everything
between Xmip's own parts does. `Identity::offering` narrows a server to the
suites a protocol names, as `ClientSettings::offering` does a client.

**A revoked client is refused** (`Revocation`, `Identity::revoking`). A
server given its authority's revocation lists refuses a client whose
certificate a list revokes, and one whose issuer published no list it holds;
every certificate on the path below the anchor is checked. The lists are
read from the file the authority keeps (`Revocation::from_file`, the
register's `authority.crl`, DER or PEM) or handed over
(`Revocation::from_lists`, changed by `replace`). Every handshake that
verifies a client looks at the file's metadata and reads the file again
only where it changed, so a revocation counts from the next handshake on;
nothing watches it, and a file gone or unreadable refuses the client. A
list past its nextUpdate refuses every client it would decide unless the
configuration says otherwise (`accepting_expired`). Every mutual-TLS
listener between Xmip's own parts is given its authority's lists; tests
refuse a revoked client and let its neighbor through, refuse every client
on an expired list and accept it where configured, read a list written
anew at the next handshake, and refuse a client revoked after its first
connection at its second, which no session resumed lets in.

## No session is resumed

`configuration`; ADR-0033, amendment 2026-11-10. rustls resumes a session
without calling the verifier: a resumed TLS 1.3 handshake asks the client
for no certificate and copies the chain the session stored (rustls 0.23.49,
`server/tls13.rs`), and a client resuming does not look at the server's
certificate again. So with rustls's defaults a client admitted once would
be admitted again after it was revoked, expired or its anchor was taken
away, for as long as it resumed. Every server and client configuration is
built in one place, `configuration`, which stores no session, sends no
ticket and keeps none to offer, TLS 1.3 and 1.2 alike: `server_config`,
`configure`, `Identity::server`, `server_asking` and `client`, and
`possession::proving`. A test reads the library's own source and fails
where any other file builds a configuration or sets its resumption; a
caller holding a `ClientConfig` or `ServerConfig` can still set those
fields, which no module does. Every handshake is full and verifies the
peer's certificate as it stands, which taking trust back depends on. A
client still keeps the key exchange group each server chose, so a server
that takes neither X25519MLKEM768 nor X25519 — one limited to P-256 or
P-384 — asks for another group with a `HelloRetryRequest` at the first
connection only.

The price is held by the timing program (`tests/measured/resumption.rs`,
`cargo test --test measured --all-features -- --test-threads=1`): both ends
on one thread over memory against rustls's defaults, the added cost of a
full handshake under a millisecond, the fastest of five of each over 200
rounds (`xcore::latency::spread`). On 2026-11-15, under load, a mutual-TLS
handshake took 1.21 ms in full against 0.95 ms resumed, and a server
authenticated alone 1.26 ms against 1.17 ms. A resumed TLS 1.3 handshake
still agrees a fresh X25519MLKEM768 key, which is why resuming saved only
the certificates' signatures and their checks, and it takes the same one
round trip as a full one. A TLS 1.2 peer pays a second round trip on top,
milliseconds to tens of milliseconds more to a Party across a wide-area
link, once per connection.

**One login resumes its own session** (`ClientSettings::login`). FTPS (RFC
4217) opens a data connection beside its control connection for each
transfer, and a server may refuse a data connection that does not resume the
control connection's session — vsftpd's `require_ssl_reuse`, on by default.
`ClientSettings::login` builds client settings for one login, the same name
and trust, with a session store of its own: the control
connection's handshake is full and checks the server's certificate, and the
data connections of that login resume it while the control connection they
belong to stays open, checked no more than they are. No other login and no
other connection sees the store, and a test holds it: one login's
connections full, resumed, resumed against a server of rustls's defaults,
another login's first full. The ftp transport builds one per login
(`ClientSettings::login`, called as `Client::connect_secured` starts the
login) and guards that login's control and data connections with it; no test yet
holds a data connection to resuming against a far end that refuses one
that does not (open problem 61).

## The client's side

**Loaded once.** The operating system's trust store is read the first time
a connection needs it, and a client configuration is built once per list
of protocols offered and shared by every connection after; the
cryptographic provider is built once. A caller with its own trust store
(`client_with`) keeps its configuration the same way.

**What a client checks a server by** (`ClientSettings`; ADR-0033,
amendment 2026-11-13). The trust store a server's certificate is checked
against — the configured one where one is given, the operating system's
otherwise — and the name it is checked for — the given one, or the host
reached: one type, held by every client whose trust store is optional, and
`ClientSettings::client` makes the choice once and not in each transport.
The `MariaDB` library and the MariaDB and MySQL transports, DB2, FTPS, the
LDAP and OAuth 2.0 gates and the ACME client hold it.

**What a client offers and presents** (`ClientSettings`; ADR-0033,
amendment 2026-12-03):

- `ClientSettings::presenting` presents a `certificate` secret's one PEM
  text, its chain leaf first and then its private key, when the server asks.
  It keeps the same name and trust (the operating system's store where none
  was given), resumes no session, and is built at each connection as the
  secret is read. Kafka and IBM MQ present the resolved identity's
  certificate through it.
- `ClientSettings::anchored` checks against the anchors a PEM holds alone,
  never the operating system's store.
- `ClientSettings::offering` narrows the offer to the suites a protocol names
  (`suite`: the suites spoken, by the names IANA registers, every one an
  AEAD with forward secrecy), at the TLS versions they belong to. This is
  how an IBM MQ `CipherSpec` is held.
- `ClientSettings::indicating` indicates a name of the protocol's own (SNI)
  while the server's certificate is still checked for the given name or the
  host: IBM MQ's channel, in its own form under `chl.mq.ibm.com`.

**A key it cannot read.** `Identity::from_pem` presents a chain with its PEM
key; `Identity::from_signer` presents a chain whose key its platform's
keeper holds — the Android Keystore, the Secure Enclave, Windows CNG and the
TPM — every signature the handshake needs asked of a `Sign`: ECDSA on P-256
with SHA-256, DER, the one scheme it offers. A phone's operator key never
leaves its keeper (ADR-0034, amendment 2026-10-15).

**Read on one thread, written on another** (`duplex`). `duplex::split`
finishes a connection's handshake and gives its two directions to two
threads: the `Reading` side waits on the socket holding nothing and takes
the session only to decrypt what came, the `Writing` side takes it to
encrypt and send, so a protocol that streams to its peer and listens to it
at once never waits to write behind its own waiting read. A read timeout on
the socket loses nothing of a record. The Event link between nodes
(`xmip-core-event`) runs on it.

## A browser's key, proven to a node that did not serve it

`possession`; ADR-0009, amendment 2026-11-02. A web host takes its
browsers' TLS and the nodes decide who acts, so the proof is the handshake
itself. `possession::proving` is the one configuration that makes it: the
host's identity, a client's certificate asked for, no session resumed — a
resumed session signs nothing — and a random source that, on a thread a
handshake is armed on, writes `possession::binding` of the nodes' fresh
nonces into the first 24 bytes of every 32-byte random it draws, the
`ServerHello`'s among them (rustls 0.23.49 draws one for a
`HelloRetryRequest` and another for the `ServerHello`, and in TLS 1.2 no
session ID, as no session is stored; the last 8 bytes stay random, TLS
1.2's downgrade sentinel there). `Cargo.toml` pins that rustls exactly,
because the binding holds only for the draw order the tests pin; the pin
moves with those tests. The thread is armed by a guard that disarms it and
zeroes the handshake's secrets on every way out, a panic's unwind included,
so a binding never reaches a later draw.

`possession::handshaken` makes the handshake over a recording of the
socket, and its `Recorded::transcript` recovers the transcript after, apart
from the handshake — the handshake messages from the ClientHello through
the client's CertificateVerify — reading TLS 1.3's sealed handshake records
with the two handshake traffic secrets its own key log keeps for that one
handshake and zeroes after; they are never written, logged or kept on the
session. `possession::proved` is the node's check: the client's
CertificateVerify verified with its own certificate's key over the messages
before it, as TLS 1.3 signs them (a retried handshake's first ClientHello
as its `message_hash`) or as TLS 1.2 does, answering the client's chain,
the server's leaf and the random. Tests pin the draw order for TLS 1.3, 1.3
retried and 1.2; the timing program holds binding and recording to under a
millisecond added to a handshake served plainly beside it, and the check to
under one, the fastest of five each (`xcore::latency::spread`).

## One certificate reader

`certificate`; ADR-0033, amendment 2026-11-13. `Certificate::read` walks a
certificate once over the estate's X.690 reader (`xmip-core-library-asn1`):
what its issuer signed, its serial, issuer and subject, its validity, its
key, its extensions in order and its signature, and from them its common
name, DNS names, other names, authority key identifier and extended key
usages; `unique_extension` refuses one carried twice, `signed_by` and
`verifies` check a P-256 signature. `Name`, `peer::authenticates_servers`
and `possession`'s transcript check read through it, as do the identity
gates, provisioning and the Security Assertion Markup Language (SAML) gate;
`certificate::oid` holds the object identifiers both the reader and
provisioning's writer name. PEM is `codec::pem`'s, SHA-256 `codec::digest`'s.

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
