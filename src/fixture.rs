//! The connection this crate's tests and its timing program both stand up,
//! written once (`test-support`; `doc/governance/rust-style.md` section
//! 5c): never a production build.
#![expect(
    clippy::expect_used,
    reason = "a test's own connection: each function fails its test where it says, under # Panics"
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use crate::duplex::{Reading, Writing, split};
use crate::{client_with, configure, server, server_config};

/// One side of a split connection.
pub type Sides<C> = (Reading<C>, Writing<C>);

/// How long the near end waits for loopback to take its connection.
const CONNECTING: Duration = Duration::from_secs(5);

/// A loopback connection's two ends, near and far, made and accepted on the
/// calling thread before either end's handshake starts, Nagle's algorithm
/// off on both as every connection Xmip makes and accepts has it
/// (`net::connect`, `transport::socket::accept_tcp`).
///
/// Connected first, then accepted: a listener takes a connection into its
/// backlog without waiting for `accept`, so the accept finds it there and
/// returns at once, and a connection the system refuses fails here, in
/// words. Until 2026-11-04 every test connected on a thread of its own and
/// accepted on the test's, and a connect Windows refused — its outgoing
/// ports used up by the machine (Tcpip event 4227) — ended that thread
/// while the test waited in `accept` for a connection that never came, for
/// two hours.
///
/// # Panics
///
/// When the listener cannot be bound, the connection is refused or not
/// taken within five seconds, or Nagle's algorithm cannot be turned off: a
/// test's connection, failing it.
#[must_use]
pub fn connected() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a local port should bind");
    let address = listener
        .local_addr()
        .expect("the listener should have an address");
    let near = TcpStream::connect_timeout(&address, CONNECTING).expect("it should connect");
    // bounded: the connection above is in the backlog already
    let (far, _) = listener.accept().expect("a connection should be accepted");
    near.set_nodelay(true).expect("no delay should be set");
    far.set_nodelay(true).expect("no delay should be set");
    (near, far)
}

/// How `client` made each of `connections` handshakes with `server`, one
/// after another over loopback ([`connected`]), full or resumed, as the
/// client saw it. The client reads a byte the server writes after its
/// handshake, so whatever the server sent before it — a session ticket —
/// has reached the client before the next connection starts.
///
/// # Panics
///
/// When the loopback connection or a handshake fails: a test's
/// connection, failing it.
#[must_use]
pub fn handshakes(
    client: &Arc<rustls::ClientConfig>,
    server: &Arc<rustls::ServerConfig>,
    connections: usize,
) -> Vec<Option<rustls::HandshakeKind>> {
    let (near, far): (Vec<_>, Vec<_>) = (0..connections).map(|_| connected()).unzip();
    let answering = Arc::clone(server);
    let far = std::thread::spawn(move || {
        for tcp in far {
            let mut guarded =
                crate::server(tcp, Arc::clone(&answering)).expect("a server should begin");
            guarded.write_all(b"x").expect("it should be written");
            guarded.flush().expect("the flush should succeed");
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the client closes or resets either way; the read only waits for it"
            )]
            let _ = guarded.read(&mut [0u8; 1]);
        }
    });
    let kinds = near
        .into_iter()
        .map(|tcp| {
            let mut guarded = client_with("localhost", tcp, Arc::clone(client))
                .expect("a TLS client should begin");
            guarded
                .read_exact(&mut [0u8; 1])
                .expect("the read should succeed");
            guarded.write_all(b"y").expect("it should be written");
            guarded.flush().expect("the flush should succeed");
            guarded.conn.handshake_kind()
        })
        .collect();
    far.join().expect("the far end should not panic");
    kinds
}

/// A certificate for `name`, signed by its own key: the certificate as PEM,
/// which a peer trusts as its anchor, and the one PEM text a `certificate`
/// secret holds, the certificate then its private key — what a test
/// presents and answers with, here and in a transport's tests.
///
/// # Panics
///
/// When the certificate cannot be made: a test's own, failing it.
#[must_use]
pub fn signed(name: &str) -> (String, String) {
    let signed =
        rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("it should be signed");
    let pem = signed.cert.pem();
    (pem.clone(), pem + &signed.signing_key.serialize_pem())
}

/// A client and a server, split, over loopback ([`connected`]): with
/// Nagle's algorithm on, a record written while the server's last one was
/// unacknowledged waited for the client's delayed acknowledgement, forty
/// milliseconds on Linux, past the test's ten (2026-10-21).
///
/// # Panics
///
/// When the certificate, the loopback connection or either handshake
/// fails: a test's connection, failing it.
#[must_use]
pub fn pair() -> (
    Sides<rustls::ClientConnection>,
    Sides<rustls::ServerConnection>,
) {
    let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("a certificate should be there");
    let config = server_config(
        signed.cert.pem().as_bytes(),
        signed.signing_key.serialize_pem().as_bytes(),
    )
    .expect("the server's configuration should be made");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(signed.cert.der().clone())
        .expect("it should be trusted");
    let (near, far) = connected();

    let near = std::thread::spawn(move || {
        let stream = client_with("localhost", near, Arc::new(configure(roots)))
            .expect("a TLS client should begin");
        let split = split(stream).expect("it should split");
        (split.reading, split.writing)
    });
    let far = split(server(far, Arc::new(config)).expect("a TLS client should begin"))
        .expect("it should split");
    (
        near.join().expect("a client should begin"),
        (far.reading, far.writing),
    )
}
