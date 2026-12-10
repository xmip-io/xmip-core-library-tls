//! A server's handshake bounded in all: driven to its end within one
//! deadline, each read and write of it waiting no longer than what is left,
//! so a client that dribbles a byte at a time is cut when one that says
//! nothing is; and looked at as it waits, so a listener that stops ends it
//! then rather than at its deadline. A listener counts it in progress until
//! it has ended (`net::accepting`).
//!
//! A connection that asks one thing and is answered — an ACME request, an
//! http-01 answer, a revocation list — is bounded whole the same way: its
//! request read and its answer written over the socket bounded to the same
//! deadline ([`Bounded`]), through the session once it has shaken hands
//! ([`Exchange`]), or over the bare socket where it speaks no TLS.
//!
//! Until 2026-12-02 the runtime's operate plane kept this for itself, and
//! Xmip Storage's listener and the sync plane's bounded a handshake read by
//! read, so a client sending a byte inside each read's wait held a thread
//! for good (the outside review of 2026-11-28, on unbounded accepts). Until
//! 2026-12-06 the cluster authority's ACME service bounded its handshake
//! and its request read by read, one connection at a time (the code review
//! of 2026-12-06).

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::peer::{Unanswered, completed};
use crate::{GuardedServer, TlsError};

/// What ends a handshake before its deadline: how often it looks, above
/// nothing, and whether its listener is stopping.
pub type Watch<'a> = (Duration, &'a dyn Fn() -> bool);

/// A socket bounded to a deadline: each read and write waiting no longer
/// than what is left until it, a read looking each watch whether its
/// listener stops. Under a handshake ([`handshaken`]), under the exchange
/// after it ([`Exchange`]), or under a connection that speaks no TLS.
pub struct Bounded<'a> {
    tcp: &'a TcpStream,
    until: Instant,
    watch: Watch<'a>,
}

impl core::fmt::Debug for Bounded<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (every, _) = self.watch;
        f.debug_struct("Bounded")
            .field("tcp", &self.tcp)
            .field("until", &self.until)
            .field("watching_every", &every)
            .finish_non_exhaustive()
    }
}

impl<'a> Bounded<'a> {
    /// `tcp`, bounded until `until`, looking each `watch` whether its
    /// listener stops.
    #[must_use]
    pub const fn until(tcp: &'a TcpStream, until: Instant, watch: Watch<'a>) -> Self {
        Self { tcp, until, watch }
    }

    fn left(&self) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "the connection ran past its deadline",
            ));
        }
        Ok(left)
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let (look, stopping) = self.watch;
        loop {
            if stopping() {
                return Err(std::io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "the listener stopped",
                ));
            }
            self.tcp.set_read_timeout(Some(self.left()?.min(look)))?;
            let mut tcp = self.tcp;
            match tcp.read(buffer) {
                Err(waited)
                    if matches!(waited.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                read => return read,
            }
        }
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.left()?))?;
        let mut tcp = self.tcp;
        tcp.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut tcp = self.tcp;
        tcp.flush()
    }
}

/// The longest a deadline is set from now, a century (36 525 days of 24
/// hours): longer than any connection is given, and an instant every clock
/// names.
const LONGEST: Duration = Duration::from_hours(876_600);

/// When a connection given `within` in all from now is to be done by: the
/// one reading a connection's deadline is set by, as its handshake begins
/// or, where what follows shares the deadline, as it is taken. A `within`
/// past [`LONGEST`] is waited as it.
#[must_use]
pub fn deadline(within: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(within.min(LONGEST)).unwrap_or(now)
}

/// `guarded`'s handshake driven to its end within `within` in all, looking
/// each `watch` whether its listener stops. The socket's timeouts are left
/// as the last wait set them: the caller sets its own for what follows.
///
/// # Errors
///
/// As [`handshaken_by`].
pub fn handshaken(
    guarded: &mut GuardedServer,
    within: Duration,
    watch: Watch<'_>,
) -> Result<(), Unanswered> {
    handshaken_by(guarded, deadline(within), watch)
}

/// `guarded`'s handshake driven to its end by `until`, the deadline the
/// connection was given as it was taken ([`deadline`]), looking each
/// `watch` whether its listener stops.
///
/// # Errors
///
/// The handshake did not finish, by kind ([`Unanswered`]): the client's
/// certificate refused; or it stopped, spoke no TLS, did not finish by
/// `until`, or the listener stopped — each in words.
pub fn handshaken_by(
    guarded: &mut GuardedServer,
    until: Instant,
    watch: Watch<'_>,
) -> Result<(), Unanswered> {
    let GuardedServer { conn, sock } = guarded;
    let mut bounded = Bounded::until(sock, until, watch);
    completed(conn, &mut bounded).map_err(|unanswered| match unanswered {
        Unanswered::Failed(_) if bounded.left().is_err() => {
            Unanswered::Failed(TlsError::new("the handshake took longer than its deadline"))
        }
        unanswered => unanswered,
    })
}

/// A server's session after its handshake, read and written over its
/// socket bounded to a deadline: what a connection that asks one thing is
/// answered through, within the deadline its handshake was given in all.
pub struct Exchange<'a> {
    conn: &'a mut rustls::ServerConnection,
    socket: Bounded<'a>,
}

/// Not the session, which holds its keys.
impl core::fmt::Debug for Exchange<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Exchange")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl<'a> Exchange<'a> {
    /// `guarded`'s session, its handshake done ([`handshaken`]), bounded
    /// until `until` and looking each `watch` whether its listener stops.
    pub fn until(guarded: &'a mut GuardedServer, until: Instant, watch: Watch<'a>) -> Self {
        let GuardedServer { conn, sock } = guarded;
        Self {
            conn,
            socket: Bounded::until(sock, until, watch),
        }
    }

    /// Say the session is closed, and send what is still held, within the
    /// deadline.
    ///
    /// # Errors
    ///
    /// Where the socket failed or the deadline passed.
    pub fn close(&mut self) -> std::io::Result<()> {
        self.conn.send_close_notify();
        self.flush()
    }
}

impl Read for Exchange<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        rustls::Stream::new(self.conn, &mut self.socket).read(buffer)
    }
}

impl Write for Exchange<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        rustls::Stream::new(self.conn, &mut self.socket).write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        rustls::Stream::new(self.conn, &mut self.socket).flush()
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::fixture::connected;
    use crate::{client_with, configure, server, server_config};

    /// How often a test's handshake looks whether its listener stops.
    const LOOK: Duration = Duration::from_millis(20);

    /// A server configuration of a self-signed certificate, and a client's
    /// trusting it.
    fn configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate should be there");
        let served = server_config(
            signed.cert.pem().as_bytes(),
            signed.signing_key.serialize_pem().as_bytes(),
        )
        .expect("the server's configuration should be made");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(signed.cert.der().clone())
            .expect("it should be trusted");
        (Arc::new(served), Arc::new(configure(roots)))
    }

    #[test]
    fn a_client_that_shakes_hands_is_answered_within_the_deadline() {
        let (served, client) = configs();
        let (near, far) = connected();
        let calling = std::thread::spawn(move || {
            let mut stream =
                client_with("localhost", near, client).expect("a TLS client should begin");
            stream.write_all(b"ok").expect("it should be written");
            stream.flush().expect("the flush should succeed");
        });
        let mut guarded = server(far, served).expect("a session should begin");
        let never = || false;
        handshaken(&mut guarded, Duration::from_secs(5), (LOOK, &never))
            .expect("the handshake should complete");
        assert!(!guarded.conn.is_handshaking());
        let mut word = [0u8; 2];
        guarded
            .read_exact(&mut word)
            .expect("the read should succeed");
        assert_eq!(&word, b"ok");
        calling.join().expect("the client should not panic");
    }

    #[test]
    fn a_client_dribbling_its_hello_a_byte_at_a_time_is_cut_at_the_deadline_in_all() {
        let (served, _) = configs();
        let (mut near, far) = connected();
        let within = Duration::from_millis(300);
        let dribbling = std::thread::spawn(move || {
            // A ClientHello record 512 bytes long, a byte each 20 ms: each
            // read gets a byte long before its own wait could end.
            let record = [0x16_u8, 0x03, 0x01, 0x02, 0x00, 0x01];
            for byte in record.into_iter().chain(std::iter::repeat(0)).take(517) {
                if near.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let began = Instant::now();
        let mut guarded = server(far, served).expect("a session should begin");
        let never = || false;
        let cut = handshaken(&mut guarded, within, (LOOK, &never))
            .expect_err("what is cut should be refused");
        assert!(began.elapsed() >= within, "{:?}", began.elapsed());
        assert_matches!(&cut, Unanswered::Failed(said) if said.message.contains("longer than"));
        drop(guarded);
        dribbling.join().expect("the dribbler should not panic");
    }

    #[test]
    fn a_listener_that_stops_ends_a_handshake_in_progress_before_its_deadline() {
        let (served, _) = configs();
        let (near, far) = connected();
        let stopping = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stopping);
        let waiting = std::thread::spawn(move || {
            let mut guarded = server(far, served).expect("a session should begin");
            let asked = || stopped.load(Ordering::SeqCst);
            handshaken(&mut guarded, Duration::from_secs(30), (LOOK, &asked))
        });
        stopping.store(true, Ordering::SeqCst);
        let ended = waiting
            .join()
            .expect("the handshake should complete")
            .expect_err("an ended channel should be refused");
        assert_matches!(&ended, Unanswered::Failed(said) if said.message.contains("stopped"));
        drop(near);
    }

    #[test]
    fn a_request_is_read_and_answered_through_the_exchange_and_closed() {
        let (served, client) = configs();
        let (near, far) = connected();
        let calling = std::thread::spawn(move || {
            let mut stream =
                client_with("localhost", near, client).expect("a TLS client should begin");
            stream.write_all(b"ping").expect("it should be written");
            stream.flush().expect("the flush should succeed");
            let mut answer = Vec::new();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the server closes as it answers; what was read is the answer"
            )]
            let _ = stream.read_to_end(&mut answer);
            answer
        });
        let within = Duration::from_secs(5);
        let until = Instant::now() + within;
        let mut guarded = server(far, served).expect("a session should begin");
        let never = || false;
        handshaken(&mut guarded, within, (LOOK, &never)).expect("the handshake should complete");
        let mut exchange = Exchange::until(&mut guarded, until, (LOOK, &never));
        let mut asked = [0u8; 4];
        exchange
            .read_exact(&mut asked)
            .expect("the read should succeed");
        assert_eq!(&asked, b"ping");
        exchange.write_all(b"pong").expect("it should be answered");
        exchange
            .close()
            .expect("a closed connection should read as none");
        drop(guarded);
        assert_eq!(
            calling.join().expect("the client should not panic"),
            b"pong"
        );
    }

    #[test]
    fn a_request_dribbled_after_the_handshake_is_cut_at_the_same_deadline_in_all() {
        let (served, client) = configs();
        let (near, far) = connected();
        let within = Duration::from_millis(400);
        let dribbling = std::thread::spawn(move || {
            let mut stream =
                client_with("localhost", near, client).expect("a TLS client should begin");
            // A byte each 20 ms: each read gets one long before its own
            // wait could end, so only the deadline in all cuts it.
            for _ in 0..500 {
                if stream
                    .write_all(b"x")
                    .and_then(|()| stream.flush())
                    .is_err()
                {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let began = Instant::now();
        let until = began + within;
        let mut guarded = server(far, served).expect("a session should begin");
        let never = || false;
        handshaken(&mut guarded, within, (LOOK, &never)).expect("the handshake should complete");
        let mut exchange = Exchange::until(&mut guarded, until, (LOOK, &never));
        let mut heard = 0;
        let cut = loop {
            let mut byte = [0u8; 1];
            match exchange.read(&mut byte) {
                Ok(0) => panic!("the client hung up before the deadline"),
                Ok(_) => heard += 1,
                Err(cut) => break cut,
            }
        };
        assert_eq!(cut.kind(), ErrorKind::TimedOut, "{cut}");
        assert!(began.elapsed() >= within, "{:?}", began.elapsed());
        assert!(heard > 0, "what came before the deadline was read");
        drop(guarded);
        dribbling.join().expect("the dribbler should not panic");
    }
}
