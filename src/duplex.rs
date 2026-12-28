//! One TLS connection read on one thread and written on another, each
//! side waiting only for its own direction.
//!
//! A [`rustls::StreamOwned`] reads and writes through one value, so a
//! thread blocked reading holds the connection and another cannot write
//! until a byte arrives. A protocol that both streams to its peer and
//! listens for it — the Event link between nodes — needs the two apart.
//! [`split`] finishes the handshake and gives a [`Reading`] and a
//! [`Writing`] over the same session: the reading side waits on the socket
//! holding nothing, and takes the session only to decrypt what came; the
//! writing side takes it to encrypt. Neither waits for the other except for
//! the microseconds the session is held.
//!
//! Nothing is written to the socket while the session is held, so a peer that
//! stops reading holds up what is written to it and never what it already
//! sent. What the session seals is queued while the session is held, in the
//! order it was sealed, and sent by whichever side has the turn to send, one
//! at a time and from the front of the queue: the records reach the wire in
//! the order they were sealed, which is the only one the peer can open them
//! in.
//!
//! A read timeout set on the socket reaches the [`Reading`] side as
//! [`std::io::ErrorKind::WouldBlock`] or `TimedOut`, with nothing of a
//! record lost: what came before it is kept for the next read.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use crate::Result;

/// How much is read off the socket at once.
const CHUNK: usize = 16 * 1024;

/// The session both sides share, and the socket under it.
///
/// `sealed` is taken alone or under one of the other two, and those two never
/// under each other.
struct Shared<C> {
    session: Mutex<C>,
    /// Records sealed and not yet picked up to be sent: added to only while
    /// the session is held, picked up only by who has the turn to send.
    sealed: Mutex<Vec<u8>>,
    /// The turn to send, and what was picked up and is being sent.
    sending: Mutex<Sending>,
    socket: TcpStream,
}

/// Records on their way out: `sent` of `records` are on the socket. What a
/// write that failed left behind stays for the next, so no record is cut.
#[derive(Default)]
struct Sending {
    records: Vec<u8>,
    sent: usize,
}

/// The reading side of a split connection.
pub struct Reading<C> {
    shared: Arc<Shared<C>>,
    /// Bytes read off the socket that the session has not taken yet.
    pending: Vec<u8>,
    taken: usize,
}

/// The writing side of a split connection.
pub struct Writing<C> {
    shared: Arc<Shared<C>>,
}

/// The reading side of a connection a server answered, named so a host
/// that keeps one names no TLS stack of its own.
pub type ServedReading = Reading<rustls::ServerConnection>;

/// The writing side of a connection a server answered.
pub type ServedWriting = Writing<rustls::ServerConnection>;

/// A connection split in two, and the protocol it agreed by ALPN, if any.
#[derive(Debug)]
pub struct Split<C> {
    pub agreed: Option<Vec<u8>>,
    pub reading: Reading<C>,
    pub writing: Writing<C>,
}

/// A connection a client made, split in two.
pub type MadeSplit = Split<rustls::ClientConnection>;

/// Not the session, which holds its keys, nor the bytes pending.
impl<C> core::fmt::Debug for Reading<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reading")
            .field("socket", &self.shared.socket)
            .field("pending", &self.pending.len().saturating_sub(self.taken))
            .finish_non_exhaustive()
    }
}

/// Not the session, which holds its keys.
impl<C> core::fmt::Debug for Writing<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Writing")
            .field("socket", &self.shared.socket)
            .finish_non_exhaustive()
    }
}

/// Finish `stream`'s handshake and split it.
///
/// # Errors
///
/// Where the handshake fails, or the socket cannot be shared.
pub fn split<C, D>(mut stream: rustls::StreamOwned<C, TcpStream>) -> Result<Split<C>>
where
    C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut,
    D: rustls::SideData,
{
    let agreed = crate::alpn::agreed(&mut stream)?;
    let rustls::StreamOwned { conn, sock } = stream;
    let shared = Arc::new(Shared {
        session: Mutex::new(conn),
        sealed: Mutex::default(),
        sending: Mutex::default(),
        socket: sock,
    });
    let reading = Reading {
        shared: Arc::clone(&shared),
        pending: Vec::new(),
        taken: 0,
    };
    Ok(Split {
        agreed,
        reading,
        writing: Writing { shared },
    })
}

impl<C> Reading<C> {
    /// The socket under the connection: its timeouts are set here.
    #[must_use]
    pub fn socket(&self) -> &TcpStream {
        &self.shared.socket
    }
}

impl<C> Writing<C> {
    /// The socket under the connection.
    #[must_use]
    pub fn socket(&self) -> &TcpStream {
        &self.shared.socket
    }
}

impl<C, D> Read for Reading<C>
where
    C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut,
    D: rustls::SideData,
{
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        loop {
            {
                let mut session = held(&self.shared.session);
                let mut refused = None;
                if let Some(mut rest) = self
                    .pending
                    .get(self.taken..)
                    .filter(|rest| !rest.is_empty())
                {
                    let before = rest.len();
                    // Refused only while what was decrypted waits to be read.
                    refused = session.read_tls(&mut rest).err();
                    self.taken = self.taken.saturating_add(before.saturating_sub(rest.len()));
                    session
                        .process_new_packets()
                        .map_err(|failure| std::io::Error::new(ErrorKind::InvalidData, failure))?;
                    self.shared.seal(&mut session)?;
                }
                let read = session.reader().read(buffer);
                drop(session);
                match read {
                    Err(failed) if failed.kind() == ErrorKind::WouldBlock => {}
                    read => return read,
                }
                if let Some(refused) = refused {
                    return Err(refused);
                }
                if self.taken < self.pending.len() {
                    continue;
                }
            }
            // Everything that came is read; what it is answered with goes now,
            // unless the writing side is sending, which then sends it too.
            self.shared.send_unless_sending()?;
            self.pending.resize(CHUNK, 0);
            self.taken = 0;
            let came = (&self.shared.socket).read(&mut self.pending);
            let came = came.inspect_err(|_| self.pending.clear())?;
            self.pending.truncate(came);
            if came == 0 {
                // The peer closed: the session says whether it said so first.
                let mut session = held(&self.shared.session);
                session.read_tls(&mut &[][..])?;
                return session.reader().read(buffer);
            }
        }
    }
}

impl<C, D> Write for Writing<C>
where
    C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut,
    D: rustls::SideData,
{
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut session = held(&self.shared.session);
        let written = session.writer().write(bytes)?;
        self.shared.seal(&mut session)?;
        drop(session);
        self.shared.send()?;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut session = held(&self.shared.session);
        session.writer().flush()?;
        self.shared.seal(&mut session)?;
        drop(session);
        self.shared.send()
    }
}

impl<C, D> Writing<C>
where
    C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut,
    D: rustls::SideData,
{
    /// Say the connection is closing, and close the socket both ways: the
    /// peer reads its end, and this side's [`Reading`] wakes to it.
    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "closing is the writer's own act; callers outside this share hold it mutably"
    )]
    pub fn close(&mut self) {
        let mut session = held(&self.shared.session);
        session.send_close_notify();
        let sealed = self.shared.seal(&mut session);
        drop(session);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing is best effort: a peer already gone has nothing to be told"
        )]
        let _ = sealed.and_then(|()| self.shared.send());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "closing is best effort: a peer already gone has nothing to be told"
        )]
        let _ = self.shared.socket.shutdown(std::net::Shutdown::Both);
    }
}

impl<C> Shared<C> {
    /// Send what is sealed, once it is this side's turn: returned, everything
    /// sealed before the call is on the socket.
    fn send(&self) -> std::io::Result<()> {
        self.send_in(held(&self.sending))
    }

    /// Send what is sealed, unless the other side is sending: it looks
    /// again once its turn is over, and sends this too.
    fn send_unless_sending(&self) -> std::io::Result<()> {
        if held(&self.sealed).is_empty() {
            return Ok(());
        }
        match self.sending.try_lock() {
            Ok(turn) => self.send_in(turn),
            Err(TryLockError::Poisoned(turn)) => self.send_in(turn.into_inner()),
            Err(TryLockError::WouldBlock) => Ok(()),
        }
    }

    /// Send in `turn` until nothing is sealed. Looked at once more after the
    /// turn is given up: what was sealed meanwhile by a side that found the
    /// turn taken is nobody else's to send.
    fn send_in<'a>(&'a self, mut turn: MutexGuard<'a, Sending>) -> std::io::Result<()> {
        loop {
            turn.all(&self.sealed, &self.socket)?;
            drop(turn);
            if held(&self.sealed).is_empty() {
                return Ok(());
            }
            turn = held(&self.sending);
        }
    }
}

impl<C, D> Shared<C>
where
    C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut,
    D: rustls::SideData,
{
    /// Queue what `session`, which the caller holds, has to send.
    fn seal(&self, session: &mut C) -> std::io::Result<()> {
        if !session.wants_write() {
            return Ok(());
        }
        let mut sealed = held(&self.sealed);
        while session.wants_write() {
            session.write_tls(&mut *sealed)?;
        }
        drop(sealed);
        Ok(())
    }
}

impl Sending {
    /// Send what was picked up, then what is in `sealed`, until both are
    /// empty.
    fn all(&mut self, sealed: &Mutex<Vec<u8>>, mut socket: &TcpStream) -> std::io::Result<()> {
        loop {
            let unsent = self.records.get(self.sent..).unwrap_or_default();
            if unsent.is_empty() {
                self.records.clear();
                self.sent = 0;
                std::mem::swap(&mut self.records, &mut *held(sealed));
                if self.records.is_empty() {
                    return Ok(());
                }
                continue;
            }
            match socket.write(unsent) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(sent) => self.sent = self.sent.saturating_add(sent),
                Err(failed) if failed.kind() == ErrorKind::Interrupted => {}
                Err(failed) => return Err(failed),
            }
        }
    }
}

/// `lock` held, whatever a side that panicked left it.
fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::time::Duration;

    use super::*;
    use crate::fixture::pair;

    #[test]
    fn one_side_writes_while_the_other_waits_reading_on_the_same_connection() {
        let ((mut near_reading, mut near_writing), (mut far_reading, mut far_writing)) = pair();

        // The near side waits to read on its own thread, holding nothing.
        let waiting = std::thread::spawn(move || {
            let mut heard = [0u8; 5];
            near_reading
                .read_exact(&mut heard)
                .expect("it should be heard");
            heard
        });
        std::thread::sleep(Duration::from_millis(20));
        // Meanwhile it writes, and is not held up by its own waiting read:
        // how soon is the timing program's (tests/measured).
        near_writing
            .write_all(b"wants")
            .expect("it should be written");
        near_writing.flush().expect("the flush should succeed");

        let mut asked = [0u8; 5];
        far_reading
            .read_exact(&mut asked)
            .expect("it should be asked");
        assert_eq!(&asked, b"wants");
        far_writing
            .write_all(b"event")
            .expect("it should be answered");
        assert_eq!(
            &waiting.join().expect("the near reader should be there"),
            b"event"
        );
    }

    #[test]
    fn a_peer_that_stops_reading_does_not_keep_this_side_from_what_it_sent() {
        // More than any socket holds for a peer that reads nothing.
        const FLOOD: usize = 48 * 1024 * 1024;
        let ((mut near_reading, mut near_writing), (mut far_reading, mut far_writing)) = pair();
        let flooding = std::thread::spawn(move || {
            let piece: Vec<u8> = (0..=250u8).cycle().take(251 * 1024).collect();
            let mut left = FLOOD;
            while left > 0 {
                let now = left.min(piece.len());
                near_writing
                    .write_all(&piece[..now])
                    .expect("it should be written");
                left -= now;
            }
        });
        // The far side reads one byte, so the flood is under way, and stops.
        let mut first = [0u8; 1];
        far_reading
            .read_exact(&mut first)
            .expect("the flood should begin");
        for _ in 0..64 {
            far_writing
                .write_all(b"event")
                .expect("it should be written");
            let mut heard = [0u8; 5];
            near_reading
                .read_exact(&mut heard)
                .expect("it should be heard");
            assert_eq!(&heard, b"event");
        }
        // The far side reads on: every record in the order it was sealed, or
        // it could not be opened, and every byte in its place.
        let mut rest = vec![0u8; FLOOD - 1];
        far_reading
            .read_exact(&mut rest)
            .expect("the flood should be read");
        assert!(
            rest.iter()
                .zip(1..)
                .all(|(byte, at)| usize::from(*byte) == at % 251)
        );
        flooding.join().expect("the flood should end");
    }

    #[test]
    fn records_sealed_on_both_sides_at_once_reach_the_peer_in_the_order_they_were_sealed() {
        let ((near_reading, mut near_writing), (mut far_reading, _far_writing)) = pair();
        let shared = Arc::clone(&near_reading.shared);
        // The other side sealing and sending as the reading side does.
        let answering = std::thread::spawn(move || {
            for _ in 0..2_000 {
                let mut session = held(&shared.session);
                session
                    .writer()
                    .write_all(b"a")
                    .expect("it should be sealed");
                shared.seal(&mut session).expect("it should be queued");
                drop(session);
                shared.send_unless_sending().expect("it should be sent");
            }
        });
        for _ in 0..2_000 {
            near_writing.write_all(b"w").expect("it should be written");
        }
        answering.join().expect("the other side should end");
        // Nothing is left behind: each side sent, or the other did.
        let mut heard = vec![0u8; 4_000];
        far_reading
            .read_exact(&mut heard)
            .expect("every record should open, and none be missing");
        heard.sort_unstable();
        let each = |byte| vec![byte; 2_000];
        assert!(
            heard == [each(b'a'), each(b'w')].concat(),
            "each as often as sent"
        );
    }

    #[test]
    fn a_close_ends_the_peer_cleanly_and_a_timeout_loses_nothing() {
        let ((mut near_reading, _near_writing), (_far_reading, mut far_writing)) = pair();
        near_reading
            .socket()
            .set_read_timeout(Some(Duration::from_millis(10)))
            .expect("the timeout should be set");
        let mut one = [0u8; 3];
        let waited = near_reading
            .read(&mut one)
            .expect_err("nothing coming should fail");
        assert_matches!(waited.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);

        far_writing.write_all(b"one").expect("it should be written");
        near_reading
            .read_exact(&mut one)
            .expect("it should be kept for the next read");
        assert_eq!(&one, b"one");

        far_writing.close();
        near_reading
            .socket()
            .set_read_timeout(None)
            .expect("no timeout should be set");
        assert_eq!(
            near_reading
                .read(&mut one)
                .expect("the close should be clean"),
            0
        );
    }
}
