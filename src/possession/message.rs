//! Handshake messages as TLS writes them (RFC 8446 section 4, RFC 5246
//! section 7.4): a type, a 24-bit length and the body — read once here for
//! both sides of the possession proof, the host that records a handshake
//! (`transcript`) and the node that checks it (`proved`).

use crate::{Result, TlsError};

pub(crate) const CLIENT_HELLO: u8 = 1;
pub(crate) const SERVER_HELLO: u8 = 2;
pub(crate) const CERTIFICATE: u8 = 11;
pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const SERVER_HELLO_DONE: u8 = 14;
pub(crate) const FINISHED: u8 = 20;
pub(crate) const MESSAGE_HASH: u8 = 254;

/// The record types the transcript is read from (RFC 8446 section 5.1).
pub(crate) const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const RECORD_HANDSHAKE: u8 = 22;
pub(crate) const RECORD_APPLICATION_DATA: u8 = 23;

/// The random a `HelloRetryRequest` carries in place of a `ServerHello`'s
/// (RFC 8446 section 4.1.3).
pub(crate) const RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// One handshake message: its type, its body, and the whole of it as it
/// is hashed and signed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Message<'a> {
    pub(crate) kind: u8,
    pub(crate) body: &'a [u8],
    pub(crate) whole: &'a [u8],
}

/// Every whole message in `bytes`, and how many bytes they took: a message
/// cut short at the end is left for more bytes to finish.
#[must_use]
pub(crate) fn split(bytes: &[u8]) -> (Vec<Message<'_>>, usize) {
    let mut messages = Vec::new();
    let mut rest = bytes;
    while let Some((&[kind, high, middle, low], after)) = rest.split_first_chunk::<4>()
        && let Ok(length) = usize::try_from(u32::from_be_bytes([0, high, middle, low]))
        && let Some((body, next)) = after.split_at_checked(length)
        && let Some((whole, _)) = rest.split_at_checked(rest.len().saturating_sub(next.len()))
    {
        messages.push(Message { kind, body, whole });
        rest = next;
    }
    (messages, bytes.len().saturating_sub(rest.len()))
}

/// Every message in `bytes`, which must hold nothing else.
///
/// # Errors
///
/// Bytes left over that make no whole message.
pub(crate) fn whole(bytes: &[u8]) -> Result<Vec<Message<'_>>> {
    let (messages, taken) = split(bytes);
    if taken != bytes.len() {
        return Err(TlsError::new(
            "the transcript ends inside a handshake message",
        ));
    }
    Ok(messages)
}

/// A cursor over a message's body.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

/// A refusal of a body that ends before what its fields say.
fn short() -> TlsError {
    TlsError::new("a handshake message ends too soon")
}

impl<'a> Reader<'a> {
    #[must_use]
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The next `count` bytes.
    ///
    /// # Errors
    ///
    /// Fewer left.
    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.bytes.split_at_checked(count).ok_or_else(short)?;
        self.bytes = rest;
        Ok(taken)
    }

    /// The next `N` bytes, as an array.
    ///
    /// # Errors
    ///
    /// Fewer left.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (taken, rest) = self.bytes.split_first_chunk::<N>().ok_or_else(short)?;
        self.bytes = rest;
        Ok(*taken)
    }

    /// A big-endian number of `width` bytes.
    ///
    /// # Errors
    ///
    /// Fewer left, or a number wider than a length this machine counts.
    pub(crate) fn number(&mut self, width: usize) -> Result<usize> {
        self.take(width)?
            .iter()
            .try_fold(0usize, |sum, byte| {
                sum.checked_mul(256)?.checked_add(usize::from(*byte))
            })
            .ok_or_else(|| TlsError::new("a handshake message's length is more than memory holds"))
    }

    /// A big-endian number of two bytes: a suite, a scheme.
    ///
    /// # Errors
    ///
    /// Fewer left.
    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// A vector whose length is a number of `width` bytes before it.
    ///
    /// # Errors
    ///
    /// Fewer left.
    pub(crate) fn vector(&mut self, width: usize) -> Result<&'a [u8]> {
        let length = self.number(width)?;
        self.take(length)
    }

    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// What a `ServerHello` says: its random, its cipher suite and the version
/// it agreed — TLS 1.3 where `supported_versions` names it, else 1.2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Hello {
    pub(crate) random: [u8; 32],
    pub(crate) suite: u16,
    pub(crate) tls13: bool,
}

impl Hello {
    /// The `ServerHello` `body`.
    ///
    /// # Errors
    ///
    /// A body that is no `ServerHello`.
    pub(crate) fn read(body: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(body);
        reader.take(2)?;
        let random = reader.array::<32>()?;
        reader.vector(1)?;
        let suite = reader.u16()?;
        reader.take(1)?;
        let mut tls13 = false;
        if !reader.is_empty() {
            let mut extensions = Reader::new(reader.vector(2)?);
            while !extensions.is_empty() {
                let kind = extensions.number(2)?;
                let data = extensions.vector(2)?;
                // supported_versions (RFC 8446 section 4.2.1): 0x0304.
                tls13 |= kind == 43 && data == [3, 4];
            }
        }
        Ok(Self {
            random,
            suite,
            tls13,
        })
    }

    /// Whether this is a `HelloRetryRequest`.
    #[must_use]
    pub(crate) fn retries(&self) -> bool {
        self.random == RETRY_RANDOM
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_messages_are_split_and_one_cut_short_is_left() {
        let bytes = [1, 0, 0, 2, 9, 9, 2, 0, 0, 3, 7];
        let (messages, taken) = split(&bytes);
        assert_eq!((messages.len(), taken), (1, 6));
        assert_eq!((messages[0].kind, messages[0].body), (1, &[9, 9][..]));
        assert!(whole(&bytes).is_err());
        let mut reader = Reader::new(&[0, 2, 5, 6]);
        assert_eq!(reader.vector(2).expect("the vector should read"), [5, 6]);
        assert!(reader.is_empty() && reader.take(1).is_err());
    }
}
