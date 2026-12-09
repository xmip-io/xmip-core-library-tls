//! The cipher suites Xmip's TLS speaks, by the names IANA registers them
//! under (RFC 8446 section B.4 for TLS 1.3; RFC 5289 and RFC 7905 for
//! TLS 1.2), and a choice among them: what a protocol that names its own
//! suites — IBM MQ's `CipherSpec` on a channel — narrows a connection to, on
//! either side.
//!
//! Every suite here is an AEAD with an ephemeral key exchange, so each has
//! forward secrecy: nothing with RSA key transport, CBC, RC4, 3DES or a
//! null cipher is spoken, and a protocol that names one is refused in its
//! own words, never offered it. The order is rustls's, TLS 1.3 first.

use std::net::TcpStream;
use std::ops::{Deref, DerefMut};

use rustls::crypto::aws_lc_rs::cipher_suite as spoken;
use rustls::{SupportedCipherSuite, SupportedProtocolVersion};

use crate::{Result, TlsError};

/// Every suite spoken, by its IANA name, in order of preference.
fn named() -> [(&'static str, SupportedCipherSuite); 9] {
    [
        ("TLS_AES_256_GCM_SHA384", spoken::TLS13_AES_256_GCM_SHA384),
        ("TLS_AES_128_GCM_SHA256", spoken::TLS13_AES_128_GCM_SHA256),
        (
            "TLS_CHACHA20_POLY1305_SHA256",
            spoken::TLS13_CHACHA20_POLY1305_SHA256,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            spoken::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            spoken::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            spoken::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ),
        (
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            spoken::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ),
        (
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            spoken::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ),
        (
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            spoken::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ),
    ]
}

/// The versions a list of suites alone is spoken at.
const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// Every suite Xmip's TLS speaks, by its IANA name, in order of
/// preference: what a refusal of another names.
#[must_use]
pub fn spoken() -> Vec<&'static str> {
    named().iter().map(|(name, _)| *name).collect()
}

/// The IANA name of `suite`, one of those spoken.
fn name_of(suite: SupportedCipherSuite) -> Option<&'static str> {
    named()
        .into_iter()
        .find(|(_, one)| one.suite() == suite.suite())
        .map(|(name, _)| name)
}

/// A choice of the suites Xmip's TLS speaks: a connection narrowed to it
/// offers, or accepts, these alone, at the TLS versions they belong to.
#[derive(Clone, Debug)]
pub struct Suites(Vec<SupportedCipherSuite>);

impl Suites {
    /// The suites `names` name, each by its IANA name, in Xmip's order of
    /// preference.
    ///
    /// # Errors
    ///
    /// Where `names` is empty, or names a suite Xmip's TLS does not speak:
    /// the refusal names it and those spoken.
    pub fn named(names: &[&str]) -> Result<Self> {
        let spoken = spoken();
        if let Some(unknown) = names.iter().find(|name| !spoken.contains(name)) {
            return Err(TlsError::new(format!(
                "{unknown} is no cipher suite Xmip's TLS speaks; it speaks {}",
                spoken.join(", ")
            )));
        }
        let chosen: Vec<_> = named()
            .into_iter()
            .filter(|(name, _)| names.contains(name))
            .map(|(_, suite)| suite)
            .collect();
        if chosen.is_empty() {
            return Err(TlsError::new("no cipher suite was named"));
        }
        Ok(Self(chosen))
    }

    /// The suites, by their IANA names, in order of preference.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.0.iter().filter_map(|suite| name_of(*suite)).collect()
    }

    /// The suites, as the provider offering them holds them.
    pub(crate) fn supported(&self) -> Vec<SupportedCipherSuite> {
        self.0.clone()
    }

    /// The TLS versions the suites belong to: one where they all belong to
    /// it, both otherwise.
    pub(crate) fn versions(&self) -> &'static [&'static SupportedProtocolVersion] {
        let at = |version: &SupportedProtocolVersion| {
            self.0
                .iter()
                .all(|suite| suite.version().version == version.version)
        };
        if at(&rustls::version::TLS13) {
            TLS13
        } else if at(&rustls::version::TLS12) {
            TLS12
        } else {
            rustls::DEFAULT_VERSIONS
        }
    }
}

/// Finish the handshake on `stream`, either side, and say which suite it
/// agreed, by its IANA name.
///
/// # Errors
///
/// Where the handshake failed — the peer's certificate, or no suite both
/// sides offer, among the reasons — or agreed a suite not spoken here.
pub fn agreed<C, D>(stream: &mut rustls::StreamOwned<C, TcpStream>) -> Result<&'static str>
where
    C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut,
    D: rustls::SideData,
{
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|failure| TlsError::new(format!("the tls handshake: {failure}")))?;
    }
    stream
        .conn
        .negotiated_cipher_suite()
        .and_then(name_of)
        .ok_or_else(|| TlsError::new("the handshake agreed no cipher suite spoken here"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suites_are_named_as_iana_registers_them_and_another_is_refused_in_words() {
        let chosen = Suites::named(&[
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA256",
        ])
        .expect("both should be spoken");
        assert_eq!(
            chosen.names(),
            [
                "TLS_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
            ],
            "in Xmip's order"
        );
        assert_eq!(chosen.versions(), rustls::DEFAULT_VERSIONS);
        let tls13 = Suites::named(&["TLS_CHACHA20_POLY1305_SHA256"]).expect("it should be spoken");
        assert_eq!(tls13.versions(), TLS13);
        let tls12 = Suites::named(&["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"])
            .expect("it should be spoken");
        assert_eq!(tls12.versions(), TLS12);
        let refused = Suites::named(&["TLS_RSA_WITH_AES_128_CBC_SHA256"])
            .expect_err("a CBC suite should be refused");
        assert!(
            refused
                .message
                .contains("TLS_RSA_WITH_AES_128_CBC_SHA256 is no cipher suite"),
            "{refused}"
        );
        assert!(
            refused.message.contains("TLS_AES_256_GCM_SHA384"),
            "{refused}"
        );
        assert!(Suites::named(&[]).is_err(), "none named");
        assert_eq!(spoken().len(), 9);
    }
}
