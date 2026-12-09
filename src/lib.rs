#![forbid(unsafe_code)]
// A Party's bytes are read here: every offset, length and index is checked
// and refused when it does not fit, never wrapped or a panic. A test's own
// bytes, written beside it, are not a Party's.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! TLS for every transport that needs it: a connection wrapped as a client,
//! one served as a server, and one upgraded in place where a protocol
//! negotiates first.
//!
//! **The key exchange is hybrid, first of all.** X25519MLKEM768 — X25519 and
//! ML-KEM-768 (FIPS 203) together, as the IETF's hybrid design for TLS 1.3
//! names it — so a session is as safe as the stronger of the two: a flaw in
//! the young lattice scheme still leaves X25519, and a recording kept for a
//! quantum computer still faces ML-KEM. A peer that knows only classical
//! groups is served with X25519, so nothing that connects today stops
//! connecting, and a connection's `negotiated_key_exchange_group` says
//! which was agreed.
//! ADR-0033, amended 2026-09-22.
//!
//! **A protocol's own suites, name and certificate.** [`suite`] names the
//! suites spoken by IANA's names, every one an AEAD with forward secrecy,
//! and [`ClientSettings::offering`] and [`Identity::offering`] narrow a
//! connection to the ones a protocol names — IBM MQ's `CipherSpec`;
//! [`ClientSettings::indicating`] indicates a name of the protocol's own
//! (SNI) while the server's certificate is checked for the host's;
//! [`ClientSettings::presenting`] presents a `certificate` secret's chain and
//! key when the server asks (ADR-0033, amendment 2026-12-03).
//!
//! **Where this lives and why.** TLS was inside `xmip-core-transport-http`
//! until 2026-09-23, so the transports that ride on HTTP could reach it and
//! the twenty that do not — SMTP and IMAP with STARTTLS, MQTT, AMQP, Kafka,
//! the databases, syslog — could not; four of them mapped their `https` URLs
//! to a stack they had no way to load. It is a Foundation repository of its
//! own, on the owner's decision of 2026-09-22.
//!
//! **The protocol inside, agreed in the handshake.** A client offers the
//! application protocols it speaks and the server selects one ([`alpn`],
//! RFC 7301); HTTP agrees HTTP/2 or HTTP/1.1 this way. Which identifiers to
//! offer is the protocol's.
//!
//! **Mutual TLS between Xmip's own parts.** [`Identity`] is what one end
//! presents and what it trusts; its server refuses a client without a
//! certificate reaching the anchors, and its client presents one (ADR-0063
//! clause 1). Xmip Storage is reached this way (ADR-0063, amendment
//! 2026-10-01). An end whose key never leaves its platform's keeper — a
//! phone's operator key in the Android Keystore or the Secure Enclave —
//! presents its chain with a [`Sign`] in place of the key, and the keeper
//! signs each handshake (ADR-0034, amendment 2026-10-15). A server given
//! its authority's revocation lists ([`Identity::revoking`], [`Revocation`])
//! refuses a client revoked, and every client once a list has expired,
//! unless configuration accepts that; a list kept in a file is read again
//! as it changes.
//!
//! **No session is resumed.** rustls resumes one without calling the
//! verifier, so a peer admitted once went on being admitted after its
//! certificate was revoked, expired or its anchor taken away. Every server
//! and client configuration here is built in one place, which stores,
//! sends and keeps no session, and every handshake is a full one that
//! verifies the peer's certificate as it stands (ADR-0033, amendment
//! 2026-11-10). One login's data connections alone resume its control
//! connection's session ([`ClientSettings::login`]), as FTPS servers may
//! insist.
//!
//! **What a client checks a server by.** [`ClientSettings`] is the pair
//! every client with an optional trust store holds — the trust store the
//! server's certificate is checked against and the name it is checked for
//! — for a database's login, FTPS, DRDA, a directory, an authorization
//! server and an ACME server alike (ADR-0033, amendment 2026-11-13).
//!
//! **The certificate reader.** [`certificate`] reads a certificate once,
//! over the estate's X.690 reader: its names, validity, key, usages and
//! extensions, for this library ([`Name`], [`peer`], [`possession`]), the
//! identity gates, provisioning and the SAML gate alike. Its PEM is
//! `codec::pem`'s (ADR-0033, amendment 2026-11-13).
//!
//! **Who the client is, before its content.** [`peer::answered`] finishes
//! a server's handshake and reads the certificate its client presented —
//! subject and issuer as [`Name`] writes them, and the fingerprint — which a
//! transport that terminates TLS reports on its arrival for the identity
//! gates (ADR-0033, amendment 2026-10-19). [`peer::handshaken`] finishes it
//! saying of one that did not finish whether the client's certificate was
//! refused or it merely stopped ([`peer::Unanswered`]), and
//! [`peer::presented`] hands the leaf over whole, DER.
//!
//! **A handshake bounded in all.** [`bounded::handshaken`] drives a
//! server's handshake to its end within one deadline, each read and write
//! waiting only what is left, so a client dribbling a byte at a time is cut
//! when one saying nothing is, and ends it as its listener stops: every
//! listener of Xmip's own parts finishes a handshake so before it reads a
//! request (the outside review of 2026-11-28, on unbounded accepts).
//!
//! **A server a browser reaches.** [`Identity::server_asking`] asks the
//! client for a certificate and verifies one presented against the anchors,
//! as [`Identity::server`] does, but lets a client that presents none
//! through: a browser may decline, and is then no one. A web host's HTTPS
//! is this (ADR-0009, amendment 2026-10-21).
//!
//! **A browser's key, proven to a node that did not serve it.**
//! [`possession`] binds the nodes' nonces into a server's random, records
//! the handshake and checks its transcript's `CertificateVerify` where the
//! caller is decided (ADR-0009, amendment 2026-11-02).
//!
//! **Read on one thread, written on another.** [`duplex::split`] gives a
//! connection's two directions to two threads, so a protocol that streams
//! to its peer and listens to it at once — the Event link between nodes —
//! never waits to write behind its own waiting read.
//!
//! **What stays with the protocol.** When to upgrade, what to send before the
//! handshake, which port is implicitly guarded: that is each protocol's, and
//! nothing here knows it.

pub mod alpn;
pub mod bounded;
pub mod certificate;
mod checked;
mod client;
mod client_settings;
mod configuration;
pub mod duplex;
#[cfg(any(test, feature = "test-support"))]
pub mod fixture;
mod mutual;
mod name;
pub mod peer;
mod pem;
pub mod possession;
mod revocation;
mod server;
mod signer;
pub mod suite;

pub use client::{Guarded, client, client_offering, client_with, configure};
pub use client_settings::ClientSettings;
pub use mutual::{Identity, trusting};
pub use name::Name;
pub use peer::Peer;
pub use revocation::Revocation;
/// The two configurations a connection is guarded by, named here so a
/// caller that keeps one names this library's and no TLS stack of its own.
pub use rustls::{ClientConfig, ServerConfig};
pub use server::{GuardedServer, server, server_config};
pub use signer::Sign;
pub use suite::Suites;

use std::sync::Arc;

/// The key exchange groups offered and accepted, in order of preference: the
/// hybrid first, then the classical groups every TLS 1.3 peer has.
const KEY_EXCHANGE: [&dyn rustls::crypto::SupportedKxGroup; 4] = [
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::X25519,
    rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// The one cryptographic provider both sides build from, so a client and a
/// server of this node offer the same groups in the same order. Listed
/// explicitly rather than taken from the provider's default, so a change of
/// rustls's preference cannot quietly change Xmip's. Built once per process.
#[must_use]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::LazyLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::LazyLock::new(|| {
            Arc::new(rustls::crypto::CryptoProvider {
                kx_groups: KEY_EXCHANGE.to_vec(),
                ..rustls::crypto::aws_lc_rs::default_provider()
            })
        });
    Arc::clone(&PROVIDER)
}

/// Why a connection could not be guarded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsError {
    /// What was wrong, in words.
    pub message: String,
}

impl TlsError {
    /// A failure saying `message`.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl core::fmt::Display for TlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TlsError {}

/// The result of guarding a connection.
pub type Result<T> = core::result::Result<T, TlsError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hybrid_is_offered_first_and_the_classical_groups_follow() {
        let groups: Vec<rustls::NamedGroup> =
            provider().kx_groups.iter().map(|g| g.name()).collect();

        assert_eq!(groups[0], rustls::NamedGroup::X25519MLKEM768);
        assert!(groups.contains(&rustls::NamedGroup::X25519), "{groups:?}");
        assert_eq!(groups.len(), 4);
    }
}
