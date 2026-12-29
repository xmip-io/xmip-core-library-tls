//! The certificate a client presented, as the server that terminated its
//! TLS reads it once the handshake has finished.
//!
//! What a transport writes on an arrival under `context::property`'s
//! `tls.peer.*` names (ADR-0019, amendment 2026-09-24), and what the first
//! gate reads back: the subject is the claim, the issuer and the
//! fingerprint ride beside it. Read here once, for every transport that
//! terminates TLS. The chain itself is not reported: a handshake that
//! verified the client has walked it already, and `mutual-tls` records that
//! rather than walking it again (ADR-0033, amendment 2026-09-18).

use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use net::reads::Reads;

use crate::name::Name;
use crate::{GuardedServer, Result, TlsError, server};

/// Answer a TLS connection on an accepted socket and finish its handshake
/// before a byte of content is read, saying who the client is: a server
/// whose configuration verifies clients has refused one whose chain does
/// not reach its anchors by the time this returns. The handshake takes at
/// most `within` in all, read through `reads`, the socket's
/// ([`crate::bounded`]); the socket's timeouts are left as its last wait
/// set them.
///
/// # Errors
///
/// Where the handshake fails — the client presented no certificate a
/// verifying server takes, or one that does not reach its anchors, or
/// stopped — or did not finish within `within`.
pub fn answered(
    tcp: TcpStream,
    config: Arc<rustls::ServerConfig>,
    within: Duration,
    reads: &Reads,
) -> Result<(GuardedServer, Option<Peer>)> {
    let mut guarded = server(tcp, config)?;
    crate::bounded::handshaken(&mut guarded, within, reads).map_err(TlsError::from)?;
    let peer = Peer::of(&guarded.conn)?;
    Ok((guarded, peer))
}

/// Why a server's handshake did not finish, in two kinds: a host that
/// tells its audit of a certificate refused tells nothing of a client that
/// merely hung up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Unanswered {
    /// The client's certificate was refused: one that does not reach the
    /// anchors, or none where the server requires one.
    Refused(TlsError),
    /// Anything else: the client stopped or spoke no TLS, the socket's wait
    /// ran out, or the session could not start.
    Failed(TlsError),
}

impl From<Unanswered> for TlsError {
    fn from(unanswered: Unanswered) -> Self {
        match unanswered {
            Unanswered::Refused(said) | Unanswered::Failed(said) => said,
        }
    }
}

/// `connection`'s handshake, driven over `io` until it has finished, saying
/// of one that did not whether the client's certificate was refused: the
/// one loop every server's handshake here runs, over its socket or over a
/// recording of it (`possession`).
///
/// # Errors
///
/// Where the handshake did not finish, by kind.
pub(crate) fn completed(
    connection: &mut rustls::ServerConnection,
    io: &mut (impl std::io::Read + std::io::Write),
) -> core::result::Result<(), Unanswered> {
    while connection.is_handshaking() {
        if let Err(failure) = connection.complete_io(io) {
            let said = TlsError::new(format!("the TLS handshake: {failure}"));
            let refused = matches!(
                failure
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented)
            );
            return Err(if refused {
                Unanswered::Refused(said)
            } else {
                Unanswered::Failed(said)
            });
        }
    }
    Ok(())
}

/// What a client's certificate says of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Peer {
    /// The leaf's subject, as [`Name`] writes it.
    pub subject: String,
    /// The leaf's issuer, as [`Name`] writes it.
    pub issuer: String,
    /// The leaf's SHA-256 fingerprint ([`fingerprint`]).
    pub fingerprint: String,
}

impl Peer {
    /// The client of `connection`, where it presented a certificate: read
    /// once the handshake has finished, so a server configured to verify
    /// clients has verified it by now. `None` where it presented none.
    ///
    /// # Errors
    ///
    /// The handshake has not finished, or the leaf is not X.509.
    pub fn of(connection: &rustls::ServerConnection) -> Result<Option<Self>> {
        if connection.is_handshaking() {
            return Err(TlsError::new(
                "the peer is read once the handshake has finished",
            ));
        }
        let Some(leaf) = connection.peer_certificates().and_then(<[_]>::first) else {
            return Ok(None);
        };
        Ok(Some(Self {
            subject: Name::subject_of(leaf)?.to_string(),
            issuer: Name::issuer_of(leaf)?.to_string(),
            fingerprint: fingerprint(leaf),
        }))
    }
}

/// The leaf the client of `connection` presented, DER, once its handshake
/// has finished: what a host hands a surface that reads the certificate
/// itself — a web host's `ConnectionInfo.ClientCertificate`. `None` where
/// it presented none, or the handshake has not finished.
#[must_use]
pub fn presented(connection: &rustls::ServerConnection) -> Option<Vec<u8>> {
    if connection.is_handshaking() {
        return None;
    }
    connection
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(|leaf| leaf.as_ref().to_vec())
}

/// The name the client of `connection` indicated in its hello (SNI, RFC
/// 6066 section 3), where it indicated one: what a server that presents a
/// certificate per name chooses by — an IBM MQ queue manager per channel,
/// `to2e-qmgr1.chl.mq.ibm.com` for `TO.QMGR1`.
#[must_use]
pub fn indicated(connection: &rustls::ServerConnection) -> Option<String> {
    connection.server_name().map(str::to_string)
}

/// A certificate's SHA-256 fingerprint, `SHA256:` then lowercase hex: the
/// way a transport reports it beside the subject and a gate checks it.
#[must_use]
pub fn fingerprint(certificate: &[u8]) -> String {
    let digest = codec::digest::sha256(certificate);
    format!("SHA256:{}", codec::hex::encode(&digest))
}

/// Whether the certificate `der` authenticates a server: its extended key
/// usage names `serverAuth`. A node's certificate does, between nodes both
/// ways; a person's authenticates a client alone (ADR-0034), so a plane
/// that serves Xmip's own parts tells the two apart by it. False for a
/// certificate that is not X.509 or names no extended key usage.
#[must_use]
pub fn authenticates_servers(der: &[u8]) -> bool {
    crate::certificate::Certificate::read(der)
        .ok()
        .and_then(|read| read.extended_key_usages().ok().flatten())
        .is_some_and(|usages| {
            usages
                .iter()
                .any(|usage| usage == crate::certificate::oid::SERVER_AUTH)
        })
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io::{Read, Write};

    use super::*;
    use crate::fixture::connected;
    use crate::{Identity, client_with};

    #[test]
    fn a_nodes_certificate_authenticates_servers_and_a_persons_does_not() {
        let key = rcgen::KeyPair::generate().expect("a key should read");
        let mut node = rcgen::CertificateParams::new(vec!["n.example".to_string()])
            .expect("the prime should read");
        node.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let node = node.self_signed(&key).expect("it should be signed");
        assert!(authenticates_servers(node.der()));
        let mut person =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("the prime should read");
        person.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let person = person.self_signed(&key).expect("it should be signed");
        assert!(!authenticates_servers(person.der()));
        assert!(!authenticates_servers(b"not a certificate"));
    }

    /// An authority, as PEM with its signing half.
    fn authority() -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("the parameters should read");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Party CA");
        let key = rcgen::KeyPair::generate().expect("a key should read");
        rcgen::CertifiedIssuer::self_signed(params, key).expect("it should be signed")
    }

    /// An identity `CN=<name>` the authority issued, trusting it.
    fn identity(by: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>, name: &str) -> Identity {
        let key = rcgen::KeyPair::generate().expect("a key should read");
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("the parameters should read");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let leaf = params.signed_by(&key, by).expect("it should be issued");
        Identity::from_pem(
            leaf.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            by.pem().as_bytes(),
        )
        .expect("an identity should be made")
    }

    /// `client` connects to a server presenting `server` and sends a word;
    /// what the server answered of it, and the word where it got one.
    #[expect(
        clippy::unwrap_in_result,
        reason = "a test's own setting up fails the test; the Result is the server's answer"
    )]
    fn answer(
        client: Arc<rustls::ClientConfig>,
        server: &Identity,
    ) -> Result<(Option<Peer>, Vec<u8>)> {
        answer_by(client, server.server().expect("a server should begin"))
            .map(|(peer, _, read)| (peer, read))
            .map_err(TlsError::from)
    }

    /// What a server answered of its client, the leaf it presented, and the
    /// word it sent.
    type Heard = (Option<Peer>, Option<Vec<u8>>, Vec<u8>);

    /// As [`answer`], by a server configured `config`: what it heard, or
    /// why not by kind.
    #[expect(
        clippy::unwrap_in_result,
        reason = "a test's own setting up fails the test; the Result is the server's answer"
    )]
    fn answer_by(
        client: Arc<rustls::ClientConfig>,
        config: rustls::ServerConfig,
    ) -> core::result::Result<Heard, Unanswered> {
        let config = Arc::new(config);
        let (calling, tcp) = connected();
        let caller = std::thread::spawn(move || {
            let mut stream =
                client_with("localhost", calling, client).expect("a client should begin");
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the far end judges what arrived; this end waits for its close"
            )]
            let _ = stream.write_all(b"order");
            // Ended as TLS ends a Stream, and read to the server's close:
            // a socket closed with the server's bytes unread is reset, and
            // on Windows a reset loses what was not yet read.
            stream.conn.send_close_notify();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the far end judges what arrived; this end waits for its close"
            )]
            let _ = stream.flush();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the far end judges what arrived; this end waits for its close"
            )]
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
        });
        let mut guarded = server(tcp, config).expect("a session");
        let reads = Reads::of(&guarded.sock).expect("its reads");
        let within = Duration::from_secs(30);
        let shaken = crate::bounded::handshaken(&mut guarded, within, &reads);
        let answered = shaken.and_then(|()| {
            let peer = Peer::of(&guarded.conn).map_err(Unanswered::Failed)?;
            let leaf = presented(&guarded.conn);
            let mut read = Vec::new();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "what was read before the close is what is asked"
            )]
            let _ = guarded.read_to_end(&mut read);
            Ok((peer, leaf, read))
        });
        // A client refused waits for the close, which both handles hold.
        drop((guarded, reads));
        caller.join().expect("the caller should not panic");
        answered
    }

    #[test]
    fn a_client_the_anchors_take_is_answered_and_named_before_its_content_is_read() {
        let ours = authority();
        let server = identity(&ours, "localhost");
        let client = identity(&ours, "party-x.example")
            .client()
            .expect("a client should begin");

        let (peer, read) = answer(Arc::new(client), &server).expect("it should be answered");
        let peer = peer.expect("a client certificate should be issued");

        assert_eq!(peer.subject, "CN=party-x.example");
        assert_eq!(peer.issuer, "CN=Party CA");
        assert!(peer.fingerprint.starts_with("SHA256:"), "{peer:?}");
        assert_eq!(read, b"order");
    }

    #[test]
    fn a_client_another_authority_issued_is_refused_in_the_handshake() {
        let ours = authority();
        let server = identity(&ours, "localhost");
        let stranger = stranger(&ours);
        let refused = answer(
            Arc::new(stranger.client().expect("a client should begin")),
            &server,
        )
        .expect_err("a stranger should be refused");
        assert!(refused.message.contains("handshake"), "{refused}");

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ours.der().clone())
            .expect("an anchor should be issued");
        let presents_nothing = crate::configure(roots);
        let refused = answer(Arc::new(presents_nothing), &server)
            .expect_err("no certificate should be refused");
        assert!(refused.message.contains("handshake"), "{refused}");
    }

    #[test]
    fn a_server_asking_names_its_anchors_client_lets_one_without_through_refuses_a_stranger() {
        let ours = authority();
        let server = identity(&ours, "localhost");
        let asking = || server.server_asking().expect("a server should begin");
        let client = identity(&ours, "party-x.example")
            .client()
            .expect("a client should begin");

        let (peer, leaf, read) =
            answer_by(Arc::new(client), asking()).expect("it should be answered");
        let leaf = leaf.expect("the leaf it presented should be there");
        assert_eq!(
            peer.expect("it should be named").fingerprint,
            fingerprint(&leaf)
        );
        assert_eq!(read, b"order");

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ours.der().clone())
            .expect("an anchor should be issued");
        let watcher = Arc::new(crate::configure(roots));
        let (peer, leaf, read) = answer_by(watcher, asking()).expect("it should be let through");
        assert_eq!((peer, leaf), (None, None));
        assert_eq!(read, b"order");

        let stranger = stranger(&ours).client().expect("a client should begin");
        let refused =
            answer_by(Arc::new(stranger), asking()).expect_err("a stranger should be refused");
        assert_matches!(refused, Unanswered::Refused(_), "{refused:?}");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ours.der().clone())
            .expect("an anchor should be issued");
        let watcher = Arc::new(crate::configure(roots));
        let required = answer_by(watcher, server.server().expect("a server should begin"))
            .expect_err("no certificate where one is required should be refused");
        assert_matches!(required, Unanswered::Refused(_), "{required:?}");
    }

    /// An identity another authority issued, trusting `ours`, so that only
    /// the server can refuse it.
    fn stranger(ours: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>) -> Identity {
        let theirs = authority();
        let key = rcgen::KeyPair::generate().expect("a key should read");
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("the parameters should read")
            .signed_by(&key, &theirs)
            .expect("it should be issued");
        Identity::from_pem(
            leaf.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            ours.pem().as_bytes(),
        )
        .expect("an identity should be made")
    }

    #[test]
    fn a_fingerprint_is_the_sha256_of_the_leaf_in_lowercase_hex() {
        assert_eq!(
            fingerprint(b"abc"),
            "SHA256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
