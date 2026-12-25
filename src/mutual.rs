//! Mutual TLS: both ends present a certificate, and each checks the
//! other's against the anchors it was given.
//!
//! Every connection between two of Xmip's own parts is mutual TLS through
//! this library (ADR-0063 clause 1); the first built on it is a node
//! calling Xmip Storage, the nodes declaring the Storage role (ADR-0063,
//! amendment 2026-10-01: *Xmip encrypts to Xmip Node with Role/Type
//! Storage*). The anchors are the ones a node's own provisioning gave it
//! (ADR-0034), never the operating system's trust store: a peer is one of
//! the cluster's own nodes, not anyone a public authority vouches for. A
//! server given the authority's revocation lists ([`Identity::revoking`])
//! refuses a client its authority revoked.

use std::sync::Arc;

use rustls::sign::CertifiedKey;

use crate::revocation::{self, Revocation};
use crate::signer::{Kept, Sign};
use crate::suite::Suites;
use crate::{Result, TlsError, configuration, configure, pem, provider};

/// What one end presents and what it trusts: its certificate chain and the
/// key that signs for it — read from PEM, or kept by its platform's keeper
/// and asked for each signature ([`Sign`]) — the anchors a peer's chain
/// must reach, and, for a server, the lists a client's is refused by.
#[derive(Clone)]
pub struct Identity {
    presented: Arc<CertifiedKey>,
    anchors: Arc<rustls::RootCertStore>,
    revocation: Option<Arc<Revocation>>,
    /// The suites a server of it accepts alone, where it is narrowed.
    suites: Option<Suites>,
}

/// Not the key it signs with.
impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("chain", &self.presented.cert.len())
            .field("anchors", &self.anchors.len())
            .field("revoking", &self.revocation.is_some())
            .field("suites", &self.suites)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// The identity a chain, its key and the anchors make, each PEM.
    ///
    /// # Errors
    ///
    /// Where a PEM holds no certificate or no key, the certificate and key
    /// do not pair, or an anchor is not a certificate a trust store takes.
    pub fn from_pem(certificate_pem: &[u8], key_pem: &[u8], anchors_pem: &[u8]) -> Result<Self> {
        let presented = pem::certified(certificate_pem, key_pem, &provider())?;
        Ok(Self {
            presented: Arc::new(presented),
            anchors: Arc::new(anchors(anchors_pem)?),
            revocation: None,
            suites: None,
        })
    }

    /// The identity a chain, PEM, makes with a key this library cannot
    /// read: `signer` signs every handshake, ECDSA on P-256 with SHA-256
    /// (ADR-0034, amendment 2026-10-15). Whether the chain's leaf is the
    /// keeper's key is the handshake's to find: a peer refuses a signature
    /// its certificate does not verify.
    ///
    /// # Errors
    ///
    /// Where the chain holds no certificate, or an anchor is not a
    /// certificate a trust store takes.
    pub fn from_signer(
        certificate_pem: &[u8],
        signer: Arc<dyn Sign>,
        anchors_pem: &[u8],
    ) -> Result<Self> {
        let chain = pem::chain(certificate_pem, "the certificate")?;
        Ok(Self {
            presented: Arc::new(CertifiedKey::new(chain, Arc::new(Kept(signer)))),
            anchors: Arc::new(anchors(anchors_pem)?),
            revocation: None,
            suites: None,
        })
    }

    /// A server of this identity refuses a client whose certificate a list
    /// `revocation` holds revokes, one no list held covers, and every client
    /// once a list is past its nextUpdate, unless it accepts that
    /// ([`Revocation::accepting_expired`]); the lists are read again as
    /// they change. Every mutual-TLS listener between Xmip's own parts is
    /// given its authority's.
    #[must_use]
    pub fn revoking(mut self, revocation: Arc<Revocation>) -> Self {
        self.revocation = Some(revocation);
        self
    }

    /// The server side: presents this identity, and refuses a client that
    /// presents no certificate or one that does not reach the anchors.
    ///
    /// # Errors
    ///
    /// Where the anchors are empty, or a revocation list does not read.
    pub fn server(&self) -> Result<rustls::ServerConfig> {
        self.served(false)
    }

    /// The server side a browser reaches (ADR-0009, amendment 2026-10-21):
    /// presents this identity and asks the client for a certificate,
    /// verifying one presented against the anchors and refusing one that
    /// does not reach them; a client that presents none is let through,
    /// and [`crate::Peer::of`] then answers `None` — no one, who only
    /// watches.
    ///
    /// # Errors
    ///
    /// Where the anchors are empty, or a revocation list does not read.
    pub fn server_asking(&self) -> Result<rustls::ServerConfig> {
        self.served(true)
    }

    /// A server presenting this identity, verifying a client's certificate
    /// against the anchors; `asking`, a client may present none.
    fn served(&self, asking: bool) -> Result<rustls::ServerConfig> {
        self.served_by(asking, provider())
    }

    /// The same, built from `provider`: the general one, or the proving
    /// one of `possession`. No session is resumed (`configuration`), so
    /// every handshake verifies the client's certificate as it stands.
    pub(crate) fn served_by(
        &self,
        asking: bool,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<rustls::ServerConfig> {
        let verifier =
            revocation::verifier(&self.anchors, &provider, asking, self.revocation.as_ref())?;
        configuration::server(
            provider,
            self.suites.as_ref(),
            verifier,
            Arc::clone(&self.presented),
        )
    }

    /// A server of this identity accepting `suites` alone, at the TLS
    /// versions they belong to: a protocol that names its own suites — an
    /// IBM MQ queue manager's channel, by its `CipherSpec` — refuses a client
    /// offering none of them in the handshake.
    #[must_use]
    pub fn offering(mut self, suites: Suites) -> Self {
        self.suites = Some(suites);
        self
    }

    /// The client side: checks the server against the anchors and presents
    /// this identity when asked, resuming no session, as [`configure`]
    /// resumes none.
    ///
    /// # Errors
    ///
    /// None today; a `Result` beside [`Identity::server`]'s.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "a Result beside Identity::server's, which callers across the estate hold"
    )]
    pub fn client(&self) -> Result<rustls::ClientConfig> {
        Ok(configuration::client(
            Arc::clone(&self.anchors),
            Some(Arc::clone(&self.presented)),
        ))
    }
}

/// A client that trusts only the certificates `anchors_pem` holds — a
/// cluster's own authority, an ACME server it runs — never the operating
/// system's trust store; it presents no certificate of its own.
///
/// # Errors
///
/// Where the PEM holds no certificate, or one a trust store does not take.
pub fn trusting(anchors_pem: &[u8]) -> Result<rustls::ClientConfig> {
    let roots = anchors(anchors_pem)?;
    if roots.is_empty() {
        return Err(TlsError::new("the trust anchors held no certificate"));
    }
    Ok(configure(roots))
}

/// The trust store the certificates `pem` holds make.
pub(crate) fn anchors(pem: &[u8]) -> Result<rustls::RootCertStore> {
    let mut anchors = rustls::RootCertStore::empty();
    for anchor in pem::certificates(pem, "the trust anchors")? {
        anchors
            .add(anchor)
            .map_err(|failure| TlsError::new(format!("a trust anchor: {failure}")))?;
    }
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;
    use crate::fixture::connected;
    use crate::{client_with, server};

    /// An authority, and a leaf it issued for `name`, as PEM.
    struct Issued {
        authority: String,
        certificate: String,
        key: String,
    }

    fn issued(authority: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>, name: &str) -> Issued {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("a key should read");
        let params = rcgen::CertificateParams::new(vec![name.to_string()])
            .expect("the parameters should read");
        let leaf = params
            .signed_by(&key, authority)
            .expect("it should be issued");
        Issued {
            authority: authority.pem(),
            certificate: leaf.pem(),
            key: key.serialize_pem(),
        }
    }

    fn authority() -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("the parameters should read");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("a key should read");
        rcgen::CertifiedIssuer::self_signed(params, key).expect("it should be signed")
    }

    fn identity(issued: &Issued) -> Identity {
        Identity::from_pem(
            issued.certificate.as_bytes(),
            issued.key.as_bytes(),
            issued.authority.as_bytes(),
        )
        .expect("an identity should be made")
    }

    /// A ping over a handshake between `near` and a server presenting
    /// `far`: whether it went through.
    fn ping(near: Arc<rustls::ClientConfig>, far: &Identity) -> bool {
        let config = Arc::new(
            far.server()
                .expect("the server's configuration should be made"),
        );
        let (calling, tcp) = connected();
        let caller = std::thread::spawn(move || {
            let mut stream =
                client_with("localhost", calling, near).expect("a client should begin");
            stream.write_all(b"ping").is_ok() && stream.flush().is_ok() && {
                let mut back = [0u8; 4];
                stream.read_exact(&mut back).is_ok()
            }
        });
        let mut guarded = server(tcp, config).expect("a server should begin");
        let mut received = [0u8; 4];
        if guarded.read_exact(&mut received).is_ok() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the caller judges whether the answer arrived"
            )]
            let _ = guarded.write_all(b"pong");
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the caller judges whether the answer arrived"
            )]
            let _ = guarded.flush();
        }
        drop(guarded);
        caller.join().expect("the caller should not panic")
    }

    #[test]
    fn two_nodes_of_one_authority_agree_and_a_stranger_or_no_certificate_is_refused() {
        let ours = authority();
        let near = issued(&ours, "localhost");
        let far = issued(&ours, "localhost");
        assert!(ping(
            Arc::new(identity(&near).client().expect("a client should begin")),
            &identity(&far)
        ));

        let theirs = authority();
        let stranger = issued(&theirs, "localhost");
        let foreign = Identity::from_pem(
            stranger.certificate.as_bytes(),
            stranger.key.as_bytes(),
            ours.pem().as_bytes(),
        )
        .expect("an identity should be made");
        assert!(!ping(
            Arc::new(foreign.client().expect("a client should begin")),
            &identity(&far)
        ));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ours.der().clone())
            .expect("the anchor should be added");
        assert!(!ping(Arc::new(configure(roots)), &identity(&far)));
    }

    /// A keeper: signs with a key this library is never handed, or refuses.
    struct Keeper(Option<Arc<dyn rustls::sign::SigningKey>>);

    impl Sign for Keeper {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            let key = self
                .0
                .as_ref()
                .ok_or_else(|| TlsError::new("the user said no"))?;
            let signer = key
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .expect("a P-256 key should be made");
            signer
                .sign(message)
                .map_err(|failure| TlsError::new(failure.to_string()))
        }
    }

    fn kept(issued: &Issued, keeper: Keeper) -> Identity {
        Identity::from_signer(
            issued.certificate.as_bytes(),
            Arc::new(keeper),
            issued.authority.as_bytes(),
        )
        .expect("an identity should be made")
    }

    #[test]
    fn a_key_its_keeper_holds_signs_the_handshake_and_a_keeper_that_refuses_is_refused() {
        let ours = authority();
        let near = issued(&ours, "localhost");
        let far = issued(&ours, "localhost");
        let der = pem::private_key(near.key.as_bytes()).expect("a key should read");
        let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&der)
            .expect("an ECDSA key should be made");

        let client = kept(&near, Keeper(Some(Arc::clone(&key)))).client();
        assert!(ping(
            Arc::new(client.expect("a client should begin")),
            &identity(&far)
        ));
        let refusing = kept(&near, Keeper(None))
            .client()
            .expect("a client should begin");
        assert!(!ping(Arc::new(refusing), &identity(&far)));

        // The other way about: a server whose key is kept answers too.
        let server = kept(&far, Keeper(Some(key)));
        assert!(!ping(
            Arc::new(identity(&near).client().expect("a client should begin")),
            &server
        ));
        let held = issued(&ours, "localhost");
        let der = pem::private_key(held.key.as_bytes()).expect("a key should read");
        let own = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&der)
            .expect("an ECDSA key should be made");
        let server = kept(&held, Keeper(Some(own)));
        assert!(ping(
            Arc::new(identity(&near).client().expect("a client should begin")),
            &server
        ));

        let refused = Identity::from_signer(b"", Arc::new(Keeper(None)), b"").err();
        assert!(
            refused
                .expect("it should be refused")
                .message
                .contains("no certificate")
        );
    }

    #[test]
    fn a_pem_with_no_certificate_or_no_key_is_refused_by_reason() {
        let ours = authority();
        let leaf = issued(&ours, "localhost");
        let refused = Identity::from_pem(b"", leaf.key.as_bytes(), leaf.authority.as_bytes());
        assert!(
            refused
                .expect_err("an identity missing a part should be refused")
                .message
                .contains("no certificate")
        );
        let refused = Identity::from_pem(leaf.certificate.as_bytes(), b"", b"");
        assert!(
            refused
                .expect_err("an identity missing a part should be refused")
                .message
                .contains("no private key")
        );
    }

    #[test]
    fn a_client_trusts_only_the_anchors_it_is_given_and_none_is_refused() {
        let ours = authority();
        assert!(trusting(ours.pem().as_bytes()).is_ok());
        let refused = trusting(b"").expect_err("it should be refused");
        assert!(refused.message.contains("no certificate"), "{refused}");
    }
}
