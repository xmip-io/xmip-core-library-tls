//! What a client checks a server by — the trust store its certificate is
//! checked against, and the name it is checked for — and what the client
//! offers and presents: the suites it narrows its offer to, the name it
//! indicates where that is not the one checked, and the certificate it
//! presents when asked.
//!
//! The one type every client with an optional trust store holds — a
//! database's login, FTPS's control and data connections, DRDA, a
//! directory's bind, an authorization server's introspection, an ACME
//! server, a broker, a queue manager. Until 2026-11-13 the `MariaDB`
//! library, DB2 and FTP each declared it, and LDAP, OAuth 2.0 and ACME
//! kept its trust store alone. A client certificate was presented by
//! [`crate::Identity`] alone, trusting only the anchors it was handed,
//! until 2026-12-03 ([`ClientSettings::presenting`]).

use std::net::TcpStream;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;

use crate::suite::Suites;
use crate::{Guarded, Result, TlsError, client, configuration, pem, provider};

/// The trust a server's certificate is checked against, the name it must
/// carry, and what the client offers and presents.
#[derive(Clone, Debug, Default)]
pub struct ClientSettings {
    /// The name the certificate must carry; the host reached where `None`.
    name: Option<String>,
    /// The trust a caller holds — a Party's own authority, a directory's,
    /// a test's — or this built over anchors; the operating system's store
    /// where `None`.
    trust: Option<Arc<rustls::ClientConfig>>,
    /// The anchors the trust was built over, where it was built here: what
    /// a narrowed offer is built over again.
    anchors: Option<Arc<rustls::RootCertStore>>,
    /// The suites the offer is narrowed to; every suite spoken where `None`.
    suites: Option<Suites>,
    /// The name the client indicates (SNI) where it is not the one checked,
    /// and the check of the certificate for the name that is.
    indicated: Option<(String, Arc<WebPkiServerVerifier>)>,
}

impl ClientSettings {
    /// Checked against the operating system's trust store, for the host
    /// reached.
    #[must_use]
    pub const fn native() -> Self {
        Self {
            name: None,
            trust: None,
            anchors: None,
            suites: None,
            indicated: None,
        }
    }

    /// Checked against the trust `config` holds.
    #[must_use]
    pub fn trusting(config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            trust: Some(config),
            ..Self::native()
        }
    }

    /// Checked against the certificates `anchors_pem` holds alone — a
    /// Party's own authority, a queue manager's, a test's — never the
    /// operating system's store.
    ///
    /// # Errors
    ///
    /// Where the PEM holds no certificate, or one a trust store does not
    /// take.
    pub fn anchored(anchors_pem: &[u8]) -> Result<Self> {
        let anchors = Arc::new(crate::mutual::anchors(anchors_pem)?);
        if anchors.is_empty() {
            return Err(TlsError::new("the trust anchors held no certificate"));
        }
        Ok(Self {
            trust: Some(Arc::new(crate::configure(Arc::clone(&anchors)))),
            anchors: Some(anchors),
            ..Self::native()
        })
    }

    /// Checked for `name` rather than the host reached.
    #[must_use]
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// The name the certificate must carry, where one is given.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The trust store given, where one is.
    #[must_use]
    pub const fn trust(&self) -> Option<&Arc<rustls::ClientConfig>> {
        self.trust.as_ref()
    }

    /// These settings offering `suites` alone, at the TLS versions they
    /// belong to: what a protocol naming its own suites — IBM MQ's
    /// `CipherSpec` — connects with. Built once, over the anchors these
    /// settings trust; a certificate is presented after
    /// ([`ClientSettings::presenting`]).
    ///
    /// # Errors
    ///
    /// Where they trust a configuration built elsewhere, whose anchors are
    /// not known here, or the operating system's store is empty or
    /// unreadable.
    pub fn offering(&self, suites: &Suites) -> Result<Self> {
        let mut narrowed = self.clone();
        narrowed.suites = Some(suites.clone());
        narrowed.rebuilt()
    }

    /// These settings indicating `indicated` in the handshake (SNI, RFC
    /// 6066 section 3) while the server's certificate is still checked for
    /// the name given or the host reached: what a protocol that tells the
    /// server which certificate to present by a name of its own — IBM MQ's
    /// channel — connects with.
    ///
    /// # Errors
    ///
    /// As [`ClientSettings::offering`].
    pub fn indicating(&self, indicated: &str) -> Result<Self> {
        let mut built = if self.anchors.is_some() {
            self.clone()
        } else {
            self.clone().rebuilt()?
        };
        let verifier = configuration::verifier(built.anchors()?, built.suites.as_ref())?;
        built.indicated = Some((indicated.to_string(), verifier));
        Ok(built)
    }

    /// These settings presenting the certificate chain, leaf first, and its
    /// private key that `certificate_pem` holds — a `certificate` secret's
    /// one PEM text — when the server asks for one: the same name and
    /// trust, the operating system's store where none was given, resuming
    /// no session. Built at each connection, as its secret is read.
    ///
    /// # Errors
    ///
    /// Where the PEM holds no certificate or no key, the two do not pair,
    /// or, with no trust given, the operating system's store is empty or
    /// unreadable.
    pub fn presenting(&self, certificate_pem: &[u8]) -> Result<Self> {
        let presented = pem::certified(certificate_pem, certificate_pem, &provider())?;
        let trust = client::trusted(self.trust.as_ref())?;
        Ok(Self {
            trust: Some(Arc::new(configuration::presenting(
                &trust,
                Arc::new(presented),
            ))),
            ..self.clone()
        })
    }

    /// `tcp`, a connection to `host`, wrapped in TLS and its handshake
    /// begun: checked for these settings' name where they give one and for
    /// `host` where they do not, against their trust store where they give
    /// one and the operating system's where they do not, indicating the
    /// name they indicate where they give one. The same call serves
    /// STARTTLS, on a socket that spoke in the clear first.
    ///
    /// # Errors
    ///
    /// Where the operating system's trust store is empty or unreadable, the
    /// name is not one TLS can use, or the handshake could not be started.
    pub fn client(&self, host: &str, tcp: TcpStream) -> Result<Guarded> {
        let name = self.name.as_deref().unwrap_or(host);
        let trust = client::trusted(self.trust.as_ref())?;
        match &self.indicated {
            Some((indicated, verifier)) => {
                let checking = configuration::checking(&trust, verifier, name)?;
                client::client_with(indicated, tcp, Arc::new(checking))
            }
            None => client::client_with(name, tcp, trust),
        }
    }

    /// These settings for one login — a control connection and the data
    /// connections opened beside it, as FTPS's (RFC 4217): the same name
    /// and trust, over a client configuration of the login's own, so its
    /// connections resume its first session and no other connection does.
    /// Built as the login starts and dropped with it.
    ///
    /// # Errors
    ///
    /// With no trust store given, where the operating system's is empty or
    /// unreadable.
    pub fn login(&self) -> Result<Self> {
        Ok(Self {
            trust: Some(client::login(self.trust.as_ref())?),
            ..self.clone()
        })
    }

    /// The anchors these settings trust: the ones given, or the operating
    /// system's store where none was.
    fn anchors(&self) -> Result<Arc<rustls::RootCertStore>> {
        match (&self.anchors, &self.trust) {
            (Some(anchors), _) => Ok(Arc::clone(anchors)),
            (None, None) => client::native_anchors(),
            (None, Some(_)) => Err(TlsError::new(
                "a client trusting a configuration built elsewhere offers what it was built \
                 with: give it its anchors (ClientSettings::anchored)",
            )),
        }
    }

    /// These settings with their trust built here, over their anchors, for
    /// the suites they offer.
    fn rebuilt(mut self) -> Result<Self> {
        let anchors = self.anchors()?;
        let built = configuration::narrowed(Arc::clone(&anchors), self.suites.as_ref())?;
        self.trust = Some(Arc::new(built));
        self.anchors = Some(anchors);
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::signed;

    #[test]
    fn a_login_keeps_the_name_and_trusts_through_a_configuration_of_its_own() {
        let mut roots = rustls::RootCertStore::empty();
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate should be there");
        roots
            .add(signed.cert.der().clone())
            .expect("it should be trusted");
        let shared = Arc::new(crate::configure(roots));
        let settings = ClientSettings::trusting(Arc::clone(&shared)).named("localhost");
        let first = settings.login().expect("a login should succeed");
        let second = settings.login().expect("a login should succeed");
        let held = |one: &ClientSettings| Arc::clone(one.trust().expect("the trust should be set"));

        assert!(!Arc::ptr_eq(&held(&first), &shared), "not the shared one");
        assert!(!Arc::ptr_eq(&held(&first), &held(&second)), "one a login");
        assert_eq!(first.name(), Some("localhost"));
        assert_eq!(ClientSettings::native().name(), None);
        assert!(ClientSettings::native().trust().is_none());
    }

    #[test]
    fn a_configuration_built_elsewhere_is_narrowed_only_from_its_anchors() {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate should be there");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(signed.cert.der().clone())
            .expect("it should be trusted");
        let foreign = ClientSettings::trusting(Arc::new(crate::configure(roots)));
        let suites = Suites::named(&["TLS_AES_128_GCM_SHA256"]).expect("it should be spoken");
        let refused = foreign
            .offering(&suites)
            .expect_err("no anchors should be refused");
        assert!(refused.message.contains("give it its anchors"), "{refused}");
        let anchored =
            ClientSettings::anchored(signed.cert.pem().as_bytes()).expect("it should be anchored");
        assert!(anchored.offering(&suites).is_ok());
        assert!(anchored.indicating("to2e-qmgr1.chl.mq.ibm.com").is_ok());
        assert!(ClientSettings::anchored(b"").is_err(), "no anchor");
    }

    #[test]
    fn a_certificate_secret_is_presented_to_a_server_that_asks_and_none_is_refused() {
        let (anchor, server_secret) = signed("localhost");
        let (client, client_secret) = signed("xmip");
        let (_, stranger_secret) = signed("xmip");
        let identity = crate::Identity::from_pem(
            server_secret.as_bytes(),
            server_secret.as_bytes(),
            client.as_bytes(),
        )
        .expect("the server's identity should be made");
        let served = Arc::new(identity.server().expect("mutual TLS should be set"));
        let trusting = ClientSettings::anchored(anchor.as_bytes())
            .expect("it should be anchored")
            .named("localhost");
        let answered = |settings: ClientSettings| {
            let (near, far) = crate::fixture::connected();
            let client = std::thread::spawn(move || {
                let mut guarded = settings.client("127.0.0.1", near).expect("it should begin");
                crate::alpn::agreed(&mut guarded).map(|_| ())
            });
            let reads = net::reads::Reads::of(&far).expect("its reads");
            let mut guarded = crate::server(far, Arc::clone(&served)).expect("a session");
            let within = std::time::Duration::from_secs(30);
            let answered = crate::bounded::handshaken(&mut guarded, within, &reads);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the client's own outcome is not what this test asks"
            )]
            let _ = client.join().expect("the client should not panic");
            answered.map(|()| crate::Peer::of(&guarded.conn).expect("the read should succeed"))
        };

        let presented = trusting
            .presenting(client_secret.as_bytes())
            .expect("it should present");
        let peer = answered(presented)
            .expect("it should be admitted")
            .expect("a peer should be there");
        assert_eq!(
            peer.fingerprint,
            crate::peer::fingerprint(&pem_der(&client))
        );
        assert!(matches!(
            answered(trusting.clone()),
            Err(crate::peer::Unanswered::Refused(_))
        ));
        let stranger = trusting
            .presenting(stranger_secret.as_bytes())
            .expect("it should present");
        assert!(matches!(
            answered(stranger),
            Err(crate::peer::Unanswered::Refused(_))
        ));
        let refused = trusting
            .presenting(client.as_bytes())
            .expect_err("no key should be refused");
        assert!(refused.message.contains("no private key"), "{refused}");
    }

    /// The DER of the one certificate `pem` holds.
    fn pem_der(pem: &str) -> Vec<u8> {
        pem::chain(pem.as_bytes(), "a certificate").expect("one should be there")[0].to_vec()
    }

    /// What a server of `localhost` accepting `accepted` alone heard of a
    /// client offering `offered` alone, checking for `name` and indicating
    /// `indicated`: the name indicated and the suite agreed; or why the
    /// handshake failed on the client's side.
    #[expect(
        clippy::unwrap_in_result,
        reason = "a test's own setting up fails the test; the Result is the client's handshake"
    )]
    fn narrowed(
        accepted: &[&str],
        offered: &[&str],
        indicated: &str,
        name: &str,
    ) -> core::result::Result<(Option<String>, &'static str), TlsError> {
        let (anchor, server_secret) = signed("localhost");
        let identity = crate::Identity::from_pem(
            server_secret.as_bytes(),
            server_secret.as_bytes(),
            anchor.as_bytes(),
        )
        .expect("the server's identity should be made")
        .offering(Suites::named(accepted).expect("it should be spoken"));
        let served = Arc::new(identity.server_asking().expect("the asking should succeed"));
        let settings = ClientSettings::anchored(anchor.as_bytes())
            .and_then(|anchored| anchored.named(name).indicating(indicated))
            .and_then(|indicating| indicating.offering(&Suites::named(offered)?))
            .expect("it should be narrowed");
        let (near, far) = crate::fixture::connected();
        let answering = std::thread::spawn(move || {
            let mut guarded = crate::server(far, served).expect("it should begin");
            let agreed = crate::suite::agreed(&mut guarded).ok();
            (crate::peer::indicated(&guarded.conn), agreed)
        });
        let mut guarded = settings.client("127.0.0.1", near)?;
        let agreed = crate::suite::agreed(&mut guarded);
        drop(guarded);
        let (heard, _) = answering.join().expect("the server should not panic");
        agreed.map(|suite| (heard, suite))
    }

    #[test]
    fn a_narrowed_client_indicates_its_own_name_and_agrees_only_what_it_offers() {
        let channel = "to2e-qmgr1.chl.mq.ibm.com";
        let aes = "TLS_AES_128_GCM_SHA256";
        let agreed = narrowed(&[aes], &[aes], channel, "localhost").expect("it should be agreed");
        assert_eq!(agreed, (Some(channel.to_string()), aes));
        let refused = narrowed(&[aes], &["TLS_AES_256_GCM_SHA384"], channel, "localhost")
            .expect_err("no suite in common should be refused");
        assert!(refused.message.contains("tls handshake"), "{refused}");
        let elsewhere = narrowed(&[aes], &[aes], channel, "elsewhere")
            .expect_err("the name should be checked as its own, not the one indicated");
        assert!(elsewhere.message.contains("certificate"), "{elsewhere}");
    }
}
