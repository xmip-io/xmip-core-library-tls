//! The near side: a connection this node opens, or upgrades in place.
//!
//! **Loaded once.** The operating system's trust store is read the first
//! time a connection needs it, and a configuration over it is built once
//! for each list of protocols offered; every connection after the first
//! shares both. Until 2026-09-27 every connection read the store and built
//! a configuration of its own. No configuration resumes a session
//! (`configuration`): every connection checks the server's certificate in
//! a full handshake, but a data connection of one login
//! ([`crate::ClientSettings::login`]), which resumes its control
//! connection's.

use std::net::TcpStream;
use std::sync::{Arc, Mutex, PoisonError};

use crate::{Result, TlsError, configuration};

/// A client-side TLS connection, ready to read and write.
pub type Guarded = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// Wrap a connection in TLS for one host, against the operating system's
/// trust store.
///
/// The same call serves STARTTLS: a protocol that negotiates in the clear
/// first hands the same socket over once the peer has agreed, and everything
/// after it is guarded.
///
/// # Errors
///
/// Where the trust store is empty or unreadable, the host is not a name TLS
/// can use, or the handshake could not be started.
pub fn client(host: &str, tcp: TcpStream) -> Result<Guarded> {
    client_with(host, tcp, native(&[])?)
}

/// As [`client`], offering `protocols` by ALPN, in order of preference;
/// [`crate::alpn::agreed`] reads which the server selected.
///
/// # Errors
///
/// As [`client`].
pub fn client_offering(host: &str, tcp: TcpStream, protocols: &[&[u8]]) -> Result<Guarded> {
    client_with(host, tcp, native(protocols)?)
}

/// As [`client`], against a trust store the caller holds — a Party's own
/// certificate authority, or a test's. The caller keeps `config` for the
/// next connection, as [`client`] keeps its own, so it is built once.
///
/// # Errors
///
/// As [`client`], less the trust store.
pub fn client_with(
    host: &str,
    tcp: TcpStream,
    config: Arc<rustls::ClientConfig>,
) -> Result<Guarded> {
    #[expect(
        clippy::map_err_ignore,
        reason = "rustls's InvalidDnsNameError says only that the name is not one, which the \
                  refusal says"
    )]
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| TlsError::new(format!("a server name tls cannot use: {host}")))?;
    let connection = rustls::ClientConnection::new(config, name)
        .map_err(|failure| TlsError::new(format!("starting the tls session: {failure}")))?;

    Ok(rustls::StreamOwned::new(connection, tcp))
}

/// A client configuration over `roots`, with this node's key exchange,
/// presenting no certificate and resuming no session.
#[must_use]
pub fn configure(roots: impl Into<Arc<rustls::RootCertStore>>) -> rustls::ClientConfig {
    configuration::client(roots, None)
}

/// A client configuration for one login — a control connection and the
/// data connections opened beside it, as FTPS's (RFC 4217) — trusting
/// `trust` where it is given and the operating system's store where it is
/// not. The login's own connections resume its first session and no other
/// connection does (`configuration`). Built once per login, used for each
/// of its connections, and dropped with it ([`crate::ClientSettings::login`]).
///
/// # Errors
///
/// Without `trust`, where the operating system's trust store is empty or
/// unreadable.
pub(crate) fn login(
    trust: Option<&Arc<rustls::ClientConfig>>,
) -> Result<Arc<rustls::ClientConfig>> {
    let trusting = trusted(trust)?;
    Ok(Arc::new(configuration::login(&trusting)))
}

/// `trust` where the settings give a trust store — a Party's own
/// certificate authority, a directory's or an authorization server's — and
/// the operating system's, offering no protocol, where they give none: the
/// one choice every protocol with an optional trust store makes, made here
/// once ([`crate::ClientSettings`]).
///
/// # Errors
///
/// Without `trust`, where the operating system's trust store is empty or
/// unreadable.
pub(crate) fn trusted(
    trust: Option<&Arc<rustls::ClientConfig>>,
) -> Result<Arc<rustls::ClientConfig>> {
    match trust {
        Some(config) => Ok(Arc::clone(config)),
        None => native(&[]),
    }
}

/// What this process has built over the operating system's trust store:
/// the store, once read, and a configuration per list of protocols offered.
struct Native {
    roots: Option<Arc<rustls::RootCertStore>>,
    configs: Vec<(Vec<Vec<u8>>, Arc<rustls::ClientConfig>)>,
}

static NATIVE: Mutex<Native> = Mutex::new(Native {
    roots: None,
    configs: Vec::new(),
});

/// The configuration over the operating system's trust store offering
/// `protocols`: the one built before, or built now and kept. A store that
/// could not be read is read again next time rather than remembered empty.
fn native(protocols: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>> {
    let roots = native_anchors()?;
    let offered = |kept: &[Vec<u8>]| kept.iter().map(Vec::as_slice).eq(protocols.iter().copied());
    let mut native = NATIVE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, config)) = native.configs.iter().find(|(kept, _)| offered(kept)) {
        return Ok(Arc::clone(config));
    }
    let config = Arc::new(crate::alpn::offering(configure(roots), protocols));
    let kept = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    native.configs.push((kept, Arc::clone(&config)));
    drop(native);
    Ok(config)
}

/// The operating system's trust store, read once for the process and kept:
/// what a client narrowed to a protocol's own suites, or indicating a name
/// of its own, is built over ([`crate::ClientSettings::offering`]). It is
/// read with no lock held, so no connection waits on another's read; where
/// two first ones read it at once, the store kept first stands.
///
/// # Errors
///
/// Where the store is empty or unreadable.
pub(crate) fn native_anchors() -> Result<Arc<rustls::RootCertStore>> {
    let kept = NATIVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .roots
        .clone();
    if let Some(roots) = kept {
        return Ok(roots);
    }
    let read = Arc::new(native_roots()?);
    let mut native = NATIVE.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(Arc::clone(native.roots.get_or_insert(read)))
}

/// The operating system trust store, read.
///
/// The native store rather than a bundled root list, because the
/// organizations Xmip is aimed at run internal certificate authorities and
/// expect their own certificates to work without waiting for Xmip to ship a
/// new root bundle.
fn native_roots() -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();

    for certificate in rustls_native_certs::load_native_certs().certs {
        // One unparsable certificate is not a reason to refuse every other
        // certificate in the store.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "one unparsable certificate is skipped, as said above"
        )]
        let _ = roots.add(certificate);
    }

    if roots.is_empty() {
        return Err(TlsError::new(
            "the operating system trust store held no usable certificates",
        ));
    }

    Ok(roots)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;
    use crate::fixture::{connected, handshakes};
    use crate::server::{server, server_config};

    #[test]
    fn the_trust_store_is_read_once_and_a_configuration_built_once_per_offer() {
        let Ok(plain) = native(&[]) else {
            // A machine without a trust store has nothing to keep; the
            // refusal is the one the store's absence gives.
            let refused = native(&[]).expect_err("no store should be refused");
            assert!(refused.message.contains("trust store"), "{refused}");
            return;
        };
        let offering = native(&[b"h2", b"http/1.1"]).expect("the offer should be made");
        assert!(Arc::ptr_eq(
            &plain,
            &native(&[]).expect("it should succeed again")
        ));
        assert!(Arc::ptr_eq(
            &offering,
            &native(&[b"h2", b"http/1.1"]).expect("it should succeed again")
        ));
        assert!(!Arc::ptr_eq(&plain, &offering));
        let (configs, roots) = {
            let native = NATIVE.lock().unwrap_or_else(PoisonError::into_inner);
            (native.configs.len(), native.roots.iter().count())
        };
        assert!(configs >= 2);
        assert_eq!(roots, 1, "one store");
    }

    #[test]
    fn a_kept_configuration_resumes_nothing_from_a_server_that_offers_it() {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate should be there");
        let key = crate::pem::private_key(signed.signing_key.serialize_pem().as_bytes())
            .expect("a key should read");
        // A server of rustls's defaults: a session cache, and tickets sent.
        let resuming = rustls::ServerConfig::builder_with_provider(crate::provider())
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .expect("the versions should be set")
            .with_no_client_auth()
            .with_single_cert(vec![signed.cert.der().clone()], key)
            .expect("the server's configuration should be made");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(signed.cert.der().clone())
            .expect("it should be trusted");
        let kept = Arc::new(configure(roots));

        let full = Some(rustls::HandshakeKind::Full);
        assert_eq!(handshakes(&kept, &Arc::new(resuming), 2), [full, full]);
    }

    #[test]
    fn a_given_trust_store_is_trusted_and_without_one_the_systems_is() {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a certificate should be there");
        let served = Arc::new(
            server_config(
                signed.cert.pem().as_bytes(),
                signed.signing_key.serialize_pem().as_bytes(),
            )
            .expect("the server's configuration should be made"),
        );
        let (near, far): (Vec<_>, Vec<_>) = (0..2).map(|_| connected()).unzip();
        let far = std::thread::spawn(move || {
            for tcp in far {
                let mut guarded = server(tcp, Arc::clone(&served)).expect("a server should begin");
                if guarded
                    .write_all(b"x")
                    .and_then(|()| guarded.flush())
                    .is_ok()
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the read only waits for the client's close or reset"
                    )]
                    let _ = guarded.read(&mut [0u8; 1]);
                }
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(signed.cert.der().clone())
            .expect("it should be trusted");
        let given = Arc::new(configure(roots));
        let mut near = near.into_iter();
        let mut byte = [0u8; 1];

        // Checked for the name the settings give, not the address reached.
        let mut trusted = crate::ClientSettings::trusting(given)
            .named("localhost")
            .client("127.0.0.1", near.next().expect("one should be there"))
            .expect("a TLS client should begin");
        trusted
            .read_exact(&mut byte)
            .expect("the given store should trust the server");
        trusted.write_all(b"y").expect("it should be written");
        trusted.flush().expect("the flush should succeed");
        drop(trusted);
        // The operating system's store does not hold a self-signed
        // certificate made a moment ago: refused at the handshake, or before
        // it on a machine without a store.
        let refused = crate::ClientSettings::native()
            .client("localhost", near.next().expect("two should be there"))
            .map_or(true, |mut system| system.read_exact(&mut byte).is_err());
        far.join().expect("the far end should not panic");

        assert!(
            refused,
            "the system's store does not trust a self-signed server"
        );
    }
}
