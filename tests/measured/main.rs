//! The module's timing program (`doc/governance/rust-style.md` section
//! 5c): Xmip's TLS held to a time. A plain `cargo test` leaves it out; the
//! landing runs it after every other test of the module, alone, one test at
//! a time (`cargo test --test measured --all-features -- --test-threads=1`),
//! so what is measured is Xmip's work and not its neighbors':
//!
//! - a side of a split connection writes at once while the other side
//!   waits reading on the same connection.
//! - proving a browser's key adds under a millisecond to its handshake,
//!   and the node's check of the transcript takes under one
//!   (`possession`).
//! - a full handshake, as every configuration of the library makes, costs
//!   under a millisecond more than one resumed by rustls's defaults
//!   (`resumption`).

// The helpers beside the tests are test code, under the test allowances.
#[cfg(test)]
mod possession;
#[cfg(test)]
mod resumption;

use std::io::{Read, Write};
use std::time::Duration;

use xcore::fastest::FIVE;
use xcore::latency::at_once;
use xmip_core_library_tls::fixture::pair;

use issued::Issued;

/// What one test authority issued, written once for the two timings that
/// need one.
#[cfg(test)]
mod issued {
    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use xmip_core_library_tls::Identity;

    /// What one test authority issued, PEM: its own certificate, and a
    /// server's for `localhost` and a client's, each a certificate and its
    /// key.
    pub(crate) struct Issued {
        pub(crate) authority: String,
        pub(crate) server: (String, String),
        pub(crate) client: (String, String),
    }

    impl Issued {
        pub(crate) fn new() -> Self {
            let authority_key = KeyPair::generate().expect("a key should read");
            let mut params =
                CertificateParams::new(Vec::<String>::new()).expect("the parameters should read");
            params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let authority = CertifiedIssuer::self_signed(params, authority_key)
                .expect("an authority should be issued");
            let issue = |purpose: ExtendedKeyUsagePurpose, name: &str| {
                let key = KeyPair::generate().expect("a key should read");
                let mut params = CertificateParams::new(vec![name.to_string()])
                    .expect("the parameters should read");
                params.extended_key_usages = vec![purpose];
                let issued = params
                    .signed_by(&key, &authority)
                    .expect("it should be issued");
                (issued.pem(), key.serialize_pem())
            };
            Self {
                server: issue(ExtendedKeyUsagePurpose::ServerAuth, "localhost"),
                client: issue(ExtendedKeyUsagePurpose::ClientAuth, "alice"),
                authority: authority.pem(),
            }
        }

        /// The identity of `(certificate, key)`, trusting the authority.
        pub(crate) fn identity(&self, (certificate, key): &(String, String)) -> Identity {
            Identity::from_pem(
                certificate.as_bytes(),
                key.as_bytes(),
                self.authority.as_bytes(),
            )
            .expect("an identity should be made")
        }
    }
}

#[test]
fn a_write_is_not_held_up_by_a_read_waiting_on_the_same_connection() {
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
    // Meanwhile it writes, and is not held up by its own waiting read: a
    // write the read holds up is held up in every one of five, a write a
    // busy machine preempted in some only (`xcore::latency::at_once`). It
    // waits on no wake, so no plain wake is measured beside it.
    let ((), fastest, _) = at_once("a write while a read waits", || {
        near_writing
            .write_all(b"wants")
            .expect("it should be written");
        near_writing.flush().expect("the flush should succeed");
    });
    assert!(
        fastest < Duration::from_millis(100),
        "{fastest:?}, the fastest of five"
    );

    let mut asked = [0u8; 5 * FIVE];
    far_reading
        .read_exact(&mut asked)
        .expect("it should be asked");
    far_writing
        .write_all(b"event")
        .expect("it should be answered");
    assert_eq!(
        &waiting.join().expect("the near reader should be there"),
        b"event"
    );
}
