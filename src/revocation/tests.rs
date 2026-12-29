//! Revocation attacked over loopback: a revoked client refused and its
//! neighbor let through, an expired list refusing every client unless
//! accepted, a list written anew read at the next handshake, a client
//! revoked after its first handshake refused at its next rather than let
//! resume, and a list gone refusing rather than letting anyone through.

use std::assert_matches;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
    SerialNumber, date_time_ymd,
};

use file::temporary::Folder;

use super::Revocation;
use crate::fixture::connected;
use crate::peer::Unanswered;
use crate::{Identity, client_with};

type Authority = CertifiedIssuer<'static, KeyPair>;

fn authority() -> Authority {
    let mut params =
        CertificateParams::new(Vec::<String>::new()).expect("the parameters should read");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().expect("a key should read"))
        .expect("it should be signed")
}

/// A leaf of `authority`, serial `serial`, for `purpose`: its PEM and key.
fn leaf(authority: &Authority, serial: u64, purpose: ExtendedKeyUsagePurpose) -> (String, String) {
    let key = KeyPair::generate().expect("a key should read");
    let mut params =
        CertificateParams::new(vec!["localhost".to_string()]).expect("the parameters should read");
    params.serial_number = Some(SerialNumber::from(serial));
    params.extended_key_usages = vec![purpose];
    let issued = params
        .signed_by(&key, authority)
        .expect("it should be issued");
    (issued.pem(), key.serialize_pem())
}

/// A list `authority` signs revoking `serials`, valid from `from` to
/// `until` (years), PEM.
fn list(authority: &Authority, serials: &[u64], from: i32, until: i32) -> String {
    let revoked_certs = serials
        .iter()
        .map(|serial| RevokedCertParams {
            serial_number: SerialNumber::from(*serial),
            revocation_time: date_time_ymd(from, 1, 1),
            reason_code: None,
            invalidity_date: None,
        })
        .collect();
    let params = CertificateRevocationListParams {
        this_update: date_time_ymd(from, 1, 1),
        next_update: date_time_ymd(until, 1, 1),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    params
        .signed_by(&**authority)
        .expect("a list should read")
        .pem()
        .expect("the PEM should read")
}

/// A server of `authority` refusing by `revocation`.
fn server(
    authority: &Authority,
    revocation: impl Into<Arc<Revocation>>,
) -> Arc<rustls::ServerConfig> {
    let (certificate, key) = leaf(authority, 1, ExtendedKeyUsagePurpose::ServerAuth);
    let identity = Identity::from_pem(
        certificate.as_bytes(),
        key.as_bytes(),
        authority.pem().as_bytes(),
    )
    .expect("an identity should be made")
    .revoking(revocation.into());
    Arc::new(identity.server().expect("a server should begin"))
}

/// A client of `authority`, serial `serial`: its configuration, kept for
/// every connection it makes, as a node keeps its own.
fn client(authority: &Authority, serial: u64) -> Arc<rustls::ClientConfig> {
    let (certificate, key) = leaf(authority, serial, ExtendedKeyUsagePurpose::ClientAuth);
    let client = Identity::from_pem(
        certificate.as_bytes(),
        key.as_bytes(),
        authority.pem().as_bytes(),
    )
    .expect("an identity should be made")
    .client()
    .expect("a client should begin");
    Arc::new(client)
}

/// The handshake a client of `authority`, serial `serial`, makes with
/// `server`: answered, or why not.
fn answer(
    authority: &Authority,
    serial: u64,
    server: &Arc<rustls::ServerConfig>,
) -> Result<(), Unanswered> {
    answer_by(&client(authority, serial), server).map(|_| ())
}

/// The handshake `client` makes with `server`: answered, saying how —
/// full or resumed — or why not.
#[expect(
    clippy::unwrap_in_result,
    reason = "a test's own setting up fails the test; the Result is the server's answer"
)]
fn answer_by(
    client: &Arc<rustls::ClientConfig>,
    server: &Arc<rustls::ServerConfig>,
) -> Result<Option<rustls::HandshakeKind>, Unanswered> {
    let client = Arc::clone(client);
    let (near, far) = connected();
    near.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout should be set");
    far.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout should be set");
    let calling = std::thread::spawn(move || {
        let mut stream = client_with("localhost", near, client).expect("a client should begin");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the far end judges what arrived; this end waits for its close"
        )]
        let _ = stream.write_all(b"order");
        // Ended as TLS ends a stream and read to the server's close, as
        // `peer`'s tests do: Windows loses what a reset socket left unread.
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
    let mut guarded = crate::server(far, Arc::clone(server)).expect("a session");
    let reads = net::reads::Reads::of(&guarded.sock).expect("its reads");
    let within = Duration::from_secs(30);
    let shaken = crate::bounded::handshaken(&mut guarded, within, &reads);
    let answered = shaken.map(|()| {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the handshake's kind is what is asked, not what was read"
        )]
        let _ = std::io::copy(&mut guarded, &mut std::io::sink());
        guarded.conn.handshake_kind()
    });
    // A client refused waits for the close, which both handles hold.
    drop((guarded, reads));
    calling.join().expect("the client should not panic");
    answered
}

/// rustls resumes a session without calling the client verifier: it copies
/// the chain the session stored. A client admitted once would go on being
/// admitted after its authority revoked it, for as long as it resumed; no
/// session is resumed, so every handshake checks the lists as they stand.
#[test]
fn a_client_admitted_once_is_checked_again_at_its_next_handshake_and_refused_once_revoked() {
    let ours = authority();
    let held = Arc::new(
        Revocation::from_lists(list(&ours, &[], 2000, 2100).as_bytes())
            .expect("the lists should read"),
    );
    let server = server(&ours, Arc::clone(&held));
    let kept = client(&ours, 11);
    let first = answer_by(&kept, &server).expect("it should not be revoked yet");
    assert_eq!(first, Some(rustls::HandshakeKind::Full));

    held.replace(list(&ours, &[11], 2000, 2100).as_bytes())
        .expect("the list revoking it since should read");
    let again = answer_by(&kept, &server);
    assert_matches!(
        again,
        Err(Unanswered::Refused(_)),
        "a revoked client was let in again: {again:?}"
    );
    let again = format!("{again:?}");
    assert!(
        again.contains("Revoked"),
        "refused, but not as revoked: {again}"
    );
}

#[test]
fn a_revoked_client_is_refused_and_its_neighbor_is_not() {
    let ours = authority();
    let held = Revocation::from_lists(list(&ours, &[7], 2000, 2100).as_bytes())
        .expect("the lists should read");
    let server = server(&ours, held);
    let refused = answer(&ours, 7, &server).expect_err("a revoked certificate should be refused");
    assert_matches!(refused, Unanswered::Refused(_), "{refused:?}");
    answer(&ours, 8, &server).expect("it should not be revoked");
}

#[test]
fn an_expired_list_refuses_every_client_unless_configuration_accepts_it() {
    let ours = authority();
    let expired = list(&ours, &[], 2000, 2001);
    let server_refusing = server(
        &ours,
        Revocation::from_lists(expired.as_bytes()).expect("the lists should read"),
    );
    let refused =
        answer(&ours, 8, &server_refusing).expect_err("an expired list should be refused");
    assert_matches!(refused, Unanswered::Refused(_), "{refused:?}");
    let refused = format!("{refused:?}");
    assert!(refused.contains("xpired"), "{refused}");

    let accepting = Revocation::from_lists(expired.as_bytes())
        .expect("the lists should read")
        .accepting_expired();
    answer(&ours, 8, &server(&ours, accepting)).expect("it should be accepted, as configured");
}

#[test]
fn a_list_written_anew_is_read_at_the_next_handshake_and_one_gone_refuses() {
    let folder = Folder::new("tls-revocation-anew");
    let crl = folder.join("authority.crl");
    let ours = authority();
    std::fs::write(&crl, list(&ours, &[], 2000, 2100)).expect("it should be written");
    let server = server(
        &ours,
        Revocation::from_file(&crl).expect("the lists should read"),
    );
    answer(&ours, 9, &server).expect("it should not be revoked yet");

    std::fs::write(&crl, list(&ours, &[9], 2000, 2100)).expect("it should be written anew");
    let refused =
        answer(&ours, 9, &server).expect_err("a certificate revoked since should be refused");
    assert_matches!(refused, Unanswered::Refused(_), "{refused:?}");

    std::fs::remove_file(&crl).expect("it should be removed");
    answer(&ours, 10, &server).expect_err("no list should admit no one");
}

#[test]
fn bytes_that_hold_no_list_are_refused_by_reason() {
    let refused = Revocation::from_lists(b"").expect_err("nothing should be refused");
    assert!(refused.message.contains("no list"), "{refused}");
    let refused =
        Revocation::from_lists(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
            .expect_err("no list block should be refused");
    assert!(refused.message.contains("no X509 CRL"), "{refused}");
    let folder = Folder::new("tls-revocation-gone");
    assert!(Revocation::from_file(folder.join("never-written.crl")).is_err());
}
