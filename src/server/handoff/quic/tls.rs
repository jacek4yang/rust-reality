//! QUIC authentication is separate from the one-shot Handoff transfer.
//! Only the two roles of this configured Handoff pair are TLS peers.

use std::{io, sync::Arc};

use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use hkdf::Hkdf;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use sha2::Sha256;
use zeroize::Zeroizing;

const LINE: &str = "line.handoff.invalid";
pub(super) const LANDING: &str = "landing.handoff.invalid";
const ALPN: &[u8] = b"rr-handoff/1";

struct Identity {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn credentials_error(_: impl std::fmt::Debug) -> io::Error {
    io::Error::other("cannot configure Handoff QUIC credentials")
}

// The random pair PSK is already operator-provisioned on both ends. Give
// each role a different key and pin only the opposite identity. Never import
// OS roots or accept an arbitrary self-signed certificate.
fn identity(psk: &[u8; 32], role: &str) -> io::Result<Identity> {
    let mut seed = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"rust-reality/handoff/quic/identity/v1"), psk)
        .expand(role.as_bytes(), seed.as_mut_slice())
        .map_err(credentials_error)?;
    let pkcs8 = SigningKey::from_bytes(&seed)
        .to_pkcs8_der()
        .map_err(credentials_error)?;
    let key = PrivatePkcs8KeyDer::from(pkcs8.as_bytes());
    let pair =
        KeyPair::from_pkcs8_der_and_sign_algo(&key, &PKCS_ED25519).map_err(credentials_error)?;
    let mut cert = CertificateParams::new(vec![role.to_owned()]).map_err(credentials_error)?;
    cert.distinguished_name.push(DnType::CommonName, role);
    let cert = cert.self_signed(&pair).map_err(credentials_error)?;
    Ok(Identity {
        cert: cert.der().clone(),
        key: key.clone_key().into(),
    })
}

fn peer(psk: &[u8; 32], role: &str) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(identity(psk, role)?.cert)
        .map_err(credentials_error)?;
    Ok(roots)
}

pub(super) fn server(psk: &[u8; 32]) -> io::Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let clients =
        WebPkiClientVerifier::builder_with_provider(Arc::new(peer(psk, LINE)?), provider.clone())
            .build()
            .map_err(credentials_error)?;
    let own = identity(psk, LANDING)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(credentials_error)?
        .with_client_cert_verifier(clients)
        .with_single_cert(vec![own.cert], own.key)
        .map_err(credentials_error)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    let crypto = QuicServerConfig::try_from(tls).map_err(credentials_error)?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

pub(super) fn client(psk: &[u8; 32]) -> io::Result<quinn::ClientConfig> {
    let own = identity(psk, LINE)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(credentials_error)?
    .with_root_certificates(peer(psk, LANDING)?)
    .with_client_auth_cert(vec![own.cert], own.key)
    .map_err(credentials_error)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    let crypto = QuicClientConfig::try_from(tls).map_err(credentials_error)?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}
