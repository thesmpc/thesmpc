//! TLS 1.3 with `X25519MLKEM768` only, and SHA-512 certificate pins in place of a certificate authority.
//! REQ-SEC-001 to 004, 016, 019, 024

use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{
        NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::CertifiedKey,
    version::TLS13,
};
use smpc_crypto::{Hash, sha512};
use std::{collections::HashMap, sync::Arc};
use zeroize::Zeroizing;

/// The largest number of fingerprints for one peer. Two permit a rotation without downtime.
pub const MAX_PINS: usize = 2;

#[must_use]
pub fn fingerprint(certificate: &[u8]) -> Hash {
    sha512(certificate)
}

/// The certificate and private key of one component.
pub struct TlsIdentity {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

impl TlsIdentity {
    /// Creates an Ed25519 key and a self-signed certificate. Peers trust only its fingerprint.
    pub fn generate(name: &str) -> Result<Self, String> {
        Self::generate_pem(name).map(|(identity, _)| identity)
    }

    /// Also returns the certificate and the private key as the text of a PEM file.
    pub fn generate_pem(name: &str) -> Result<(Self, Zeroizing<String>), String> {
        let wrong = |error: rcgen::Error| error.to_string();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(wrong)?;
        let mut params = rcgen::CertificateParams::new(vec![]).map_err(wrong)?;
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let certificate = params.self_signed(&key).map_err(wrong)?;
        let secret = Zeroizing::new(key.serialize_pem());
        let text = Zeroizing::new([certificate.pem().as_str(), secret.as_str()].concat());
        Ok((Self::from_der(certificate.der(), &Zeroizing::new(key.serialize_der()))?, text))
    }

    /// Refuses a private key that does not belong to the certificate. REQ-BKP-015
    fn new(certificate: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Result<Self, String> {
        CertifiedKey::from_der(vec![certificate.clone()], key.clone_key(), &aws_lc_rs::default_provider())
            .map_err(|error| format!("the certificate and its private key do not fit: {error}"))?;
        Ok(Self { certificate, key })
    }

    pub fn from_der(certificate: &[u8], key: &[u8]) -> Result<Self, String> {
        Self::new(CertificateDer::from(certificate.to_vec()), PrivateKeyDer::try_from(key.to_vec())?)
    }

    pub fn from_pem(certificate: &[u8], key: &[u8]) -> Result<Self, String> {
        let certificate = CertificateDer::from_pem_slice(certificate).map_err(|error| error.to_string())?;
        Self::new(certificate, PrivateKeyDer::from_pem_slice(key).map_err(|error| error.to_string())?)
    }

    #[must_use]
    pub fn fingerprint(&self) -> Hash {
        fingerprint(&self.certificate)
    }
}

/// The names of all accepted peers by certificate fingerprint.
#[derive(Clone, Debug, Default)]
pub struct Pins(HashMap<Hash, String>);

impl Pins {
    pub fn new(peers: impl IntoIterator<Item = (String, Vec<Hash>)>) -> Result<Self, String> {
        let mut pins = HashMap::new();
        for (name, list) in peers {
            if list.is_empty() || list.len() > MAX_PINS {
                return Err(format!("{name}: a peer has one or two certificate fingerprints"));
            }
            for pin in list {
                if pins.insert(pin, name.clone()).is_some() {
                    return Err(format!("{name}: this certificate fingerprint occurs twice"));
                }
            }
        }
        Ok(Self(pins))
    }

    #[must_use]
    pub fn name(&self, certificate: &[u8]) -> Option<&str> {
        self.0.get(&fingerprint(certificate)).map(String::as_str)
    }

    /// Returns the name of each peer, once for each of its certificates.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.values().map(String::as_str)
    }
}

/// Accepts a peer only by its pinned certificate, in both directions.
#[derive(Debug)]
struct PinVerifier {
    pins: Arc<Pins>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<(), Error> {
        let error = Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure);
        self.pins.name(certificate).map(drop).ok_or(error)
    }

    fn check_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signed, &self.provider.signature_verification_algorithms)
    }

    fn no_tls12() -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic))
    }
}

impl ClientCertVerifier for PinVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(certificate).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Self::no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(certificate).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Self::no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn verifier(pins: Arc<Pins>) -> Arc<PinVerifier> {
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    Arc::new(PinVerifier { pins, provider: Arc::new(provider) })
}

/// A server that accepts only pinned clients and never resumes a session.
pub fn server_config(identity: &TlsIdentity, pins: Arc<Pins>) -> Result<Arc<ServerConfig>, Error> {
    let verifier = verifier(pins);
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate.clone()], identity.key.clone_key())?;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
}

/// A client that accepts only one server, by one or two pinned fingerprints.
pub fn client_config(
    identity: &TlsIdentity,
    server: &str,
    pins: Vec<Hash>,
) -> Result<Arc<ClientConfig>, String> {
    let verifier = verifier(Arc::new(Pins::new([(server.to_owned(), pins)])?));
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.certificate.clone()], identity.key.clone_key())
        .map_err(|error| error.to_string())?;
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}
