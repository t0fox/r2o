#![allow(deprecated)] // rustls 0.23.49: R2O сознательно использует ring без пост-квантовых алгоритмов
use super::Account;
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::io;
use std::sync::Arc;

pub(super) fn client_config(account: &Account, alpn: &[u8]) -> io::Result<ClientConfig> {
    let provider = rustls::crypto::ring::default_provider();
    let verifier = PinnedPeer {
        spki: account.peer_spki.clone(),
        algorithms: provider.signature_verification_algorithms,
    };
    let key_pair = rcgen::KeyPair::from_der_and_sign_algo(
        &account.private_pkcs8,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .map_err(io::Error::other)?;
    let now = time::OffsetDateTime::now_utc();
    let mut params = rcgen::CertificateParams::new(Vec::new());
    params.not_before = now - time::Duration::minutes(10);
    params.not_after = now + time::Duration::days(1);
    params.key_pair = Some(key_pair);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = rcgen::Certificate::from_params(params).map_err(io::Error::other)?;
    let cert = CertificateDer::from(certificate.serialize_der().map_err(io::Error::other)?);
    let key = PrivatePkcs8KeyDer::from(account.private_pkcs8.to_vec()).into();
    let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![cert], key)
        .map_err(io::Error::other)?;
    tls.alpn_protocols.push(alpn.to_vec());
    tls.resumption = Resumption::disabled();
    Ok(tls)
}

#[derive(Debug)]
struct PinnedPeer {
    spki: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Сертификат MASQUE удостоверяется ключом из регистрации, а не именем узла.
        let certificate = rustls::server::ParsedCertificate::try_from(end_entity)?;
        if certificate.subject_public_key_info().as_ref() == self.spki {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}
