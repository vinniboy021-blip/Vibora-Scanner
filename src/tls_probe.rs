// Handshake TLS e leitura do certificado. A cadeia NÃO é validada de propósito: o objetivo
// é auditar o certificado (inclusive inválido), e nenhum dado sensível é enviado.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{ASN1Time, X509Certificate};

use crate::fingerprints::Finding;
use crate::probes::sanitize;

/// Dados do certificado e da sessão TLS. Textos vêm do alvo, por isso são sanitizados.
#[derive(Debug, Clone, Serialize)]
pub struct TlsInfo {
    pub protocol: String,
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    pub san: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
}

impl TlsInfo {
    /// Problemas de certificado observados.
    pub fn findings(&self) -> Vec<Finding> {
        let mut list = Vec::new();
        if self.expired {
            list.push(Finding::observed("Média", "Certificado TLS expirado."));
        }
        if self.self_signed {
            list.push(Finding::observed("Baixa", "Certificado TLS autoassinado."));
        }
        list
    }
}

/// Verificador que aceita qualquer certificado.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Configuração TLS, criada uma vez e reutilizada por todas as conexões.
fn client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            // O aviso de depreciação trata de criptografia pós-quântica, irrelevante para
            // auditar certificados; o ring dispensa cmake/compilador C extra.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("versões TLS padrão são válidas")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

/// Faz o handshake e devolve o túnel (para continuar conversando) e os dados do certificado.
/// `host` é enviado como SNI quando for um nome de domínio.
pub async fn handshake(
    stream: TcpStream,
    host: &str,
    wait: Duration,
) -> Result<(TlsStream<TcpStream>, TlsInfo), String> {
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let tls = timeout(
        wait,
        TlsConnector::from(client_config()).connect(name, stream),
    )
    .await
    .map_err(|_| "tempo esgotado no handshake".to_string())?
    .map_err(|e| sanitize(&e.to_string()))?;

    let session = tls.get_ref().1;
    let protocol = session
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_default();
    let leaf = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("servidor não apresentou certificado")?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| e.to_string())?;
    let info = describe(&cert, protocol);
    Ok((tls, info))
}

/// Extrai do certificado os campos exibidos no relatório.
fn describe(cert: &X509Certificate<'_>, protocol: String) -> TlsInfo {
    let common_name = |name: &x509_parser::x509::X509Name<'_>| {
        name.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(sanitize)
    };
    let san = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .map(|n| sanitize(&n.to_string()))
                .collect()
        })
        .unwrap_or_default();
    TlsInfo {
        protocol,
        subject_cn: common_name(cert.subject()),
        issuer_cn: common_name(cert.issuer()),
        san,
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
        expired: cert.validity().not_after < ASN1Time::now(),
        self_signed: cert.subject() == cert.issuer(),
    }
}

/// Portas em que o serviço normalmente já começa em TLS.
pub fn is_tls_port(port: u16) -> bool {
    matches!(port, 443 | 465 | 636 | 989 | 990 | 993 | 995 | 3269 | 8443)
}
