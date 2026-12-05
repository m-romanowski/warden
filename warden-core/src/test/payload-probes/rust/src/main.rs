use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_platform_verifier::Verifier;

fn get(label: &str, config: ClientConfig, port: u16) {
    let result = (|| -> Result<String, Box<dyn std::error::Error>> {
        let connection = ClientConnection::new(Arc::new(config), ServerName::try_from("::1")?.to_owned())?;
        let socket = TcpStream::connect(("::1", port))?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut stream = StreamOwned::new(connection, socket);
        stream.write_all(b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut response = Vec::new();
        match stream.read_to_end(&mut response) {
            Ok(_) => {}
            Err(error) if !response.is_empty() && error.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(error) => return Err(Box::new(error)),
        }
        let text = String::from_utf8_lossy(&response).to_string();
        let status = text.lines().next().unwrap_or("").to_string();
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        Ok(format!("{status} {body}"))
    })();
    match result {
        Ok(line) => println!("{label}={line}"),
        Err(error) => println!("{label}=error {error}"),
    }
}

fn with_verifier(provider: &Arc<CryptoProvider>, verifier: Arc<dyn ServerCertVerifier>) -> ClientConfig {
    ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
}

fn main() {
    let port: u16 = std::env::var("PROBE_PORT").unwrap().parse().unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ca: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter("ca.pem")
        .unwrap()
        .map(|cert| cert.unwrap())
        .collect();

    let mut roots = RootCertStore::empty();
    for cert in &ca {
        roots.add(cert.clone()).unwrap();
    }
    let webpki = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    get("webpki-pinned", webpki, port);

    match Verifier::new_with_extra_roots(ca.clone(), provider.clone()) {
        Ok(verifier) => get("platform-pinned", with_verifier(&provider, Arc::new(verifier)), port),
        Err(error) => println!("platform-pinned=error {error}"),
    }
    match Verifier::new(provider.clone()) {
        Ok(verifier) => get("platform-system", with_verifier(&provider, Arc::new(verifier)), port),
        Err(error) => println!("platform-system=error {error}"),
    }

    let native = rustls_native_certs::load_native_certs();
    println!("native-certs={} errors={}", native.certs.len(), native.errors.len());
    for error in native.errors {
        println!("native-certs-error={error}");
    }
}
