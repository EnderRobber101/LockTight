//! What the tests of sharing have in common.
#![allow(dead_code)]

use base64::Engine as _;
use locktight_share::config::{ShareEntry, ShareMode};
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Test-only verifier that pins the exact expected self-signed certificate DER bytes.
#[derive(Debug)]
pub struct PinnedCertVerifier(pub Vec<u8>);

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.0.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A device that has TLS 1.3.
pub fn tls_connector_for(cert_der_b64: &str) -> TlsConnector {
    device_with(&[&rustls::version::TLS13], cert_der_b64)
}

/// One that has TLS 1.2 and nothing newer, like Finder.
pub fn old_device(cert_der_b64: &str) -> TlsConnector {
    device_with(&[&rustls::version::TLS12], cert_der_b64)
}

pub fn device_with(
    versions: &[&'static rustls::SupportedProtocolVersion],
    cert_der_b64: &str,
) -> TlsConnector {
    let der = base64::engine::general_purpose::STANDARD
        .decode(cert_der_b64)
        .unwrap();
    let cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier(der)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

pub fn basic_auth(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

/// Send one raw HTTP/1.1 request over TLS 1.3 and return `(status_code, headers_text, body)`.
pub async fn https_req(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if !body.is_empty() || method == "PUT" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        tls.write_all(body).await.unwrap();
    }
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_body = raw[split + 4..].to_vec();
    (status, head, resp_body)
}

pub fn share(
    id: &str,
    slug: &str,
    root: &str,
    mode: ShareMode,
    user: &str,
    pass: &str,
) -> ShareEntry {
    ShareEntry {
        id: id.into(),
        slug: slug.into(),
        root_path: root.into(),
        mode,
        username: user.into(),
        password: pass.into(),
        enabled: true,
        disabled_reason: None,
    }
}

/// What Finder sends to lock a file.
pub const FINDER_LOCK: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
    <D:lockinfo xmlns:D=\"DAV:\">\n<D:lockscope><D:exclusive/></D:lockscope>\n\
    <D:locktype><D:write/></D:locktype>\n\
    <D:owner>\n<D:href>http://www.apple.com/webdav_fs/</D:href>\n</D:owner>\n</D:lockinfo>\n";

/// A connection that stays open for more than one request.
pub struct Client {
    pub tls: tokio_rustls::client::TlsStream<TcpStream>,
    rest: Vec<u8>,
}

/// An answer, with the names of the headers in small letters.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: std::collections::HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.as_str())
    }
}

impl Client {
    pub async fn connect(addr: SocketAddr, connector: &TlsConnector) -> std::io::Result<Client> {
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let tls = connector.connect(name, tcp).await?;
        let rest = Vec::new();
        Ok(Client { tls, rest })
    }

    /// Sends the first line, the headers and the body. A length is added if there is a body.
    pub async fn send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: mac.local\r\n");
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        let chunked = headers.iter().any(|(k, _)| *k == "Transfer-Encoding");
        if !chunked && (!body.is_empty() || method == "PUT") {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        self.tls.write_all(head.as_bytes()).await?;
        self.tls.write_all(body).await?;
        self.tls.flush().await
    }

    async fn more(&mut self) -> std::io::Result<()> {
        let mut buf = vec![0u8; 64 * 1024];
        match self.tls.read(&mut buf).await? {
            0 => Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => {
                self.rest.extend_from_slice(&buf[..n]);
                Ok(())
            }
        }
    }

    /// The first line and the headers of an answer. Returns how long the body is.
    pub async fn read_head(&mut self) -> std::io::Result<(Reply, usize)> {
        let end = loop {
            if let Some(at) = self.rest.windows(4).position(|w| w == b"\r\n\r\n") {
                break at;
            }
            self.more().await?;
        };
        let head = String::from_utf8_lossy(&self.rest[..end]).into_owned();
        self.rest.drain(..end + 4);
        let mut lines = head.lines();
        let status = lines.next().unwrap().split(' ').nth(1).unwrap();
        let status = status.parse().unwrap();
        let headers: std::collections::HashMap<String, String> = lines
            .filter_map(|l| l.split_once(": "))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
            .collect();
        let length = headers.get("content-length").map_or("0", |l| l.as_str());
        let length = length.parse().unwrap();
        let body = Vec::new();
        Ok((
            Reply {
                status,
                headers,
                body,
            },
            length,
        ))
    }

    pub async fn read_body(&mut self, length: usize) -> std::io::Result<Vec<u8>> {
        while self.rest.len() < length {
            self.more().await?;
        }
        Ok(self.rest.drain(..length).collect())
    }

    /// The next piece of a body whose length was not said. The last one is empty.
    pub async fn read_piece(&mut self) -> std::io::Result<Vec<u8>> {
        let end = loop {
            if let Some(at) = self.rest.windows(2).position(|w| w == b"\r\n") {
                break at;
            }
            self.more().await?;
        };
        let line: Vec<u8> = self.rest.drain(..end + 2).collect();
        let length = std::str::from_utf8(&line[..end]).unwrap();
        let length = usize::from_str_radix(length, 16).unwrap();
        let mut piece = self.read_body(length + 2).await?;
        assert_eq!(piece.split_off(length), b"\r\n");
        Ok(piece)
    }

    pub async fn ask(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<Reply> {
        self.send(method, path, headers, body).await?;
        let (mut reply, length) = self.read_head().await?;
        let none = method == "HEAD" || reply.status == 304 || reply.status == 204;
        if none {
            return Ok(reply);
        }
        if reply.header("transfer-encoding") != "chunked" {
            reply.body = self.read_body(length).await?;
            return Ok(reply);
        }
        loop {
            match self.read_piece().await? {
                last if last.is_empty() => return Ok(reply),
                piece => reply.body.extend(piece),
            }
        }
    }
}
