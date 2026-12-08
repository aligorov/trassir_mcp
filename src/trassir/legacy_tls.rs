//! Pinned-certificate and legacy TLS 1.2 client fallback for VMS nodes whose
//! built-in HTTPS servers require static RSA key exchange or 1024-bit certificates.

use super::wire;
use anyhow::{anyhow, ensure, Result};
use bytes::Bytes;
use http_body_util::{Either, Empty, Full};
use hyper::client::conn::http1;
use hyper::http::{header, Method, Request};
use hyper_util::rt::TokioIo;
use openssl::{
    ssl::{SslConnector, SslMethod, SslRef, SslVerifyMode, SslVersion},
    stack::Stack,
    x509::{
        store::{X509Store, X509StoreBuilder},
        verify::X509VerifyParam,
        X509StoreContext, X509,
    },
};
use reqwest::Url;
use std::{net::IpAddr, pin::Pin, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_openssl::SslStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Client {
    connector: SslConnector,
    store: X509Store,
    pinned_der: Vec<Vec<u8>>,
}

pub(super) struct SendRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub bearer: Option<&'a str>,
    pub body_payload: Option<(&'a str, &'a str)>,
    pub limit: usize,
    pub raw_binary: bool,
    pub request_timeout: Duration,
}

impl Client {
    pub(super) fn new(base: &Url, pem: &str) -> Result<Self> {
        let certs = X509::stack_from_pem(pem.as_bytes())
            .map_err(|_| anyhow!("invalid TRASSIR CA certificate bundle"))?;
        ensure!(!certs.is_empty(), "empty TRASSIR CA certificate bundle");

        let mut pinned_der = Vec::with_capacity(certs.len());
        let mut store_builder = X509StoreBuilder::new()?;
        for cert in certs {
            pinned_der.push(cert.to_der()?);
            store_builder.add_cert(cert)?;
        }

        let host = base
            .host_str()
            .ok_or_else(|| anyhow!("invalid TRASSIR server URL"))?;
        let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        let mut param = X509VerifyParam::new()?;
        param.set_auth_level(1);
        if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
            param.set_ip(ip)?;
        } else {
            param.set_host(host_unbracketed)?;
        }
        store_builder.set_param(&param)?;

        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        // Older TRASSIR builds only negotiate static RSA cipher suites with 1024-bit keys.
        builder.set_cipher_list("DEFAULT:@SECLEVEL=0")?;
        // Peer certificate trust (exact pin or CA + host) is enforced before sending HTTP bytes.
        builder.set_verify(SslVerifyMode::NONE);

        Ok(Self {
            connector: builder.build(),
            store: store_builder.build(),
            pinned_der,
        })
    }

    pub(super) async fn send(&self, req: SendRequest<'_>) -> Result<wire::Response> {
        ensure!(req.url.scheme() == "https", "TRASSIR requires HTTPS");
        let host = req
            .url
            .host_str()
            .ok_or_else(|| anyhow!("TRASSIR HTTPS request failed"))?;
        let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        let port = req.url.port_or_known_default().unwrap_or(443);

        let stream = timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect((host_unbracketed, port))
                .await
                .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
            let mut ssl_cfg = self
                .connector
                .configure()
                .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
            ssl_cfg.set_verify_hostname(false);
            let ssl = ssl_cfg
                .into_ssl(host_unbracketed)
                .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
            let mut tls =
                SslStream::new(ssl, tcp).map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
            Pin::new(&mut tls)
                .connect()
                .await
                .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
            Ok::<_, anyhow::Error>(tls)
        })
        .await
        .map_err(|_| anyhow!("TRASSIR HTTPS request timed out"))??;

        verify_peer(stream.ssl(), &self.pinned_der, &self.store)
            .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;

        timeout(
            req.request_timeout,
            send_http(
                stream,
                req.method,
                req.url,
                req.bearer,
                req.body_payload,
                req.limit,
                req.raw_binary,
            ),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR HTTPS request timed out"))?
    }
}

fn verify_peer(ssl: &SslRef, pinned_der: &[Vec<u8>], store: &X509Store) -> Result<()> {
    let peer = ssl
        .peer_certificate()
        .ok_or_else(|| anyhow!("missing TRASSIR TLS certificate"))?;
    let peer_der = peer.to_der()?;
    if pinned_der.iter().any(|pinned| pinned == &peer_der) {
        return Ok(());
    }
    let empty = Stack::<X509>::new()?;
    let chain = ssl.peer_cert_chain().unwrap_or(&empty);
    let mut ctx = X509StoreContext::new()?;
    let verified = ctx.init(store, &peer, chain, |ctx| ctx.verify_cert())?;
    ensure!(verified, "TRASSIR TLS verification failed");
    Ok(())
}

async fn send_http(
    stream: SslStream<TcpStream>,
    method: Method,
    url: &Url,
    bearer: Option<&str>,
    body_payload: Option<(&str, &str)>,
    limit: usize,
    raw_binary: bool,
) -> Result<wire::Response> {
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(&path_and_query)
        .header(header::HOST, url.authority())
        .header(header::ACCEPT, "*/*")
        .header(header::CONNECTION, "close");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = if let Some((content_type, payload)) = body_payload {
        builder = builder
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, payload.len());
        Either::Right(Full::new(Bytes::copy_from_slice(payload.as_bytes())))
    } else {
        Either::Left(Empty::new())
    };
    let req = builder
        .body(body)
        .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
    let res = sender
        .send_request(req)
        .await
        .map_err(|_| anyhow!("TRASSIR HTTPS request failed"))?;
    wire::Response::from_hyper(res, limit, raw_binary).await
}
