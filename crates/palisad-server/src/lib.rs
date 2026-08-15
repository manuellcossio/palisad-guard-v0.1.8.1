use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::Router;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_service::Service;

pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("PALISAD_DATA_DIR").unwrap_or_else(|_| "data".into()))
}

pub fn env_first(keys: &[&str], default: &str) -> String {
    for key in keys {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    default.to_string()
}

pub fn bind_addr(default_host: &str, port: u16) -> SocketAddr {
    let host = env_first(&["PALISAD_BIND"], default_host);
    format!("{host}:{port}")
        .parse()
        .unwrap_or(SocketAddr::from(([127, 0, 0, 1], port)))
}

pub fn cors_layer() -> CorsLayer {
    let raw = env_first(&["PALISAD_CORS_ORIGINS"], "");
    if raw.trim().is_empty() {
        return CorsLayer::new();
    }
    let origins: Vec<HeaderValue> = raw
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("x-api-key"),
        ])
}

pub async fn serve(app: Router, addr: SocketAddr) -> anyhow::Result<()> {
    let cert = std::env::var("PALISAD_TLS_CERT")
        .ok()
        .filter(|s| !s.is_empty());
    let key = std::env::var("PALISAD_TLS_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    match (cert, key) {
        (Some(cert), Some(key)) => serve_tls(app, addr, Path::new(&cert), Path::new(&key)).await,
        _ => {
            tracing::info!(%addr, tls = false, "listening");
            let listener = TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
            Ok(())
        }
    }
}

async fn serve_tls(app: Router, addr: SocketAddr, cert: &Path, key: &Path) -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = rustls_server_config(cert, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, tls = true, "listening");
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let io = TokioIo::new(tls);
            let service = hyper::service::service_fn(move |req: axum::http::Request<Incoming>| {
                let mut svc = app.clone();
                async move { Service::call(&mut svc, req).await }
            });
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, service)
                .await;
        });
    }
}

fn rustls_server_config(cert_path: &Path, key_path: &Path) -> anyhow::Result<ServerConfig> {
    let mut cert_file = BufReader::new(File::open(cert_path)?);
    let mut key_file = BufReader::new(File::open(key_path)?);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("tls cert: {e}"))?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_file)
        .map_err(|e| anyhow::anyhow!("tls key: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("tls key file contained no private key"))?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(config)
}
