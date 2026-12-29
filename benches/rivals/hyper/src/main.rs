//! The hyper rival of the load suite (`benches/load`): hyper with h2 on tokio-rustls, with the aws-lc-rs
//! provider of rustls, its fastest. `rsnetwork-rival-hyper <address> <tls-dir>` serves 1024 bytes
//! to each request over TLS 1.3 with ALPN `h2`, with the certificate of `server.test` in `<tls-dir>`
//! (`server.der` and `server.key.der`). The Tokio runtime has one worker for each CPU that the
//! process can use, as the Tokio endpoint of rsnetwork has.

use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// The body of each response.
static KIB: [u8; 1024] = [b'k'; 1024];

/// The streams of each connection, as the HTTP/2 endpoint of rsnetwork allows.
const STREAMS: u32 = 128;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [address, directory] = args.as_slice() else {
        return Err("expected <address> <tls-dir>".into());
    };
    let directory = Path::new(directory);
    let chain = vec![CertificateDer::from(std::fs::read(directory.join("server.der"))?)];
    let key = PrivateKeyDer::try_from(std::fs::read(directory.join("server.key.der"))?)?;
    let mut config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let address: SocketAddr = address.parse()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(address, acceptor))
}

async fn serve(address: SocketAddr, acceptor: TlsAcceptor) -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind(address).await?;
    println!("LISTEN {}", listener.local_addr()?);
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(stream).await else {
                return;
            };
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder.max_concurrent_streams(STREAMS).auto_date_header(false);
            if let Err(error) = builder.serve_connection(TokioIo::new(tls), service_fn(respond)).await {
                println!("ERROR {error}");
            }
        });
    }
}

async fn respond(_: Request<Incoming>) -> Result<Response<Full<Bytes>>, !> {
    Ok(Response::new(Full::new(Bytes::from_static(&KIB))))
}
