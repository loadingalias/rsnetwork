//! The hyper rival of the load suite (`benches/load`): hyper with h2 on tokio-rustls, with the aws-lc-rs
//! provider of rustls, its fastest. `rsnetwork-rival-hyper <address> <tls-dir>` serves n bytes to
//! `GET /<n>`, and the request body to a POST. It serves HTTP/1.1 and HTTP/2 over TLS 1.3, with the
//! certificate of `server.test` in `<tls-dir>` (`server.der` and `server.key.der`), and cleartext
//! HTTP/1.1 on the port that is 100 higher. The Tokio runtime has one worker for each CPU that the
//! process can use, as the Tokio endpoint of rsnetwork has.

use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::rt::{Read, Write};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpSocket};
use tokio_rustls::TlsAcceptor;

/// The bytes of each response to a GET.
static BLOCK: [u8; 1 << 20] = [b'k'; 1 << 20];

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
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let address: SocketAddr = address.parse()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let cleartext = listen((address.ip(), address.port() + 100).into())?;
            let encrypted = listen(address)?;
            println!("LISTEN {address}");
            tokio::spawn(serve(cleartext, None));
            Ok(serve(encrypted, Some(acceptor)).await?)
        })
}

/// A listener with an accept queue as long as those of the other servers.
fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(16_384)
}

async fn serve(listener: TcpListener, acceptor: Option<TlsAcceptor>) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let served = match acceptor {
                None => connection(TokioIo::new(stream), false).await,
                Some(acceptor) => {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let http2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                    connection(TokioIo::new(tls), http2).await
                }
            };
            if let Err(error) = served {
                println!("ERROR {error}");
            }
        });
    }
}

async fn connection(stream: impl Read + Write + Unpin + Send + 'static, http2: bool) -> hyper::Result<()> {
    if http2 {
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder.max_concurrent_streams(STREAMS).auto_date_header(false);
        builder.serve_connection(stream, service_fn(respond)).await
    } else {
        let mut builder = http1::Builder::new();
        builder.auto_date_header(false);
        builder.serve_connection(stream, service_fn(respond)).await
    }
}

async fn respond(request: Request<Incoming>) -> hyper::Result<Response<Full<Bytes>>> {
    let body = if request.method() == Method::POST {
        request.into_body().collect().await?.to_bytes()
    } else {
        let length = request.uri().path()[1..].parse().unwrap_or(0);
        Bytes::from_static(&BLOCK).slice(..length)
    };
    Ok(Response::new(Full::new(body)))
}
