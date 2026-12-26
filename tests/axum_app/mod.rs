//! The application of the axum examples (N706): one axum router, which each example serves
//! unchanged through the Tower adapter of its binding. Its handlers are plain async functions, so
//! it needs no runtime of its own. The limits and the checks of the examples are here too.

use core::num::NonZeroUsize;
use core::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn};
use axum::response::IntoResponse as _;
use axum::routing::{get, post};
use rsnetwork::bind::Transport;
use rsnetwork::bind::client::Http1;
use rsnetwork::body::Collect;
use rsnetwork::buffer::{Lease, WriteLoan};
use rsnetwork::client::{self, Request};
use rsnetwork::drive::TurnLimits;
use rsnetwork::h1::{self, BodyLimits};
use rsnetwork::h2;
use rsnetwork::server::{self, Cleartext, Linger};
use rsnetwork::time::Deadline;
use rsnetwork::value::{Authority, Method, Target};

pub(crate) type Result<T> = core::result::Result<T, Box<dyn core::error::Error + Send + Sync>>;

/// The application: a greeting, an echo of the request body, and a parameter of the path, behind
/// a `from_fn` middleware that refuses each path under `/private` before its route.
pub(crate) fn app() -> Router {
    Router::new()
        .route("/", get(|| async { "hello" }))
        .route("/echo", post(|body: Bytes| async move { body }))
        .route(
            "/users/{id}",
            get(|Path(id): Path<u32>| async move { format!("user {id}") }),
        )
        .layer(from_fn(|request: axum::extract::Request, next: Next| async move {
            if request.uri().path().starts_with("/private") {
                return StatusCode::FORBIDDEN.into_response();
            }
            next.run(request).await
        }))
}

/// The head limits of each end, which the Tower adapter also takes.
pub(crate) const HEAD: h1::Limits = h1::Limits {
    head_bytes: 8 * 1024,
    fields: 64,
    name_bytes: 64,
    value_bytes: 4 * 1024,
};
const BODY: BodyLimits = BodyLimits {
    body_bytes: 1 << 20,
    drain_bytes: 64 * 1024,
    extension_bytes: 256,
    trailer_bytes: 4 * 1024,
    trailer_fields: 16,
};
const TURN: TurnLimits = TurnLimits {
    bytes: 256 * 1024,
    frames: 1024,
    visits: 4096,
};
const H2: h2::Limits = h2::Limits {
    settings: h2::Settings {
        max_concurrent_streams: 100,
        max_header_list_size: 16 * 1024,
        enable_connect_protocol: false,
        ..h2::Settings::INITIAL
    },
    work: 64 * 1024,
    encoder_table_bytes: 4096,
    connection_window: 1 << 20,
};
const QUEUE: NonZeroUsize = NonZeroUsize::new(16).expect("16 is not zero");
/// The limits of each server connection.
pub(crate) const SERVER: server::Limits = server::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
    head_timeout: Some(Duration::from_secs(30)),
    linger: Linger {
        time: Duration::from_secs(5),
        bytes: 64 * 1024,
    },
    cleartext: Cleartext::Http1,
};
/// The limits of the client.
pub(crate) const CLIENT: client::Limits = client::Limits {
    head: HEAD,
    h2: H2,
    body: BODY,
    turn: TURN,
    queue: QUEUE,
};

/// Each request of the application: its method, target, and body, and the status and the body of
/// its response.
pub(crate) const ROUTES: [(Method<'static>, &str, &str, u16, &str); 5] = [
    (Method::GET, "/", "", 200, "hello"),
    (Method::POST, "/echo", "ping", 200, "ping"),
    (Method::GET, "/users/7", "", 200, "user 7"),
    (Method::GET, "/missing", "", 404, ""),
    (Method::GET, "/private/keys", "", 403, ""),
];

/// The request of a route.
pub(crate) fn request<'a>(method: Method<'a>, target: &'a str, body: &str) -> Result<Request<'a>> {
    Ok(Request {
        method,
        target: Target::new(target.as_bytes())?,
        authority: Authority::new(b"example.test")?,
        fields: &[],
        length: Some(body.len() as u64),
    })
}

/// Sends each request of the application on `client`, each with the deadline that `deadline`
/// gives, and checks the status and the complete body of each response.
pub(crate) async fn check<B: Transport<Connection = client::Http1>>(
    client: &mut Http1<B>,
    deadline: impl Fn() -> Deadline,
) -> Result<()> {
    for (method, target, body, status, expected) in ROUTES {
        client.send(&request(method, target, body)?, deadline()).await?;
        if !body.is_empty() {
            client.write(&Lease::from(body.as_bytes().to_vec())).await?;
            client.finish().await?;
        }
        let code = client.response().await?.status().code();
        let mut region = WriteLoan::new(Vec::with_capacity(64));
        let complete = matches!(client.collect(&mut region).await?, Collect::Complete(_));
        if (code, complete, region.filled()) != (status, true, expected.as_bytes()) {
            return Err(format!("{target}: status {code}, complete {complete}").into());
        }
    }
    Ok(())
}
