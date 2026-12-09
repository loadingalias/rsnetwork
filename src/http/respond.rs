//! The response loop of a mounted handler, which each binding shares: it sends the converted head,
//! drives the body until its terminal outcome, and sends the end only after a complete body.

use core::future::Future;
use core::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;

use super::{Adapter, Body, Request, Response, header};
use crate::body::{Outcome, Part, Trailers};
use crate::buffer::Lease;
use crate::drive::{Error, Kind};
use crate::message::{RequestHead, Version};
use crate::server;
use crate::value::{Field, Method};

/// The refusal of a response whose framing forbids the data or the trailers that its body gives.
const FRAMING: Error = Error::new(Kind::Misuse, "the response framing forbids more data or trailers");

/// The calls of one server exchange of a binding that [`Adapter::respond`] sends a response with.
/// Each call has the rules of its call on the server of the core, and awaits its own progress.
pub trait Respond {
    /// The head of the request of the exchange.
    fn head(&self) -> &RequestHead;

    /// Sends the head of `response`.
    fn respond(&mut self, response: &server::Response<'_>) -> impl Future<Output = Result<(), Error>>;

    /// Sends the head of `response`, with a body of no length that a later call ends.
    fn respond_streaming(&mut self, response: &server::Response<'_>) -> impl Future<Output = Result<(), Error>>;

    /// Queues `data` as the next bytes of the body.
    fn write(&mut self, data: &Lease) -> impl Future<Output = Result<(), Error>>;

    /// Ends the body.
    fn finish(&mut self) -> impl Future<Output = Result<(), Error>>;

    /// Ends the body with `trailers`.
    fn finish_with_trailers(&mut self, trailers: &[Field<'_>]) -> impl Future<Output = Result<(), Error>>;

    /// Accepts the request body before the response head: a request that waits for
    /// `100 Continue` gets it. An exchange with no such wait accepts nothing.
    fn accept(&mut self) -> impl Future<Output = Result<(), Error>> {
        async { Ok(()) }
    }

    /// Lets the other work of the host run before the next region of the body, for example from
    /// the cooperative budget of a runtime. The default lets nothing run.
    fn yield_now(&mut self) -> impl Future<Output = ()> {
        async {}
    }
}

impl Adapter {
    /// Serves `exchange` with the mounted `handler`: the request, with `body`, runs `handler`, and
    /// [`respond`](Self::respond) sends its response. While the handler still holds the body, as
    /// the count of `held` shows, the exchange accepts the body before the head, so a body that
    /// waits for `100 Continue` comes. The future holds no borrow of the adapter or the handler.
    pub(crate) fn mount<E, B, H, F, T>(
        &self,
        mut exchange: E,
        body: B,
        held: Arc<()>,
        handler: &H,
    ) -> impl Future<Output = Result<(), Error>> + use<E, B, H, F, T>
    where
        E: Respond,
        H: Fn(Request<B>) -> F,
        F: Future<Output = Result<Response<T>, Error>>,
        T: Body,
    {
        let result = self.handle(exchange.head(), body, handler);
        let adapter = self.clone();
        async move {
            let response = result?.await?;
            if Arc::strong_count(&held) > 1 {
                exchange.accept().await?;
            }
            adapter.respond(&mut exchange, response).await
        }
    }

    /// Sends `response` on `exchange`: the converted head, and then each region of the body until
    /// its terminal outcome. Only a complete body sends the end of the response. A body that fails
    /// gives its error, and the caller cancels the exchange. A HEAD request, a status of 204 or 304,
    /// and a length of zero end with the head, after the body proved its completion. A fixed-length
    /// HTTP/1.1 response holds its last region until the body proved its completion, so a source
    /// reset never looks like a complete response on the wire.
    pub async fn respond<B: Body>(&self, exchange: &mut impl Respond, response: Response<B>) -> Result<(), Error> {
        let (mut parts, mut body) = response.into_parts();
        let version = exchange.head().version();
        let http1 = matches!(version, Version::Http10 | Version::Http11);
        let bodiless = exchange.head().method() == Method::HEAD || matches!(parts.status.as_u16(), 204 | 304);
        parts.version = version.into();
        let mut remaining;
        {
            let response = Response::from_parts(parts, ());
            let view = self.native_response(&response, body.length())?;
            let mut head = view.head();
            if bodiless || head.length == Some(0) {
                // The peer can see completion as soon as it receives these headers.
                if let Some(trailers) = end(exchange, &mut body).await? {
                    if bodiless
                        || (http1
                            && (version != Version::Http11 || response.headers().contains_key(header::CONTENT_LENGTH)))
                    {
                        return Err(FRAMING);
                    }
                    if http1 {
                        // Only the size hint selected a length. Use chunks to carry the trailers.
                        head.length = None;
                    }
                    let fields = self.trailers(&trailers)?;
                    exchange.respond_streaming(&head).await?;
                    return exchange.finish_with_trailers(fields.as_slice()).await;
                }
                exchange.respond(&head).await?;
                if http1 && head.length != Some(0) {
                    exchange.finish().await?;
                }
                return Ok(());
            }
            remaining = if http1 { head.length } else { None };
            exchange.respond(&head).await?;
        }
        loop {
            match next_frame(exchange, &mut body).await? {
                Continue(bytes) => {
                    if let Some(left) = &mut remaining {
                        *left = left.checked_sub(bytes.as_ref().len() as u64).ok_or(FRAMING)?;
                        if *left == 0 {
                            // HTTP/1 completes a fixed-length response at its last byte.
                            if end(exchange, &mut body).await?.is_some() {
                                return Err(FRAMING);
                            }
                            exchange.write(&bytes).await?;
                            return exchange.finish().await;
                        }
                    }
                    exchange.write(&bytes).await?;
                }
                Break(None) => return exchange.finish().await,
                Break(Some(trailers)) => {
                    let fields = self.trailers(&trailers)?;
                    return exchange.finish_with_trailers(fields.as_slice()).await;
                }
            }
        }
    }
}

/// The trailers of the complete end of `body`, which must give no more data.
async fn end(exchange: &mut impl Respond, body: &mut impl Body) -> Result<Option<Trailers>, Error> {
    match next_frame(exchange, body).await? {
        Break(trailers) => Ok(trailers),
        Continue(_) => Err(FRAMING),
    }
}

/// The next region of `body` that holds bytes, or its complete end with its trailers.
async fn next_frame(
    exchange: &mut impl Respond,
    body: &mut impl Body,
) -> Result<ControlFlow<Option<Trailers>, Lease>, Error> {
    loop {
        exchange.yield_now().await;
        let kind = match body.next().await? {
            Part::Data(bytes) if bytes.as_ref().is_empty() => continue,
            Part::Data(bytes) => return Ok(Continue(bytes)),
            Part::End(Outcome::Complete(trailers)) => return Ok(Break(trailers)),
            Part::End(Outcome::Cancelled) => Kind::Cancelled,
            Part::End(Outcome::Malformed) => Kind::Malformed,
            Part::End(Outcome::Reset(_) | Outcome::Truncated) => Kind::Partial,
        };
        return Err(Error::new(kind, "the response body ended before completion"));
    }
}
