//! The call of the automatic client that opens a WebSocket on each version.

use core::fmt;
use core::pin::Pin;
use core::task::Context;

use super::{Client, Dialer, Ended, Leased, Leg, Sent};
use crate::bind::Transport;
use crate::bind::client::ENDED;
use crate::bind::websocket::{self, Answered, Duplex, answered};
use crate::client;
use crate::client::establish::Operation;
use crate::client::follow::{Body, Egress, Follow, Replay, Rules};
use crate::client::select::Report;
use crate::drive::Error;
use crate::time::{Deadline, Instant};
use crate::value::{Method, Scheme};
use crate::websocket::{Carrier, Opening, Request};

impl<D: Dialer> Client<D> {
    /// Opens a WebSocket with `request` at its authority, under `operation`: its deadline covers
    /// each lookup, each connection, and the answer of the server, and ends with the answer.
    /// `scheme` is `wss` or `https`, or `ws` or `http` for a socket with no TLS.
    ///
    /// The socket takes a stream of an HTTP/2 or HTTP/3 connection of the pool whose server enabled
    /// extended CONNECT, or an idle HTTP/1.1 connection. Else it makes a connection that offers only
    /// HTTP/1.1, and that serves no other request. When the policy of the client has no HTTP/1.1,
    /// the socket takes or makes a connection as [`send`](Self::send) does, and refuses with
    /// [`Kind::Unsupported`](crate::drive::Kind::Unsupported) when the server did not enable
    /// extended CONNECT.
    ///
    /// `egress` is the policy for the destination of this socket, as in [`Rules`]. It gets the scheme
    /// `https` or `http`. The opening is a GET with no body, so it goes again on another connection
    /// when its connection ends before the answer. The client follows no redirect: each answer that
    /// opens no socket comes with its head, and the request in flight gives its body. Refuses as
    /// [`send`](Self::send) and [`Opening::socket`] do.
    pub async fn websocket<'a>(
        &self,
        scheme: Scheme<'_>,
        request: Request<'a>,
        egress: Option<Egress<'a>>,
        operation: &'a mut Operation,
    ) -> Result<Answered<Upgraded<D>, Sent<'a, D>>, Error> {
        // RFC 6455, section 3. A pattern would compare the case of the scheme too.
        let scheme = if scheme == Scheme(b"wss") {
            Scheme::HTTPS
        } else if scheme == Scheme(b"ws") {
            Scheme::HTTP
        } else {
            scheme
        };
        let get = client::Request {
            method: Method::GET,
            target: request.target,
            authority: request.authority,
            fields: request.fields,
            length: Some(0),
        };
        let rules = Rules {
            redirects_max: 0,
            egress,
            ..Rules::default()
        };
        let budget = self.with(|inner| inner.config.budget.clone());
        let follow = Follow::new(rules, scheme, &get, (Body::Retained, Replay::Safe), &budget)?;
        let opening = Opening::new(request)?;
        let (leased, report, head) = loop {
            let opened = async {
                let (mut leased, report) = self.attempt(&follow, Some(&opening), operation).await?;
                let head = leased.response().await?;
                Ok((leased, report, head))
            };
            match opened.await {
                Ok(opened) => break opened,
                Err(error) => follow.again(error, operation, D::Tcp::now())?,
            }
        };
        let sent = Sent {
            leased,
            report,
            follow,
            operation,
            body: None,
            ended: Ended::Finished,
        };
        answered(opening, head, sent, Upgraded::of).await
    }
}

/// What carries a [`Socket`](websocket::Socket) of the automatic client: a whole HTTP/1.1
/// connection, or a stream of an HTTP/2 or HTTP/3 connection of the pool.
pub struct Upgraded<D: Dialer> {
    link: Link<D>,
    report: Report,
}

enum Link<D: Dialer> {
    Own(websocket::Upgraded<D::Tcp>),
    Stream(Leased<D>),
}

impl<D: Dialer> fmt::Debug for Upgraded<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upgraded")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl<D: Dialer> Upgraded<D> {
    fn of(mut sent: Sent<'_, D>) -> Self {
        let link = match &mut sent.leased.leg {
            // The connection leaves the pool when its lease drops here.
            Leg::Http1(client) => {
                let client = client.as_mut().take().expect("the request holds its connection");
                Link::Own(websocket::Upgraded::new(client))
            }
            Leg::Http2(_) | Leg::Http3(_) => Link::Stream(sent.leased),
        };
        Self {
            link,
            report: sent.report,
        }
    }

    /// The connection of the socket, its version, the candidates tried, and the reason.
    pub fn report(&self) -> &Report {
        &self.report
    }
}

impl<D: Dialer> Duplex for Upgraded<D> {
    type Timer = <D::Tcp as Transport>::Timer;

    async fn until<T>(
        &self,
        call: impl FnMut(&mut dyn Carrier, Instant) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        match &self.link {
            Link::Own(connection) => connection.until(call).await,
            Link::Stream(leased) => match &leased.leg {
                Leg::Http1(_) => Err(ENDED),
                Leg::Http2(exchange) => exchange.until(call).await,
                Leg::Http3(sent) => sent.until(call).await,
            },
        }
    }

    fn expired(cx: &mut Context<'_>, deadline: Deadline, timer: Pin<&mut Self::Timer>) -> Result<bool, Error> {
        D::Tcp::expired(cx, deadline, timer)
    }

    fn now() -> Instant {
        D::Tcp::now()
    }
}
