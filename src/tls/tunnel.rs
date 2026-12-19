//! HTTP CONNECT on the path to an origin TLS connection.

use core::num::NonZeroU32;

use rstypes::buffer::Pool;
use rstypes::capacity::{Budget, Permit};
use rstypes::time::Instant;

use super::Tls;
use crate::client::alpn::Idle;
use crate::client::proxy::{self, Destination, Proxy};
use crate::client::{Limits, Request};
use crate::drive::{Error, Inbound, Kind, Outbound, Progress, Turn};
use crate::h1::{self, ClientEvent};
use crate::host::{Connection, Engine};
use crate::link::{heads, queues};
use crate::value::{Authority, Method, Target};

const ROOM: Error = Error::new(Kind::Overload, "the budget refused the proxy tunnel");

/// A plaintext proxy leaves after the handoff. A TLS proxy keeps its record layer.
pub(super) struct Tunnel {
    pub(super) connect: Option<h1::Client>,
    pub(super) outer: Option<Box<Tls<Idle>>>,
    _charge: Permit,
}

impl<E> Tls<E> {
    pub(crate) fn opening_tunnel(&self) -> bool {
        self.tunnel.as_ref().is_some_and(|t| t.connect.is_some())
    }
}

impl<E: Engine> Connection<Tls<E>> {
    /// Prepare the CONNECT head in the output queue that goes to the proxy.
    pub(crate) fn tunnel(
        &mut self,
        proxy: &Proxy,
        authority: Authority<'_>,
        limits: Limits,
        budget: &Budget,
    ) -> Result<Destination, Error> {
        let destination = Destination::new(authority, limits.head.head_bytes, budget)?;
        let (origin, wire) = self.parts();
        let size = size_of::<Tunnel>()
            + if proxy.tls().is_some() {
                size_of::<Tls<Idle>>()
            } else {
                0
            };
        let charge = budget.reserve(size as u64).map_err(|_| ROOM)?;
        let mut outer = if let Some(config) = proxy.tls() {
            let tls = Tls::offering(
                config,
                &proxy::server_name(proxy.endpoint())?,
                Some(&[b"http/1.1"]),
                Idle,
                queues(limits.queue, budget)?,
                origin.limits,
                budget,
            )?;
            Some(Box::try_new(tls).map_err(|_| ROOM)?)
        } else {
            None
        };
        let outbound = outer.as_mut().map_or(wire, |tls| &mut tls.outbound);
        let mut connect = h1::Client::new(limits.head, limits.body, limits.turn, outbound, budget)?;
        let head = heads(limits.head.head_bytes, budget, NonZeroU32::MIN)?
            .acquire()
            .map_err(|_| ROOM)?;
        let authority = destination.authority();
        let request = Request {
            method: Method::CONNECT,
            target: Target(authority.as_bytes()),
            authority,
            fields: &[],
            length: Some(0),
        };
        proxy.request(&mut connect, outbound, &request, head, budget)?;
        connect.finish(outbound)?;
        origin.tunnel = Some(
            Box::try_new(Tunnel {
                connect: Some(connect),
                outer,
                _charge: charge,
            })
            .map_err(|_| ROOM)?,
        );
        Ok(destination)
    }
}

impl Tunnel {
    pub(super) fn drive<E: Engine>(
        &mut self,
        origin: &mut Tls<E>,
        inbound: &mut Inbound,
        outbound: &mut Outbound,
        now: Option<Instant>,
    ) -> (Option<E::Event>, Turn) {
        let mut inside = |input: &mut Inbound, output: &mut Outbound| {
            if let Some(connect) = &mut self.connect {
                let (event, mut turn) = connect.drive(input);
                let error = match event {
                    Some(ClientEvent::Response(head)) => match head.head().status().code() {
                        200..=299 => None,
                        407 => Some(proxy::AUTHENTICATION_REQUIRED),
                        _ => Some(Error::new(Kind::Unsupported, "the proxy refused CONNECT")),
                    },
                    Some(ClientEvent::Handoff) => {
                        self.connect = None;
                        None
                    }
                    Some(ClientEvent::Informational(_)) => None,
                    Some(ClientEvent::Data(_) | ClientEvent::End(_)) => {
                        Some(Error::new(Kind::Malformed, "unexpected CONNECT response body"))
                    }
                    None if turn.progress == Progress::Terminal(Ok(())) => {
                        Some(Error::new(Kind::Partial, "the proxy closed during CONNECT"))
                    }
                    None => None,
                };
                if let Some(error) = error {
                    turn.progress = Progress::Terminal(Err(error));
                }
                return (None, turn);
            }
            origin.run_engine(input, output, now)
        };
        let Some(outer) = &mut self.outer else {
            return inside(inbound, outbound);
        };
        let (event, mut turn) = outer.run(inbound, outbound, |_, input, output| inside(input, output));
        if outer.negotiated().is_none()
            && let Progress::Terminal(Err(error)) = turn.progress
            && error.kind() == Kind::Trust
        {
            turn.progress = Progress::Terminal(Err(proxy::PROXY_TRUST));
        }
        (event, turn)
    }

    pub(super) fn seal<E: Engine>(
        &mut self,
        origin: &mut Tls<E>,
        wire: &mut Outbound,
        pool: &mut Pool,
        accepted: u64,
    ) -> Option<Progress> {
        let outer = self.outer.as_mut()?;
        let mut pending = None;
        if self.connect.is_none() && outer.end.is_none() {
            let through = outer.sent.sent(accepted).bytes;
            if origin.seal_records(&mut outer.outbound, pool, through).is_some() {
                // The next drive passes an origin end to the outer layer for its own close.
                pending = Some(Progress::Pending);
            }
        }
        outer.seal_records(wire, pool, accepted).or(pending)
    }
}
