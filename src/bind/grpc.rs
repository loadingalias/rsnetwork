//! gRPC calls on a shared HTTP/2 client of a binding: the calls of [`grpc::Call`], each of which
//! awaits the progress that it needs.

use super::client::{Carry as _, Exchange, Http2, Spawn};
use crate::buffer::{BufferMut, Lease, WriteLoan};
use crate::drive::{Error, queued};
use crate::grpc::{self, Piece, Reply};
use crate::host::shared::Waits;
use crate::message::ResponseHead;
use crate::time::Deadline;

impl<B: Spawn> Http2<B> {
    /// Starts `request`, a gRPC call, on a new stream, with `deadline` for the whole call, as
    /// [`grpc::Call::start`] does. It waits while each stream is in use, as
    /// [`send`](Self::send) does.
    pub async fn call(&self, request: &grpc::Request<'_>, deadline: Deadline) -> Result<Call<B>, Error> {
        let call = self.open(deadline, |client, now| {
            grpc::Call::start(client, request, deadline, now)
        });
        let call = call.await?;
        Ok(Call {
            exchange: self.exchange(call.stream()),
            call,
        })
    }
}

/// One gRPC call of an [`Http2`] connection.
///
/// It has the calls of [`grpc::Call`], with its rules. Each call awaits its own progress, and a
/// future that you drop changes nothing. A call that drops leaves its stream: when the stream did
/// not end, it resets with `CANCEL`, and the connection goes on.
#[derive(Debug)]
pub struct Call<B: Spawn> {
    exchange: Exchange<B>,
    call: grpc::Call,
}

impl<B: Spawn> Call<B> {
    /// Queues `message` as the next message, with no copy, as [`grpc::Call::send`] does. It waits
    /// while the message before waits for the output.
    pub async fn send(&mut self, message: &Lease) -> Result<(), Error> {
        let (call, stream) = (&mut self.call, self.exchange.stream);
        self.exchange
            .handle
            .until(Waits::Stream(stream), |client, now| {
                queued(call.send(client.carried(), message, now))
            })
            .await
    }

    /// Queues `message` as the last message, as [`grpc::Call::send_last`] does.
    pub async fn send_last(&mut self, message: &Lease) -> Result<(), Error> {
        let (call, stream) = (&mut self.call, self.exchange.stream);
        self.exchange
            .handle
            .until(Waits::Stream(stream), |client, now| {
                queued(call.send_last(client.carried(), message, now))
            })
            .await
    }

    /// Ends the request with no more messages.
    pub async fn finish(&mut self) -> Result<(), Error> {
        let (call, stream) = (&mut self.call, self.exchange.stream);
        self.exchange
            .handle
            .until(Waits::Stream(stream), |client, now| {
                queued(call.finish(client.carried(), now))
            })
            .await
    }

    /// Gives the next piece of the response when it arrives, as [`grpc::Call::next`] does: bytes
    /// of a message, or the end of the call.
    pub async fn next(&mut self) -> Result<Piece, Error> {
        let (call, stream) = (&mut self.call, self.exchange.stream);
        self.exchange
            .handle
            .until(Waits::Stream(stream), |client, now| call.next(client.carried(), now))
            .await
    }

    /// Collects the rest of the current message, or the next message, into `region`, or gives the
    /// end of the call, as [`grpc::Call::collect`] does. It waits until the message is complete.
    pub async fn collect<T: BufferMut>(&mut self, region: &mut WriteLoan<T>) -> Result<Reply, Error> {
        let (call, stream) = (&mut self.call, self.exchange.stream);
        self.exchange
            .handle
            .until(Waits::Stream(stream), |client, now| {
                call.collect(client.carried(), now, region)
            })
            .await
    }

    /// The head of the response, with the initial metadata, after the first read that took it.
    pub fn head(&self) -> Option<&ResponseHead> {
        self.call.head()
    }
}
