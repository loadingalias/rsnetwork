//! The QUIC datagram contract on the UDP sockets of the rsasync binding, and the path tests and
//! conformance cells of `quic_path` with each datagram through these sockets (N319). A root of
//! one test binary for each mode names the socket of its mode, and calls [`cases!`].

use core::future::poll_fn;
use core::marker::PhantomData;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::io;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;

use rsasync::driver::UdpOptions;
use rsasync::runtime::Runtime;
use rsnetwork::bind::quic::{Outgoing, Socket as _};
use rsnetwork::buffer::Backing;
use rsnetwork::drive::{Ecn, Endpoint};
use rsnetwork::host::udp::{Arrival, Report};
use rsnetwork_rsasync::Udp;
use rsnetwork_rsasync::quic::Socket;

use crate::datagram_suite;
use crate::support::within;

#[cfg(all(feature = "xdp", target_os = "linux"))]
#[path = "../../../tests/xdp/lan.rs"]
mod lan;

/// One call of the suite, which the thread of the socket makes.
enum Call {
    Send(Outgoing),
    Recv(Option<Backing>),
}

/// The end of a call, with the values of the call, and the segment limit and the counts after it.
enum Done {
    Sent(io::Result<usize>, Outgoing),
    Received(io::Result<Arrival>, Option<Backing>),
}

/// A socket of the binding in the mode of `S`, on a thread of its own. The socket lives in one
/// root of `block_on`, its home, and each send and receive is the call of the QUIC driver of the
/// binding.
pub(crate) struct Rsasync<S> {
    calls: Option<Sender<Call>>,
    done: Receiver<(Done, NonZeroUsize, Report)>,
    local: SocketAddr,
    segments: NonZeroUsize,
    report: Report,
    thread: Option<JoinHandle<()>>,
    mode: PhantomData<S>,
}

impl<S> Rsasync<S> {
    /// Makes `call` on the thread of the socket, and gives its end.
    fn call(&mut self, call: Call) -> Done {
        self.calls.as_ref().unwrap().send(call).unwrap();
        let Ok((done, segments, report)) = self.done.recv() else {
            // The thread of the socket ended with a panic: give it to the test.
            std::panic::resume_unwind(self.thread.take().unwrap().join().unwrap_err());
        };
        (self.segments, self.report) = (segments, report);
        done
    }
}

impl<S> Drop for Rsasync<S> {
    fn drop(&mut self) {
        // The thread closes the socket in its root after the last call.
        drop(self.calls.take());
        if let Some(thread) = self.thread.take() {
            let _ended = thread.join();
        }
    }
}

/// A socket of `S` bound to `address` with `options`.
async fn open<S: Udp>(address: SocketAddr, options: UdpOptions) -> Socket<S> {
    #[cfg(all(feature = "xdp", target_os = "linux"))]
    if std::env::var_os("RSNETWORK_XDP").is_some() {
        let host = lan::enter(address.ip());
        let socket = Socket::bind((host, 0).into(), options).await.unwrap();
        let way = lan::way(socket.local_addr());
        return socket.with_xdp(way).unwrap();
    }
    Socket::bind(address, options).await.unwrap()
}

/// Serves the calls of `calls` on a socket of `S` bound to `address` with `options`.
async fn serve<S: Udp>(
    address: SocketAddr,
    options: UdpOptions,
    calls: Receiver<Call>,
    opened: Sender<(SocketAddr, NonZeroUsize)>,
    done: Sender<(Done, NonZeroUsize, Report)>,
) {
    let mut socket = open::<S>(address, options).await;
    opened.send((socket.local_addr(), socket.segments())).unwrap();
    // The root waits for each call with no operation of the socket in flight.
    while let Ok(call) = calls.recv() {
        let ended = match call {
            Call::Send(mut out) => {
                let sent = within(poll_fn(|cx| socket.poll_send(cx, &mut out))).await;
                socket.flush();
                Done::Sent(sent, out)
            }
            Call::Recv(mut region) => {
                let received = within(poll_fn(|cx| {
                    if region.is_none() && !socket.receiving() {
                        region = Some(Backing::from(Vec::with_capacity(1 << 16)));
                    }
                    socket.poll_recv(cx, &mut region)
                }))
                .await;
                Done::Received(received, region)
            }
        };
        done.send((ended, socket.segments(), socket.report())).unwrap();
    }
}

impl<S: Udp> datagram_suite::Socket for Rsasync<S> {
    fn open(address: SocketAddr, send_buffer: Option<u32>) -> Self {
        let options = UdpOptions {
            send_buffer,
            ..UdpOptions::default()
        };
        let (calls, served) = channel();
        let (bound, opened) = channel();
        let (ended, done) = channel();
        let thread = std::thread::spawn(move || {
            let runtime = Runtime::builder().local_workers(1).build().unwrap();
            runtime
                .block_on(serve::<S>(address, options, served, bound, ended))
                .unwrap();
        });
        let Ok((local, segments)) = opened.recv() else {
            std::panic::resume_unwind(thread.join().unwrap_err());
        };
        Self {
            calls: Some(calls),
            done,
            local,
            segments,
            report: Report::default(),
            thread: Some(thread),
            mode: PhantomData,
        }
    }
    fn local_addr(&self) -> SocketAddr {
        self.local
    }
    fn segments(&self) -> NonZeroUsize {
        self.segments
    }
    fn report(&self) -> Report {
        self.report
    }
    fn send(&mut self, out: &mut Outgoing) -> io::Result<usize> {
        // The suite gives the batch for the call only, so a placeholder stands in its place.
        let nowhere = Endpoint {
            local: self.local,
            peer: self.local,
            ecn: Ecn::NotEct,
            segment: None,
        };
        let placeholder = Outgoing::new(vec![0], nowhere).unwrap();
        let taken = core::mem::replace(out, placeholder);
        let Done::Sent(sent, back) = self.call(Call::Send(taken)) else {
            panic!("a send ends as a send")
        };
        *out = back;
        sent
    }
    fn recv(&mut self, region: &mut Option<Backing>) -> io::Result<Arrival> {
        let Done::Received(received, back) = self.call(Call::Recv(region.take())) else {
            panic!("a receive ends as a receive")
        };
        *region = back;
        received
    }
}

/// The cases of the datagram suite for the socket of one mode, `Rsasync<$socket>`.
macro_rules! cases {
    ($socket:ty) => {
        #[test]
        fn a_wildcard_socket_replies_from_each_received_destination() {
            datagram_suite::wildcard::<Rsasync<$socket>>();
        }
        #[cfg(target_os = "macos")]
        #[test]
        fn a_wildcard_socket_preserves_the_scope_of_a_link_local_destination() {
            datagram_suite::scoped_destination::<Rsasync<$socket>>();
        }
        #[test]
        fn a_truncated_datagram_is_discarded_and_the_next_datagram_is_complete() {
            datagram_suite::truncation::<Rsasync<$socket>>();
        }
        #[test]
        fn a_segmented_batch_preserves_payloads_marks_and_boundaries() {
            datagram_suite::segments::<Rsasync<$socket>>();
        }
        #[cfg(target_os = "macos")]
        #[test]
        fn a_datagram_above_the_send_buffer_is_passed_and_counted_and_the_next_one_goes() {
            datagram_suite::oversized::<Rsasync<$socket>>();
        }
        #[cfg(windows)]
        #[test]
        fn a_receive_above_one_packet_with_no_segment_size_is_counted_and_ends_the_coalesced_receives() {
            datagram_suite::merged::<Rsasync<$socket>>();
        }
        #[test]
        fn a_bulk_transfer_uses_the_offloads_of_the_system() {
            datagram_suite::bulk();
        }
    };
}
pub(crate) use cases;
