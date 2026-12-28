//! The cases of attached channels (N602) through the public calls of a binding only. Each channel
//! has a TCP stream of its own on this host, beside its parent connection.

use core::alloc::Layout;
use core::future::join;
use core::num::{NonZeroU32, NonZeroUsize};
use core::time::Duration;
use std::assert_matches;

use rsnetwork::bind::quic::{self, Socket};
use rsnetwork::bind::{Transport, ZeroCopy};
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::{self, Pools};
use rsnetwork::quic::Limits;
use rsnetwork::quic::attached::{self, ChannelId, Outcome, Part, PayloadsSealed};
use rsnetwork::time::Deadline;

use super::{Binding, Ends, ends, ready};
use crate::support::{PATIENCE, budget};

/// A connected TCP stream of the binding `B`.
pub(crate) type Tcp<B> =
    <<<B as Binding>::Socket as Socket>::Tcp<host::Connection<attached::Channel>> as Transport>::Stream;

type Channel<B> = quic::Channel<<B as Binding>::Socket>;

const QUEUE: NonZeroUsize = NonZeroUsize::new(4).unwrap();
const REGION: usize = 64 * 1024;

fn pools() -> Pools {
    let slot = Layout::array::<u8>(REGION).unwrap();
    Pools::new(&budget(), NonZeroU32::new(8).unwrap(), slot)
}

/// The ends of one connection that takes attached channels.
async fn offering<B: Binding>() -> Ends<B> {
    let limits = Limits {
        attached_channels_max: Some(4),
        ..Limits::DEFAULT
    };
    ends::<B>(limits, limits).await
}

/// Opens a channel of the client on `tcp`.
async fn open<B: Binding>(ends: &Ends<B>, tcp: Tcp<B>) -> Channel<B> {
    let opened = ends.at_client.open_channel(tcp, PayloadsSealed, QUEUE, pools());
    B::within(opened).await.unwrap()
}

/// Attaches `tcp` at the endpoint of the server. Its first bytes have `patience` to come.
async fn attach<B: Binding>(ends: &Ends<B>, tcp: Tcp<B>, patience: Duration) -> Result<(), Error> {
    let deadline = Deadline::at(B::now().checked_add(patience).unwrap());
    let attached = ends.server.attach(tcp, PayloadsSealed, QUEUE, pools(), deadline);
    B::within(attached).await
}

/// A channel that the client opened, at the client and at the server.
async fn channel<B: Binding>(ends: &Ends<B>) -> [Channel<B>; 2] {
    let [client, server] = B::tcp().await;
    let opened = open::<B>(ends, client).await;
    attach::<B>(ends, server, PATIENCE).await.unwrap();
    let accepted = B::within(ends.at_server.accept_channel(opened.id())).await.unwrap();
    [opened, accepted]
}

/// [NET Attached Channels], completion, reset and zero copy: the sender waits for a slow consumer, and
/// has no outcome while TCP delivered each byte and the consumer did not accept the last ones. It
/// reports the zero-copy sends of its large regions, where the binding has them. The other direction
/// then uses the same TCP stream. After the completion, a reset changes no outcome.
pub(crate) async fn a_channel_completes_when_the_peer_read_each_byte_and_then_carries_the_reply<B: Binding>() {
    /// More bytes than the queue of the channel and the buffers of its TCP stream hold.
    const BYTES: usize = 128 * REGION;
    let ends = offering::<B>().await;
    let [mut client, mut server] = channel::<B>(&ends).await;
    let bytes: Vec<u8> = (0..BYTES).map(|at| u8::try_from(at % 251).unwrap()).collect();
    let sent = Lease::from(bytes);
    let upload = async {
        for at in (0..BYTES).step_by(REGION) {
            client.write(&sent.view(at..at + REGION).unwrap()).await.unwrap();
        }
        client.finish().await.unwrap();
    };
    let download = async {
        let mut read = 0;
        while read < BYTES {
            let Part::Data(data) = server.next().await.unwrap() else {
                panic!("the channel ended before its last byte");
            };
            assert!(data.bytes() == &sent.bytes()[read..read + data.initialized()]);
            read += data.initialized();
        }
    };
    B::within(join!(upload, download)).await;
    B::sleep(Duration::from_millis(50)).await;
    assert!(ready(client.delivery()).is_none());
    assert!(client.delivered() < client.written());
    let (delivery, end) = B::within(join!(client.delivery(), server.next())).await;
    assert_eq!(delivery, Ok(Outcome::Complete));
    assert_matches!(end, Ok(Part::End(Outcome::Complete)));
    assert_eq!((client.delivered(), client.written()), (BYTES as u64, BYTES as u64));
    // The kernel of one host can copy the bytes of a zero-copy send at the receive.
    let ZeroCopy {
        uncopied_bytes,
        copied_bytes,
    } = client.zero_copy();
    assert_eq!(uncopied_bytes + copied_bytes > 0, B::zero_copy());

    server.write(&Lease::from(b"sealed reply".to_vec())).await.unwrap();
    server.finish().await.unwrap();
    assert_matches!(B::within(client.next()).await, Ok(Part::Data(data)) if data.bytes() == b"sealed reply");
    let (delivery, end) = B::within(join!(server.delivery(), client.next())).await;
    assert_eq!(delivery, Ok(Outcome::Complete));
    assert_matches!(end, Ok(Part::End(Outcome::Complete)));
    client.reset(9).unwrap();
    drop(client);
    assert_eq!(B::within(server.delivery()).await, Ok(Outcome::Complete));
    drop(server);
    ends.close().await;
}

/// [NET Attached Channels], attachment and lifetime: the identifier of a channel can come before its
/// TCP stream, so the accept waits. A channel goes to one accept, and an accept of a channel that
/// the peer ended before does not wait for good.
pub(crate) async fn an_accept_waits_for_the_tcp_stream_of_its_channel_and_learns_an_early_end<B: Binding>() {
    let ends = offering::<B>().await;
    let [client, server] = B::tcp().await;
    let opened = open::<B>(&ends, client).await;
    let accepted = ends.at_server.accept_channel(opened.id());
    let (accepted, attached) = B::within(join!(accepted, attach::<B>(&ends, server, PATIENCE))).await;
    assert_eq!((accepted.unwrap().id(), attached), (opened.id(), Ok(())));
    let again = B::within(ends.at_server.accept_channel(opened.id())).await;
    assert_eq!(again.unwrap_err().kind(), Kind::Partial);

    let [client, _server] = B::tcp().await;
    let ended = open::<B>(&ends, client).await;
    let accepted = ends.at_server.accept_channel(ended.id());
    let (accepted, ()) = B::within(join!(accepted, async { drop(ended) })).await;
    assert_eq!(accepted.unwrap_err().kind(), Kind::Partial);
    drop(opened);
    ends.close().await;
}

/// [NET Attached Channels], completion, reset and lifetime: the end of a channel at one end wakes
/// the other end with its cause, also when the end of the TCP stream comes first. The end of the
/// parent ends its channels, and each accept that waits.
pub(crate) async fn an_early_end_reaches_the_peer_that_waits_with_its_cause<B: Binding>() {
    let ends = offering::<B>().await;
    for cause in [Outcome::Reset(9), Outcome::Reset(0), Outcome::Integrity] {
        let [mut client, mut server] = channel::<B>(&ends).await;
        let end = async move {
            match cause {
                Outcome::Reset(0) => drop(client),
                Outcome::Reset(code) => client.reset(code).unwrap(),
                _ => client.integrity_failed().unwrap(),
            }
        };
        let (part, ()) = B::within(join!(server.next(), end)).await;
        assert_matches!(part, Ok(Part::End(outcome)) if outcome == cause);
        assert_eq!(B::within(server.delivery()).await, Ok(cause));
    }
    ends.close().await;

    for closes in [false, true] {
        let ends = offering::<B>().await;
        let [mut client, mut server] = channel::<B>(&ends).await;
        let later = ChannelId::new(client.id().get() + 2).unwrap();
        let parent = &ends.at_server;
        let end = async { if closes { parent.close(0) } else { parent.retire() } };
        let waits = join!(client.next(), server.delivery(), parent.accept_channel(later), end);
        let (part, delivery, accepted, ended) = B::within(waits).await;
        assert_matches!(part, Ok(Part::End(Outcome::ParentEnd)));
        assert_eq!((delivery, ended), (Ok(Outcome::ParentEnd), Ok(())));
        accepted.unwrap_err();
        drop((client, server));
        ends.close().await;
    }
}

/// [NET Attached Channels], attachment: the endpoint refuses a TCP stream that does not prove one of
/// its channels before the deadline. It resets a stream with a false proof, so the end that opened
/// the channel learns it, for example when a load balancer chose another host.
pub(crate) async fn a_tcp_stream_that_proves_no_channel_of_the_endpoint_is_refused_and_its_opener_learns_it<
    B: Binding,
>() {
    let ends = offering::<B>().await;
    let [_silent, server] = B::tcp().await;
    let refused = attach::<B>(&ends, server, Duration::from_millis(50)).await;
    assert_eq!(refused.unwrap_err().kind(), Kind::Deadline);

    let [client, server] = B::tcp().await;
    drop(client);
    let refused = attach::<B>(&ends, server, PATIENCE).await;
    assert_eq!(refused.unwrap_err().kind(), Kind::Partial);

    let other = offering::<B>().await;
    let [client, server] = B::tcp().await;
    let mut foreign = open::<B>(&other, client).await;
    let refused = attach::<B>(&ends, server, PATIENCE).await;
    assert_eq!(refused.unwrap_err().kind(), Kind::Trust);
    assert_matches!(B::within(foreign.next()).await, Ok(Part::End(Outcome::PathFailed)));
    drop(foreign);
    ends.close().await;
    other.close().await;
}
