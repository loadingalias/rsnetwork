//! A server socket reads the frames of a client. The first byte of the input sets the size of each
//! received region, with zero for whole. The rest is the bytes after the opening request, and then
//! the client ends the stream.
//!
//! The run of the cut input must give the run of the whole input: the same messages, the same Close
//! frame, and the same end. Each message stays in its limit. The socket charges at most twice the
//! bytes that arrived and one record, and each charge returns. It sends whole pongs, and then at
//! most one Close frame. The pongs can differ: a later ping takes the place of one that waits.

#![no_main]

use core::alloc::Layout;
use core::num::{NonZeroU32, NonZeroU64};
use core::time::Duration;

use rsnetwork::buffer::{Buffer as _, Lease, Pool};
use rsnetwork::capacity::Budget;
use rsnetwork::drive::{self, Kind};
use rsnetwork::host::{Io, Wait};
use rsnetwork::server::{self, Http};
use rsnetwork::websocket::{Accept, Limits, Received};
use rsnetwork_fuzz::{Cut, ENDPOINT, NOW};

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let [cut, frames @ ..] = input else {
        return;
    };
    let whole = run(frames, Cut::Whole);
    let cut = Cut::from_byte(*cut);
    if cut != Cut::Whole {
        assert_eq!(run(frames, cut), whole, "a cut input changed the run");
    }
});

const ACCEPT: Accept<'static> = Accept {
    limits: Limits {
        message_bytes: 512,
        idle: Duration::MAX,
    },
    ..Accept::DEFAULT
};

const OPENING: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
    Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

/// The most bytes of the record that holds a message in its lease.
const RECORD: u64 = 256;

/// Each message, with whether it is a text, the Close frame of the server, and the end.
type Run = (Vec<(bool, Vec<u8>)>, Vec<u8>, Result<(), Kind>);

fn run(frames: &[u8], cut: Cut) -> Run {
    let now = NOW.expect("a time");
    let bytes = NonZeroU64::new(1 << 20).expect("not zero");
    let (budget, transport) = (Budget::new(bytes), Budget::new(bytes));
    let mut regions = Pool::new(&transport, NonZeroU32::MIN, Layout::new::<u8>()).expect("the budget admits the pool");
    let mut http = Http::plain(server::Limits::DEFAULT, now.domain(), &budget).expect("the budget admits the server");
    give(&mut http, OPENING);
    let request = http.request(now).expect("a valid request");
    let (stream, head) = request.expect("a whole request");
    let answer = ACCEPT.answer(&head);
    drop(head);
    let responded = http.respond(stream, &answer.response(&answer.fields()), now);
    assert_eq!(responded, Ok(true), "the output has room");
    take(&mut http, &mut regions);
    let mut socket = answer.socket(now).expect("the request opens a socket");

    let idle = budget.available();
    let (mut messages, mut sent, mut left) = (Vec::new(), Vec::new(), frames);
    let end = loop {
        let (region, after) = left.split_at(cut.take(left.len()));
        left = after;
        if region.is_empty() {
            http.end_input();
        } else {
            give(&mut http, region);
        }
        let next = loop {
            let next = socket.next(&mut (&mut http, stream), now);
            sent.extend(take(&mut http, &mut regions));
            match next {
                Ok(Some(Received::Message(message))) => {
                    assert!(
                        message.bytes().len() <= ACCEPT.limits.message_bytes,
                        "a message above the limit"
                    );
                    messages.push((message.as_text().is_some(), message.bytes().to_vec()));
                }
                Ok(None) if http.wait() == Wait::Now => {}
                next => break next,
            }
        };
        let arrived = (frames.len() - left.len()) as u64;
        assert!(
            idle - budget.available() <= 2 * arrived + RECORD,
            "a charge above the bytes that arrived"
        );
        match next {
            Ok(None) => assert!(!region.is_empty(), "the socket goes on after the end of the stream"),
            Ok(Some(_)) => break Ok(()),
            Err(error) => break Err(error.kind()),
        }
    };
    drop((http, socket));
    assert_eq!(
        budget.available(),
        budget.bound(),
        "the socket kept a charge after its drop"
    );
    (messages, close(&sent), end)
}

/// The Close frame in `sent`, which has only whole pongs before it, and nothing after it.
fn close(mut sent: &[u8]) -> Vec<u8> {
    while let [0x8a, length, rest @ ..] = sent {
        sent = rest.get(usize::from(*length)..).expect("a whole pong with no mask");
    }
    assert!(
        matches!(sent, [] | [0x88, 0]) || matches!(sent, [0x88, 2, _, _]),
        "the server sent another frame: {sent:x?}"
    );
    sent.to_vec()
}

fn give(http: &mut Http, bytes: &[u8]) {
    let received = drive::Received {
        region: Lease::from(bytes.to_vec()),
        endpoint: ENDPOINT,
        capacity: 1 << 16,
    };
    assert!(http.receive(received).is_ok(), "the connection takes the bytes");
}

fn take(http: &mut Http, regions: &mut Pool) -> Vec<u8> {
    let mut sent = Vec::new();
    while let Some(output) = http.output(regions) {
        sent.extend_from_slice(output.region.bytes());
        let len = output.region.initialized();
        http.ack(output.id, len).expect("the output is outstanding");
    }
    sent
}
