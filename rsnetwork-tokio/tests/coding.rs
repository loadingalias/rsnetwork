//! HTTP content coding through the body path of a real exchange (N611): a gzip vector of CPython
//! goes in pieces over HTTP/1.1, and the client decodes each received part into short outputs.
#![cfg(test)]
#![cfg(feature = "coding")]

#[expect(
    dead_code,
    reason = "these cases need only the listener, the plain connections, and the runtimes"
)]
mod support;

use rsnetwork::body::{Outcome, Part};
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::coding::{Coding, Decoder, Error, Limits, Status};
use rsnetwork::server::Response;
use rsnetwork::value::{Field, Status as Code};
use rsnetwork_tokio::Clock;
use support::{PATIENCE, Transport, get, on_each_runtime};

const TEXT: &[u8] = include_bytes!("../../tests/fixtures/coding/text.txt");
const GZIP: &[u8] = include_bytes!("../../tests/fixtures/coding/text.gz");

#[test]
fn a_gzip_body_decodes_from_its_received_parts_and_a_coded_range_never_decodes() {
    on_each_runtime(|| async {
        let (listener, address) = support::listener().await;
        tokio::spawn(async move {
            let mut server = support::server(Transport::Plain, &listener).await;
            let gzip = [Field::new(b"content-encoding", b"gzip").unwrap()];
            for status in [200, 206] {
                let mut exchange = server.request().await.unwrap().expect("a request");
                let length = if status == 200 { GZIP.len() } else { 100 };
                let response = Response {
                    status: Code::new(status).unwrap(),
                    fields: &gzip,
                    length: Some(length as u64),
                };
                exchange.respond(&response).await.unwrap();
                for piece in GZIP[..length].chunks(7) {
                    exchange.write(&Lease::from(piece.to_vec())).await.unwrap();
                }
                exchange.finish().await.unwrap();
            }
            server.close().await.unwrap();
        });
        let mut client = support::client(Transport::Plain, address).await;
        client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        let head = client.response().await.unwrap();
        let coding = Coding::of_response(&head).unwrap().expect("a coded body");
        let mut decoder = Decoder::new(coding, Limits::DEFAULT, &support::budget()).unwrap();
        let (mut decoded, mut output) = (Vec::new(), [0; 5]);
        let outcome = loop {
            match client.next().await.unwrap() {
                Part::Data(part) => {
                    let mut input = part.bytes();
                    loop {
                        let progress = decoder.decode(input, &mut output).unwrap();
                        decoded.extend_from_slice(&output[..progress.written]);
                        input = &input[progress.read..];
                        if progress.status != Status::Output && input.is_empty() {
                            break;
                        }
                    }
                }
                Part::End(outcome) => break outcome,
            }
        };
        assert!(matches!(outcome, Outcome::Complete(None)), "{outcome:?}");
        assert_eq!(decoder.finish(), Ok(()));
        assert!(decoded == TEXT);
        // A range of a coded body is a part of its coded stream.
        client.send(&get(b"/"), Clock.deadline(PATIENCE)).await.unwrap();
        let head = client.response().await.unwrap();
        assert_eq!(Coding::of_response(&head), Err(Error::Range));
        client.close().await.unwrap();
    });
}
