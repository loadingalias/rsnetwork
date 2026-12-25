//! The gRPC client of a binding against the two independent servers of `tests/grpc/run.sh`: the
//! interop service of gRPC on its C core, and bazel-remote on gRPC-Go. Each binding includes this
//! file.
//!
//! A message names its fields by their numbers in the `.proto` file of its service. No number here
//! is negative, so each integer type has the bytes of a `uint64`.

use core::net::{Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rscodec::protobuf::{self, Session, Writer};
use rscrypto::Sha256;
use rsnetwork::bind::client::{Http2, Spawn};
use rsnetwork::bind::grpc::Call;
use rsnetwork::buffer::{Buffer as _, Lease, WriteLoan};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::grpc::{Code, Piece, Reply, Request, Status};
use rsnetwork::value::{Authority, Field, Target};

use super::Clock;
use super::support::{PATIENCE, Transport};

/// The window of each stream of the client.
const WINDOW: usize = 65_535;

/// More than the bytes of the frames and of the TLS records of a blob of ten windows.
const FRAMING: usize = 8 * 1024;

const UNARY: &str = "/grpc.testing.TestService/UnaryCall";
const UPLOAD: &str = "/grpc.testing.TestService/StreamingInputCall";
const DOWNLOAD: &str = "/grpc.testing.TestService/StreamingOutputCall";
const DUPLEX: &str = "/grpc.testing.TestService/FullDuplexCall";
const WRITE: &str = "/google.bytestream.ByteStream/Write";

/// The cases of the gRPC interop suite, with its names and its values:
/// <https://github.com/grpc/grpc/blob/v1.86.1/doc/interop-test-descriptions.md>. The service has one
/// worker, so a call that the client left and did not reset stops the next case.
pub(crate) async fn interop<B: Spawn>(connect: impl AsyncFn(Transport, SocketAddr) -> Http2<B>) {
    for transport in [Transport::Plain, Transport::Tls] {
        let client = connect(transport, peer(8980, transport)).await;
        let empty = [encoded(|_| Ok(()))];
        let (replies, payloads) = ([31_415, 9, 2_653, 58_979], [27_182, 8, 1_828, 45_904]);

        // empty_unary, large_unary, client_streaming, and server_streaming.
        let (messages, status) = run(&client, "/grpc.testing.TestService/EmptyCall", &empty).await;
        assert_eq!((messages, status.code()), (vec![vec![]], Code::OK));
        let large = encoded(|out| {
            out.uint64(2, 314_159)?;
            payload(out, 3, 271_828)
        });
        let (messages, status) = run(&client, UNARY, core::slice::from_ref(&large)).await;
        assert_eq!((sizes(&messages), status.code()), (vec![314_159], Code::OK));
        let uploads = payloads.map(|size| encoded(|out| payload(out, 1, size)));
        let (messages, status) = run(&client, UPLOAD, &uploads).await;
        let total = encoded(|out| out.uint64(1, 74_922));
        assert_eq!((messages.concat(), status.code()), (total.bytes().to_vec(), Code::OK));
        let (messages, status) = run(&client, DOWNLOAD, &[duplex(&replies, 0)]).await;
        assert_eq!((sizes(&messages), status.code()), (replies.to_vec(), Code::OK));

        // ping_pong.
        let mut call = start(&client, DUPLEX, &[], PATIENCE).await.unwrap();
        for (size, sent) in replies.into_iter().zip(payloads) {
            call.send(&duplex(&[size], sent)).await.unwrap();
            assert_eq!(sizes(&[reply(&mut call).await.unwrap()]), [size]);
        }
        call.finish().await.unwrap();
        assert_eq!(reply(&mut call).await.unwrap_err().code(), Code::OK);

        // cancel_after_begin, cancel_after_first_response, and timeout_on_sleeping_server.
        drop(start(&client, UPLOAD, &[], 2 * PATIENCE).await.unwrap());
        let mut call = start(&client, DUPLEX, &[], 2 * PATIENCE).await.unwrap();
        call.send(&duplex(&[31_415], 27_182)).await.unwrap();
        assert_eq!(sizes(&[reply(&mut call).await.unwrap()]), [31_415]);
        drop(call);
        expires(&client, DUPLEX, &duplex(&[], 27_182), Duration::from_millis(1)).await;

        // status_code_and_message, special_status_message, and unimplemented_method.
        let text = "test status message";
        let special = "\t\ntest with whitespace\r\nand Unicode BMP ☺ and non-BMP 😈\t\n";
        for (method, text) in [(UNARY, text), (DUPLEX, text), (UNARY, special)] {
            let echo = |out: &mut Writer<'_>| {
                out.uint64(1, 2)?;
                out.string(2, text)
            };
            let (_, status) = run(&client, method, &[encoded(|out| out.message(7, echo))]).await;
            assert_eq!(status.code(), Code::UNKNOWN);
            assert!(status.message().eq(text.bytes()));
        }
        let (messages, status) = run(&client, "/grpc.testing.TestService/UnimplementedCall", &empty).await;
        assert_eq!((messages.len(), status.code()), (0, Code::UNIMPLEMENTED));

        // custom_metadata.
        let initial = Field::new(b"x-grpc-test-echo-initial", b"test_initial_metadata_value").unwrap();
        let trailing = Field::new(b"x-grpc-test-echo-trailing-bin", b"q6ur").unwrap();
        for (method, message) in [(UNARY, large), (DUPLEX, duplex(&[314_159], 271_828))] {
            let mut call = start(&client, method, &[initial, trailing], PATIENCE).await.unwrap();
            call.send_last(&message).await.unwrap();
            assert_eq!(sizes(&[reply(&mut call).await.unwrap()]), [314_159]);
            let status = reply(&mut call).await.unwrap_err();
            assert_eq!(status.fields().get(trailing.name()), Some(trailing));
            assert_eq!(call.head().unwrap().fields().get(initial.name()), Some(initial));
        }
        client.close().await.unwrap();
    }
}

/// The calls that a build cache makes to the Bazel Remote Execution API, against bazel-remote. A
/// proxy counts the bytes that the server sent, which shows how many bytes wait for the caller.
pub(crate) async fn cache<B: Spawn>(connect: impl AsyncFn(Transport, SocketAddr) -> Http2<B>) {
    for transport in [Transport::Plain, Transport::Tls] {
        let (address, sent) = counted(peer(8982, transport));
        let client = connect(transport, address).await;
        let call = async |method: &str, message: &Lease| {
            let method = format!("/build.bazel.remote.execution.v2.{method}");
            let (messages, status) = run(&client, &method, core::slice::from_ref(message)).await;
            (messages.concat(), status.code())
        };
        // A blob of ten windows, and a small one. The time makes them new for the cache.
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let blob: Vec<u8> = (nanos..).flat_map(u128::to_le_bytes).take(10 * WINDOW).collect();
        let small = &blob[..100];
        let digest = encoded(|out| {
            out.string(1, &hash(small))?;
            out.uint64(2, 100)
        });

        // The cache takes SHA-256 digests, and updates of its actions.
        let (reply, _) = call("Capabilities/GetCapabilities", &encoded(|_| Ok(()))).await;
        assert!(field(&reply, &[1, 1]).contains(&1));
        assert_eq!(field(&reply, &[1, 2]), encoded(|out| out.bool(1, true)).bytes());

        // An action: a miss, its update, and a hit.
        let get = encoded(|out| {
            out.bytes(2, digest.bytes())?;
            out.bool(3, true)
        });
        assert_eq!(call("ActionCache/GetActionResult", &get).await.1, Code::NOT_FOUND);
        let update = encoded(|out| {
            out.bytes(2, digest.bytes())?;
            out.message(3, |out| out.bytes(5, b"output"))
        });
        assert_eq!(call("ActionCache/UpdateActionResult", &update).await.1, Code::OK);
        let (reply, _) = call("ActionCache/GetActionResult", &get).await;
        assert_eq!(field(&reply, &[5]), b"output");

        // The small blob in batch calls. Each of the three messages names its digests in field 2.
        let named = encoded(|out| out.bytes(2, digest.bytes()));
        let (missing, _) = call("ContentAddressableStorage/FindMissingBlobs", &named).await;
        assert_eq!(missing, named.bytes());
        let update = encoded(|out| {
            out.message(2, |out| {
                out.bytes(1, digest.bytes())?;
                out.bytes(2, small)
            })
        });
        let (reply, _) = call("ContentAddressableStorage/BatchUpdateBlobs", &update).await;
        assert_eq!(
            (field(&reply, &[1, 1]), field(&reply, &[1, 2])),
            (digest.bytes(), &b""[..])
        );
        let (reply, _) = call("ContentAddressableStorage/BatchReadBlobs", &named).await;
        assert_eq!(field(&reply, &[1, 2]), small);

        // Two uploads of the blob. The server answers the second one before its end, because it has
        // the blob.
        let committed = encoded(|out| out.uint64(1, blob.len() as u64));
        for _ in 0..2 {
            let (messages, status) = run(&client, WRITE, &upload(&blob)).await;
            assert_eq!(
                (messages.concat(), status.code()),
                (committed.bytes().to_vec(), Code::OK)
            );
        }

        // The read of the blob. While its caller takes no byte, the server sends one window and
        // stops, and another stream goes on: its deadline ends an upload after 500 ms.
        let before = sent.load(Ordering::SeqCst);
        let mut read = start(&client, "/google.bytestream.ByteStream/Read", &[], PATIENCE)
            .await
            .unwrap();
        let name = format!("blobs/{}/{}", hash(&blob), blob.len());
        read.send_last(&encoded(|out| out.string(1, &name))).await.unwrap();
        expires(&client, WRITE, &upload(&blob[1..])[0], Duration::from_millis(500)).await;
        let arrived = || sent.load(Ordering::SeqCst) - before;
        assert!(arrived() >= WINDOW);
        let (mut taken, mut session) = (Vec::new(), None);
        let status = loop {
            assert!(arrived() <= taken.len() + WINDOW + FRAMING);
            match read.next().await.unwrap() {
                Piece::Message { bytes, rest } => {
                    let mut piece = bytes.bytes();
                    let message = session.get_or_insert_with(|| Session::new(piece.len() + rest as usize));
                    while let Some(part) = message.next(&mut piece).unwrap() {
                        assert_eq!(part.number(), 10);
                        taken.extend_from_slice(part.bytes().unwrap());
                    }
                    if rest == 0 {
                        session = None;
                    }
                }
                Piece::End(status) => break status,
            }
        };
        assert_eq!(status.code(), Code::OK);
        assert!(taken == blob);
        client.close().await.unwrap();
    }
}

/// The address of a server of the script: the next port has its TLS form.
fn peer(port: u16, transport: Transport) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port + u16::from(transport == Transport::Tls)))
}

/// A proxy of one connection to `server`: its address, and the count of the bytes that the server
/// sent.
fn counted(server: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&sent);
    thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut server = TcpStream::connect(server).unwrap();
        let (mut from, mut to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
        thread::spawn(move || std::io::copy(&mut from, &mut to));
        let mut bytes = [0; 16 * 1024];
        while let Ok(read @ 1..) = server.read(&mut bytes) {
            count.fetch_add(read, Ordering::SeqCst);
            client.write_all(&bytes[..read]).unwrap();
        }
    });
    (address, sent)
}

/// Starts a call of `method`, which ends after `time`.
async fn start<B: Spawn>(
    client: &Http2<B>,
    method: &str,
    metadata: &[Field<'_>],
    time: Duration,
) -> Result<Call<B>, Error> {
    let request = Request {
        authority: Authority::new(b"server.test").unwrap(),
        method: Target::new(method.as_bytes()).unwrap(),
        metadata,
        message_bytes: 4 << 20,
    };
    client.call(&request, Clock.deadline(time)).await
}

/// The next message of `call`, or its status.
async fn reply<B: Spawn>(call: &mut Call<B>) -> Result<Vec<u8>, Status> {
    let mut region = WriteLoan::new(Vec::with_capacity(1 << 20));
    match call.collect(&mut region).await.unwrap() {
        Reply::Message => Ok(region.filled().to_vec()),
        Reply::End(status) => Err(status),
    }
}

/// Sends `messages` to `method`, and gives each reply and the status. A server can answer before
/// the end of the request. Then a send fails, and the reads still give the answer.
async fn run<B: Spawn>(client: &Http2<B>, method: &str, messages: &[Lease]) -> (Vec<Vec<u8>>, Status) {
    let mut call = start(client, method, &[], PATIENCE).await.unwrap();
    let sent = async {
        for message in messages {
            call.send(message).await?;
        }
        call.finish().await
    };
    assert!(sent.await.err().is_none_or(|error| error.kind() == Kind::Partial));
    let mut replies = Vec::new();
    loop {
        match reply(&mut call).await {
            Ok(message) => replies.push(message),
            Err(status) => return (replies, status),
        }
    }
}

/// Sends `message` to `method`, which waits for one more, and checks that the call ends at its
/// deadline after `time`: here, or with the status of a server that was faster.
async fn expires<B: Spawn>(client: &Http2<B>, method: &str, message: &Lease, time: Duration) {
    let call = async {
        let mut call = start(client, method, &[], time).await?;
        call.send(message).await?;
        call.next().await
    };
    match call.await {
        Err(error) => assert_eq!(error.kind(), Kind::Deadline, "{error}"),
        Ok(Piece::End(status)) => assert_eq!(status.code(), Code::DEADLINE_EXCEEDED),
        Ok(Piece::Message { .. }) => panic!("a message came before the deadline"),
    }
}

/// The message that `write` writes.
fn encoded(write: impl FnOnce(&mut Writer<'_>) -> Result<(), protobuf::Error>) -> Lease {
    let mut bytes = vec![0; 1 << 19];
    let length = protobuf::write(&mut bytes, write).unwrap();
    bytes.truncate(length);
    Lease::from(bytes)
}

/// The bytes of the field at `path` of `message`, or no byte when it is absent. The last number of
/// the path names the field, and each number before it a message around it.
fn field<'a>(message: &'a [u8], path: &[u32]) -> &'a [u8] {
    path.iter().fold(message, |message, &number| {
        let mut fields = protobuf::read(message);
        while let Some(field) = fields.next().unwrap() {
            if field.number() == number {
                return field.bytes().unwrap();
            }
        }
        &[]
    })
}

/// Writes a `Payload` of `size` zeros as field `number`.
fn payload(out: &mut Writer<'_>, number: u32, size: usize) -> Result<(), protobuf::Error> {
    out.message(number, |out| out.bytes(2, &vec![0; size]))
}

/// The body size of the `Payload` of each reply.
fn sizes(replies: &[Vec<u8>]) -> Vec<usize> {
    replies.iter().map(|reply| field(reply, &[1, 2]).len()).collect()
}

/// A `StreamingOutputCallRequest`: it asks for a reply of each size, and has a payload of its own.
fn duplex(replies: &[usize], size: usize) -> Lease {
    encoded(|out| {
        for &reply in replies {
            out.message(2, |out| out.uint64(1, reply as u64))?;
        }
        payload(out, 3, size)
    })
}

/// The SHA-256 of `data` in hexadecimal.
fn hash(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest
        .iter()
        .fold(String::new(), |hash, byte| hash + &format!("{byte:02x}"))
}

/// The messages of a ByteStream upload of `data`, with at most one window of it in each.
fn upload(data: &[u8]) -> Vec<Lease> {
    let id = "2f1c5a0e-6a8e-4f0b-9d5e-0c7b3a9e4d21";
    let name = format!("uploads/{id}/blobs/{}/{}", hash(data), data.len());
    let parts = data.chunks(WINDOW).enumerate().map(|(index, part)| {
        encoded(|out| {
            out.string(1, &name)?;
            out.uint64(2, (index * WINDOW) as u64)?;
            out.bool(3, (index + 1) * WINDOW >= data.len())?;
            out.bytes(10, part)
        })
    });
    parts.collect()
}
