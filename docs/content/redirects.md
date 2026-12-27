# Follow redirects and send a request again

`rsnetwork::client::follow::Follow` holds one request across its redirects and its attempts. It
decides which redirect to follow, what the next request is, and when a failed request can go
again. It has no I/O: your host, or a binding, sends each request with the HTTP/1.1, HTTP/2, or
HTTP/3 client, under one `client::Operation`.

rsnetwork is in development. The rules are a policy of the core, with their
tests in `tests/client_follow.rs`. The [automatic client](#on-the-automatic-client) applies them
for you.

## Use the rules

1. Make one `Follow` for each request: `Follow::new(rules, scheme, &request, (body, replay),
   &budget)`. The target of the request is in the origin form, for example `/a/b?q`.
2. Before each new connection, call `admits(&addresses)` with the addresses of the authority. For
   a connection of a [pool](pool.md), call it with the address that `Pool::peer` gives. It applies
   your egress policy.
3. Send `follow.request()` to `follow.scheme()` and its authority. Send the body when
   `sends_body()` gives `true`. Send the request as
   [early data](http3.md#send-a-request-as-early-data) only while `replay()` gives `Replay::Early`.
4. At the response head, call `response(head.status(), head.fields(), &mut operation, now)`.
   - `Next::Done`: the response is the result.
   - `Next::Redirect`: leave the body of the response unread, and go to step 2.
   - `Next::Again`: the server answered `425 (Too Early)`. Leave the body of the response unread,
     and go to step 3 after the handshake.
5. When an attempt fails before its response head, call `again(error, &mut operation, now)`.
   `Ok(())` means: send the request again on another connection. Else give the error to the
   caller.

```rust
use core::num::{NonZeroU64, NonZeroUsize};

use rsnetwork::capacity::Budget;
use rsnetwork::client::follow::{Body, Follow, Next, Replay, Rules};
use rsnetwork::client::{Operation, Request};
use rsnetwork::time::{ClockDomain, Deadline, Instant, Suspend};
use rsnetwork::value::{Authority, Field, Method, Scheme, Status, Target};

let budget = Budget::new(NonZeroU64::new(1 << 20).expect("not zero"));
let at = |ms: u64| Instant::new(ClockDomain::new(1, Suspend::Pauses), ms * 1_000_000);
let mut operation = Operation::new(Deadline::at(at(5_000)), NonZeroUsize::new(4).expect("not zero"));
let fields = [Field::new(b"authorization", b"Bearer abc")?];
let request = Request {
    method: Method::GET,
    target: Target::new(b"/a/b")?,
    authority: Authority::new(b"example.com")?,
    fields: &fields,
    length: Some(0),
};
let mut follow = Follow::new(Rules::default(), Scheme::HTTPS, &request, (Body::Retained, Replay::Never), &budget)?;
// The server moves the resource to another origin: give the status and the fields of the head.
let location = Field::new(b"location", b"https://cdn.example/c")?;
assert_eq!(follow.response(Status::new(301)?, [location], &mut operation, at(10))?, Next::Redirect);
let next = follow.request();
assert_eq!((next.authority.as_bytes(), next.target.as_bytes()), (&b"cdn.example"[..], &b"/c"[..]));
// The credentials of the first origin stay there.
assert!(next.fields.is_empty());
```

The doctest of `client::follow` runs this example.

## On the automatic client

Give the `Follow` of each request to `bind::auto::Client::send(follow, &mut operation)`, for
example `rsnetwork_tokio::client::Client`. The client then does steps 2 to 5 for you:

- Before each new connection, it asks `admits` with each address that the connection can go to.
  For a pooled connection, it asks with the address of that connection. After a refusal, the
  connection stays in the pool for other requests. On a proxy route, `admits` gets the address of
  the origin only with local resolution.
- `Sent::response` follows each redirect, and gives the final head. The client asks the proxy
  policy again for the new origin.
- A failure before the response head, in `write`, `finish`, `informational`, or `response`,
  sends the request again on a connection of the pool or a new one, when `again` gives `Ok`.
- With `Body::Retained`, `Sent` keeps a clone of each region of the body that you write, at most
  64 regions, and writes them again for the next attempt. A clone of a `Lease` copies no byte.
  One more region refuses with `Kind::Overload`. `Sent` drops them at the final head.
- A body that ended with `finish_with_trailers` does not go again: the client keeps no copy of
  the trailers. A redirect that needs it refuses with `Kind::Unsupported`.
- With `Replay::Early`, a request with no body goes as early data when a new QUIC connection
  resumes a session. The TLS configuration needs `Resumption::Process(n)`, and `h3` as its only
  protocol. With `KeyExchange::Hybrid` in the policy, the request waits for the handshake, because
  the keys of early data come from the key exchange of an earlier connection.

The tests in `rsnetwork-tokio/tests/auto/redirects.rs` run each rule over loopback on Tokio:
the credentials that a redirect drops on the wire, an egress policy on a pooled connection, a
stream that a server refused at its shutdown, and a POST after a close, with and without
`Replay::Safe`.

## Redirects

A 301, 302, 303, 307, or 308 response with a `location` field is a redirect. The method follows
the Fetch standard, which RFC 9110, section 15.4, permits:

| Status | Next request |
| --- | --- |
| 301, 302 | POST becomes GET with no body. Each other method stays, with its body |
| 303 | Each method but GET and HEAD becomes GET with no body |
| 307, 308 | The method and the body stay |
| Each other status | No redirect: the response is the result |

- A change to GET drops the body, and the fields that describe it: `content-encoding`,
  `content-language`, `content-location`, and `content-type`.
- A redirect that keeps a `Body::OneShot` body is not followed, because the body cannot go again.
  The 307 or 308 response is the result, as in Go and reqwest.
- `location` resolves against the URI of the request now (RFC 3986, section 5.2): absolute,
  `//host/path`, `/path`, `?query`, and relative paths with `.` and `..`. A fragment drops.
- A location that is not a URI refuses with `Kind::Malformed`. A scheme other than `http` and
  `https` refuses with `Kind::Unsupported`.

## Credentials across origins

Give proxy credentials to the [proxy configuration](proxies.md). HTTP clients refuse `proxy-authorization` in application fields and trailers.
On each redirect, send the new request through the same automatic client. It asks the policy for the new route.

A redirect to another origin drops `authorization`, `cookie`, `proxy-authorization`, and each
field of `Rules::sensitive`. A change to the scheme, host, or port changes the origin.
The client keeps these fields out of later requests, even after a redirect back to the first origin.
The client ignores ASCII case in all field names, including `Location` and the names in `Rules::sensitive`.

## Limits and downgrades

| Field of `Rules` | Default | Meaning |
| --- | --- | --- |
| `redirects_max` | 10 | The redirects of one request. One more refuses with `Kind::Overload`. With 0, a redirect is the result |
| `downgrade` | `Downgrade::Refuse` | A redirect from `https` to `http` refuses with `Kind::Trust`. `Downgrade::Allow` follows it |
| `sensitive` | none | More field names that a redirect to another origin drops |
| `egress` | none | Your egress policy, as below |

Each redirect also spends one work unit of the `Operation`, and the deadline of the operation
covers each request. A loop thus ends at the first limit that it reaches.

Migration from reqwest and Go: both follow a redirect from `https` to `http` by default. Set
`downgrade: Downgrade::Allow` to keep that behavior.

## The egress policy

`Rules::egress` is a function of your application: `Fn(Scheme, Authority, &[SocketAddr]) -> bool + Sync`,
so a request can move between threads.
It gives `false` for a destination that a request must not reach, for example an internal host
(server-side request forgery).

- At each redirect, `response` asks it with no address, before the lookup.
- Before each new connection, `admits(&addresses)` asks it with the addresses of the authority.
  Call it after each lookup, so a name that resolves to an internal address refuses.
- For a pooled connection, `admits` asks it with the address of the connection. A request with
  another policy, or with none, can have made that connection.

A refusal is `Kind::Trust`.

## Send a request again

`again` decides after a failure of an attempt before its response head. Call it after the call
of the attempt gave the error, so two attempts of one request never run at one time.

| Failure | Goes again when |
| --- | --- |
| `client::UNPROCESSED`: the server reset the stream with `REFUSED_STREAM` or `H3_REQUEST_REJECTED` | The body can go again |
| `client::UNPROCESSED_AFTER_GOAWAY`: a GOAWAY named a stream below the request | The body can go again. Use a new connection |
| `Kind::Uncertain`: the connection ended, or the stream reset, before the response head | `Replay::Safe` or `Replay::Early`, and the body can go again |
| Each other failure | Never |

`response` gives `Next::Again` for a `425` answer to a request with `Replay::Early`, when the body
can go again. The request then goes one more time, and never again as early data.

The body can go again when it is `Body::Retained`, or when the request has no body. A
`Body::OneShot` body never goes again: the client does not keep a copy to make a retry possible.
Each attempt spends one work unit of the operation. With no work left, `again` gives the failure.

Choose the mark by the harm of a second copy:

| Mark | Permits | Example |
| --- | --- | --- |
| `Replay::Never` | No second copy | A POST that makes an order |
| `Replay::Safe` | A second copy from the client, before the call ends | A PUT of the same value |
| `Replay::Early` | Also early data, which **an attacker can replay at any later time** | A GET |

## Errors

| Call | Refusal |
| --- | --- |
| `Follow::new` | `Kind::Misuse`: the target is not in the origin form. `Kind::Overload`: the budget refused |
| `response` | `Kind::Overload`: more than `redirects_max` redirects, no work left, or the budget refused. `Kind::Malformed`: the location is not a URI. `Kind::Unsupported`: another scheme. `Kind::Trust`: a downgrade, or a destination that the egress policy refuses. `Kind::Deadline`: the operation reached its deadline |
| `admits` | `Kind::Trust`: the egress policy refused the destination |
| `again` | The failure of the attempt, when the request does not go again |
