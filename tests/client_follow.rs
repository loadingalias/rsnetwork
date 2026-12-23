//! The redirect and replay rules of a request (N507), with no I/O. The HTTP/1.1 client gives its
//! failure to these rules in `tests/client.rs`, and the HTTP/2 and HTTP/3 clients give
//! `client::UNPROCESSED` and `client::UNPROCESSED_AFTER_GOAWAY` in their own tests.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::assert_matches;

use rsnetwork::capacity::Budget;
use rsnetwork::client::follow::{Body, Downgrade, Follow, Next, Replay, Rules};
use rsnetwork::client::{Operation, Request, UNPROCESSED, UNPROCESSED_AFTER_GOAWAY};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::time::Deadline;
use rsnetwork::value::{Authority, Field, Method, Scheme, Status, Target};

#[expect(dead_code, reason = "each test file uses some of the fixtures")]
mod fixtures;
use fixtures::{at, budget};

fn operation(work: usize) -> Operation {
    Operation::new(Deadline::at(at(60_000)), NonZeroUsize::new(work).unwrap())
}

fn request<'a>(method: Method<'a>, target: &'a [u8], fields: &'a [Field<'a>], length: Option<u64>) -> Request<'a> {
    Request {
        method,
        target: Target::new(target).unwrap(),
        authority: Authority::new(b"server.test").unwrap(),
        fields,
        length,
    }
}

fn start<'a>(rules: Rules<'a>, request: &Request<'a>, body: Body, budget: &Budget) -> Follow<'a> {
    Follow::new(rules, Scheme::HTTPS, request, (body, Replay::Never), budget).unwrap()
}

/// The answer to `follow` of a response with `status` and the location `location`.
fn redirect(follow: &mut Follow<'_>, status: u16, location: &[u8], operation: &mut Operation) -> Result<Next, Error> {
    let field = Field::new(b"Location", location).unwrap();
    follow.response(Status::new(status).unwrap(), [field], operation, at(1))
}

/// The URI of the request now, and the names of its fields.
fn now(follow: &Follow<'_>) -> (String, Vec<String>) {
    let request = follow.request();
    let uri = [
        follow.scheme().as_bytes(),
        b"://",
        request.authority.as_bytes(),
        request.target.as_bytes(),
    ]
    .concat();
    let names = request
        .fields
        .iter()
        .map(|field| String::from_utf8_lossy(field.name()).into_owned());
    (String::from_utf8(uri).unwrap(), names.collect())
}

#[test]
fn a_redirect_to_another_origin_drops_the_credentials_and_they_never_come_back() {
    let fields = [
        Field::new(b"Authorization", b"Bearer abc").unwrap(),
        Field::new(b"cookie", b"id=1").unwrap(),
        Field::new(b"PROXY-Authorization", b"Basic eDp5").unwrap(),
        Field::new(b"x-api-key", b"k").unwrap(),
        Field::new(b"accept", b"*/*").unwrap(),
    ];
    let get = request(Method::GET, b"/a", &fields, Some(0));
    let rules = Rules {
        sensitive: &[b"X-Api-Key"],
        ..Rules::default()
    };
    let (budget, mut operation) = (budget(), operation(8));
    let mut follow = start(rules, &get, Body::Retained, &budget);
    let all = ["Authorization", "cookie", "PROXY-Authorization", "x-api-key", "accept"].map(String::from);
    // The same origin, also with another case and with the default port, keeps each field.
    for location in [&b"/b"[..], b"HTTPS://SERVER.test:443/c"] {
        assert_eq!(redirect(&mut follow, 302, location, &mut operation), Ok(Next::Redirect));
        assert_eq!(now(&follow).1, all);
    }
    // Another port is another origin.
    assert_eq!(
        redirect(&mut follow, 302, b"https://server.test:8443/d", &mut operation),
        Ok(Next::Redirect)
    );
    assert_eq!(
        now(&follow),
        ("https://server.test:8443/d".into(), vec!["accept".into()])
    );
    // A redirect back to the first origin does not bring them back.
    assert_eq!(
        redirect(&mut follow, 302, b"https://server.test/e", &mut operation),
        Ok(Next::Redirect)
    );
    assert_eq!(now(&follow).1, ["accept"]);
}

#[test]
fn the_status_decides_the_method_and_the_body_of_the_next_request() {
    let fields = [
        Field::new(b"Content-Type", b"text/plain").unwrap(),
        Field::new(b"accept", b"*/*").unwrap(),
    ];
    let budget = budget();
    let next = |method, status, body| {
        let sent = request(method, b"/form", &fields, Some(5));
        let mut follow = start(Rules::default(), &sent, body, &budget);
        let answer = redirect(&mut follow, status, b"/done", &mut operation(2)).unwrap();
        let request = follow.request();
        (
            answer,
            request.method == Method::GET,
            request.length,
            request.fields.len(),
        )
    };
    let (post, put, head) = (Method::POST, Method::PUT, Method::HEAD);
    // 301 and 302 change POST to GET, with no body and no field of the body.
    for status in [301, 302] {
        assert_eq!(next(post, status, Body::OneShot), (Next::Redirect, true, Some(0), 1));
        assert_eq!(next(put, status, Body::Retained), (Next::Redirect, false, Some(5), 2));
    }
    // 303 changes each method but GET and HEAD to GET.
    assert_eq!(next(put, 303, Body::OneShot), (Next::Redirect, true, Some(0), 1));
    assert_eq!(next(head, 303, Body::Retained), (Next::Redirect, false, Some(5), 2));
    // 307 and 308 keep the method and the body, which must go again.
    for status in [307, 308] {
        assert_eq!(next(post, status, Body::Retained), (Next::Redirect, false, Some(5), 2));
        assert_eq!(next(post, status, Body::OneShot), (Next::Done, false, Some(5), 2));
    }
    // Each other status is the result, also with a location.
    for status in [200, 300, 304, 305, 306, 404] {
        assert_eq!(next(post, status, Body::Retained).0, Next::Done, "{status}");
    }
    // A redirect with no location is the result.
    let sent = request(Method::GET, b"/", &[], Some(0));
    let mut follow = start(Rules::default(), &sent, Body::Retained, &budget);
    let no_location = follow.response(Status::new(302).unwrap(), [], &mut operation(2), at(1));
    assert_eq!(no_location, Ok(Next::Done));
}

#[test]
fn a_location_resolves_against_the_uri_of_the_request() {
    // RFC 3986, sections 5.4.1 and 5.4.2, with the base `http://a/b/c/d;p?q`. A fragment drops,
    // and an empty path is `/`.
    let cases: [(&[u8], &str); 34] = [
        (b"g", "http://a/b/c/g"),
        (b"./g", "http://a/b/c/g"),
        (b"g/", "http://a/b/c/g/"),
        (b"/g", "http://a/g"),
        (b"//g", "http://g/"),
        (b"?y", "http://a/b/c/d;p?y"),
        (b"g?y", "http://a/b/c/g?y"),
        (b"#s", "http://a/b/c/d;p?q"),
        (b"g#s", "http://a/b/c/g"),
        (b"g?y#s", "http://a/b/c/g?y"),
        (b";x", "http://a/b/c/;x"),
        (b"g;x", "http://a/b/c/g;x"),
        (b"", "http://a/b/c/d;p?q"),
        (b".", "http://a/b/c/"),
        (b"./", "http://a/b/c/"),
        (b"..", "http://a/b/"),
        (b"../", "http://a/b/"),
        (b"../g", "http://a/b/g"),
        (b"../..", "http://a/"),
        (b"../../", "http://a/"),
        (b"../../g", "http://a/g"),
        (b"../../../g", "http://a/g"),
        (b"../../../../g", "http://a/g"),
        (b"/./g", "http://a/g"),
        (b"/../g", "http://a/g"),
        (b"g.", "http://a/b/c/g."),
        (b".g", "http://a/b/c/.g"),
        (b"g..", "http://a/b/c/g.."),
        (b"..g", "http://a/b/c/..g"),
        (b"./../g", "http://a/b/g"),
        (b"./g/.", "http://a/b/c/g/"),
        (b"g/./h", "http://a/b/c/g/h"),
        (b"g/../h", "http://a/b/c/h"),
        (b"http://g/x/../y", "http://g/y"),
    ];
    let budget = budget();
    let base = Request {
        authority: Authority::new(b"a").unwrap(),
        ..request(Method::GET, b"/b/c/d;p?q", &[], Some(0))
    };
    for (location, expected) in cases {
        let mut follow = Follow::new(
            Rules::default(),
            Scheme::HTTP,
            &base,
            (Body::Retained, Replay::Never),
            &budget,
        )
        .unwrap();
        let answer = redirect(&mut follow, 302, location, &mut operation(2));
        assert_eq!(answer, Ok(Next::Redirect), "{}", String::from_utf8_lossy(location));
        assert_eq!(now(&follow).0, expected, "{}", String::from_utf8_lossy(location));
    }
    // A location that is not a URI, and another scheme, refuse.
    for (location, kind) in [
        (&b"https://user@evil.test/"[..], Kind::Malformed),
        (b"g h", Kind::Malformed),
        (b"g:h", Kind::Malformed),
        (b"ftp://a/b", Kind::Unsupported),
    ] {
        let mut follow = Follow::new(
            Rules::default(),
            Scheme::HTTP,
            &base,
            (Body::Retained, Replay::Never),
            &budget,
        )
        .unwrap();
        let answer = redirect(&mut follow, 302, location, &mut operation(2)).map_err(|error| error.kind());
        assert_eq!(answer, Err(kind), "{}", String::from_utf8_lossy(location));
    }
}

#[test]
fn a_downgrade_a_refused_destination_and_a_loop_each_refuse() {
    let budget = budget();
    let get = request(Method::GET, b"/", &[], Some(0));
    let kind = |rules, location: &[u8], work| {
        let mut follow = start(rules, &get, Body::Retained, &budget);
        redirect(&mut follow, 302, location, &mut operation(work)).map_err(|error| error.kind())
    };
    // A redirect from https to http refuses, unless the caller allows it.
    assert_eq!(kind(Rules::default(), b"http://server.test/", 2), Err(Kind::Trust));
    let allow = Rules {
        downgrade: Downgrade::Allow,
        ..Rules::default()
    };
    assert_eq!(kind(allow, b"http://server.test/", 2), Ok(Next::Redirect));
    // The egress policy refuses a destination at the redirect, and at each connection with its
    // addresses.
    let policy = |_: Scheme<'_>, authority: Authority<'_>, addresses: &[SocketAddr]| {
        authority.as_bytes() != b"internal.test" && addresses.iter().all(|address| !address.ip().is_loopback())
    };
    let egress = Rules {
        egress: Some(&policy),
        ..Rules::default()
    };
    assert_eq!(kind(egress, b"https://internal.test/", 2), Err(Kind::Trust));
    let mut follow = start(egress, &get, Body::Retained, &budget);
    assert_eq!(
        redirect(&mut follow, 302, b"https://public.test/", &mut operation(2)),
        Ok(Next::Redirect)
    );
    assert_eq!(follow.admits(&["203.0.113.7:443".parse().unwrap()]), Ok(()));
    let loopback = follow.admits(&["127.0.0.1:443".parse().unwrap()]);
    assert_eq!(loopback.map_err(|error| error.kind()), Err(Kind::Trust));
    // A loop stops after 10 redirects, and each one spends a work unit of the operation.
    let mut follow = start(Rules::default(), &get, Body::Retained, &budget);
    let mut work = operation(20);
    for _ in 0..10 {
        assert_eq!(redirect(&mut follow, 302, b"/", &mut work), Ok(Next::Redirect));
    }
    assert_eq!(work.remaining(), 10);
    assert_matches!(redirect(&mut follow, 302, b"/", &mut work), Err(error) if error.kind() == Kind::Overload);
    // The work of the operation also ends them.
    let mut follow = start(Rules::default(), &get, Body::Retained, &budget);
    let mut spent = operation(1);
    assert_eq!(redirect(&mut follow, 302, b"/a", &mut spent), Ok(Next::Redirect));
    assert_matches!(redirect(&mut follow, 302, b"/b", &mut spent), Err(error) if error.kind() == Kind::Overload);
    // With no redirect allowed, the redirect is the result.
    let none = Rules {
        redirects_max: 0,
        ..Rules::default()
    };
    assert_eq!(kind(none, b"/", 2), Ok(Next::Done));
}

#[test]
fn a_425_answer_sends_only_an_early_request_again_one_time_and_not_as_early_data() {
    let budget = budget();
    let get = request(Method::GET, b"/", &[], Some(0));
    let query = request(Method::POST, b"/query", &[], Some(5));
    let answer = |follow: &mut Follow<'_>, operation: &mut Operation| {
        follow.response(Status::new(425).unwrap(), [], operation, at(1))
    };
    for (request, body, replay, again) in [
        (&get, Body::OneShot, Replay::Early, true),
        (&query, Body::Retained, Replay::Early, true),
        (&query, Body::OneShot, Replay::Early, false),
        (&get, Body::Retained, Replay::Safe, false),
        (&get, Body::Retained, Replay::Never, false),
    ] {
        let mut follow = Follow::new(Rules::default(), Scheme::HTTPS, request, (body, replay), &budget).unwrap();
        let (mut work, first) = (operation(2), if again { Next::Again } else { Next::Done });
        assert_eq!(answer(&mut follow, &mut work), Ok(first), "{body:?} {replay:?}");
        assert_eq!(follow.replay(), if again { Replay::Safe } else { replay });
        // The new attempt spends a work unit, and a second 425 is the result.
        assert_eq!(work.remaining(), if again { 1 } else { 2 });
        assert_eq!(answer(&mut follow, &mut work), Ok(Next::Done));
    }
    // With no work left, the answer is the result.
    let marked = (Body::Retained, Replay::Early);
    let mut follow = Follow::new(Rules::default(), Scheme::HTTPS, &get, marked, &budget).unwrap();
    let mut spent = operation(1);
    drop(spent.attempt(at(1)).unwrap());
    assert_eq!(answer(&mut follow, &mut spent), Ok(Next::Done));
}

#[test]
fn a_request_that_the_server_did_not_process_goes_again_with_no_mark_and_never_with_a_one_shot_body() {
    let budget = budget();
    let post = request(Method::POST, b"/orders", &[], Some(5));
    let empty = request(Method::POST, b"/orders", &[], Some(0));
    let uncertain = Error::new(Kind::Uncertain, "the server reset the stream before the response");
    let malformed = Error::new(Kind::Malformed, "the server sent a malformed response");
    let cases = [
        (UNPROCESSED, &post, Body::Retained, Replay::Never, true),
        (UNPROCESSED_AFTER_GOAWAY, &post, Body::Retained, Replay::Never, true),
        (UNPROCESSED, &post, Body::OneShot, Replay::Safe, false),
        // A one-shot body of no byte has nothing to lose.
        (UNPROCESSED, &empty, Body::OneShot, Replay::Never, true),
        (uncertain, &post, Body::Retained, Replay::Never, false),
        (uncertain, &post, Body::Retained, Replay::Safe, true),
        (uncertain, &post, Body::Retained, Replay::Early, true),
        (uncertain, &post, Body::OneShot, Replay::Safe, false),
        (malformed, &post, Body::Retained, Replay::Safe, false),
    ];
    for (error, request, body, replay, again) in cases {
        let follow = Follow::new(Rules::default(), Scheme::HTTPS, request, (body, replay), &budget).unwrap();
        let mut work = operation(1);
        let expected = if again { Ok(()) } else { Err(error) };
        assert_eq!(
            follow.again(error, &mut work, at(1)),
            expected,
            "{error:?} {body:?} {replay:?}"
        );
        // Each attempt spends a work unit: with none left, the failure goes to the caller.
        assert_eq!(follow.again(error, &mut work, at(1)), Err(error));
    }
}
