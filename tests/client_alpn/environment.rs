//! The routes of the proxy variables. Each expected route comes from curl's manual and
//! everything.curl.dev, or, where a comment says so, from the curl 8.24 source rule that the N520
//! task records.

use std::ffi::OsString;
use std::sync::Arc;

use rsnetwork::buffer::Buffer as _;
use rsnetwork::client::Request;
use rsnetwork::client::proxy::{Plaintext, Policy, Proxy, Resolution, from_env};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::host::Io;
use rsnetwork::time::Deadline;
use rsnetwork::value::{Authority, Method, Scheme, Target};

use super::{CLIENT, at, budget, client_config, own_regions};

/// The variables of one case: each name and value.
type Vars<'a> = &'a [(&'a str, &'a str)];

fn policy(vars: Vars<'_>, plaintext: Plaintext) -> Result<Arc<Policy>, Error> {
    let vars = vars
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
    from_env(vars, plaintext, Some(&client_config(&budget())), &budget())
}

/// The bytes that `client` sent.
fn sent(client: &mut impl Io) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(output) = client.output(&mut own_regions()) {
        bytes.extend_from_slice(output.region.bytes());
        client.ack(output.id, output.region.initialized()).unwrap();
    }
    bytes
}

/// An HTTP proxy over TLS refuses a plaintext client, and a SOCKS5 proxy sends its greeting
/// at once.
fn kind(proxy: &Proxy) -> &'static str {
    let origin = Authority::new(b"192.0.2.1").unwrap();
    match proxy.http1((origin, None), CLIENT, Deadline::at(at(500)), &budget()) {
        Err(_) => "https",
        Ok(mut client) => match (sent(&mut client).first(), proxy.resolution()) {
            (None, _) => "http",
            (Some(_), Resolution::Local) => "socks5",
            (Some(_), Resolution::Proxy) => "socks5h",
        },
    }
}

/// The kind and endpoint of the proxy of `authority`, or `direct`.
fn route(policy: &Arc<Policy>, scheme: Scheme<'_>, authority: &str) -> String {
    match policy(scheme, Authority::new(authority.as_bytes()).unwrap()).unwrap() {
        None => "direct".to_owned(),
        Some(proxy) => format!("{} {}", kind(&proxy), proxy.endpoint().as_bytes().escape_ascii()),
    }
}

#[test]
fn each_origin_takes_the_variable_that_curl_documents() {
    let cases: [(Vars<'_>, &str, &str); 10] = [
        (&[("http_proxy", "h.test:1")], "http h.test:1", "direct"),
        // curl reads http_proxy in lowercase only.
        (&[("HTTP_PROXY", "h.test:1")], "direct", "direct"),
        (&[("https_proxy", "s.test:2")], "direct", "http s.test:2"),
        (&[("HTTPS_PROXY", "s.test:3")], "direct", "http s.test:3"),
        (
            &[("https_proxy", "s.test:2"), ("HTTPS_PROXY", "s.test:3")],
            "direct",
            "http s.test:2",
        ),
        (&[("ALL_PROXY", "a.test:4")], "http a.test:4", "http a.test:4"),
        (
            &[("all_proxy", "a.test:4"), ("ALL_PROXY", "b.test:5")],
            "http a.test:4",
            "http a.test:4",
        ),
        (
            &[("http_proxy", "h.test:1"), ("all_proxy", "a.test:4")],
            "http h.test:1",
            "http a.test:4",
        ),
        // curl 8.24's source: an empty variable counts as unset.
        (
            &[("https_proxy", ""), ("HTTPS_PROXY", "s.test:3")],
            "direct",
            "http s.test:3",
        ),
        (
            &[("http_proxy", ""), ("all_proxy", "a.test:4")],
            "http a.test:4",
            "http a.test:4",
        ),
    ];
    for (vars, http, https) in cases {
        let policy = policy(vars, Plaintext::Refuse).unwrap();
        let routes = [Scheme::HTTP, Scheme::HTTPS].map(|scheme| route(&policy, scheme, "example.com"));
        assert_eq!(routes, [http, https], "{vars:?}");
    }
}

#[test]
fn a_proxy_url_gives_its_kind_default_port_and_decoded_credentials() {
    for (url, expected) in [
        ("proxy.test", "http proxy.test:1080"),
        ("http://proxy.test:3128/", "http proxy.test:3128"),
        ("https://proxy.test", "https proxy.test:443"),
        ("socks5://proxy.test", "socks5 proxy.test:1080"),
        ("socks5h://proxy.test:9050", "socks5h proxy.test:9050"),
        ("[::1]:3128", "http [::1]:3128"),
    ] {
        let policy = policy(&[("all_proxy", url)], Plaintext::Refuse).unwrap();
        assert_eq!(route(&policy, Scheme::HTTP, "example.com"), expected, "{url}");
    }
    let policy = policy(
        &[("http_proxy", "http://u%40x:p%3aq@proxy.test:3128")],
        Plaintext::Allow,
    )
    .unwrap();
    let authority = Authority::new(b"example.com").unwrap();
    let proxy = policy(Scheme::HTTP, authority).unwrap().unwrap();
    let deadline = Deadline::at(at(500));
    let mut client = proxy.http1((authority, None), CLIENT, deadline, &budget()).unwrap();
    let request = Request {
        method: Method::GET,
        target: Target::new(b"/").unwrap(),
        authority,
        fields: &[],
        length: Some(0),
    };
    assert_eq!(client.send(&request, deadline, at(0)), Ok(true));
    // Base64 of `u@x:p:q`.
    let expected =
        b"GET http://example.com/ HTTP/1.1\r\nhost: example.com\r\nproxy-authorization: Basic dUB4OnA6cQ==\r\n\r\n";
    assert_eq!(sent(&mut client), expected);
}

#[test]
fn a_variable_that_the_client_cannot_use_refuses_and_names_only_the_variable() {
    for (var, plaintext, kind) in [
        (
            ("all_proxy", "socks4://p.test:1080"),
            Plaintext::Allow,
            Kind::Unsupported,
        ),
        (("HTTPS_PROXY", "ftp://p.test"), Plaintext::Allow, Kind::Misuse),
        (
            ("all_proxy", "socks5h://localhost/run/socks.sock"),
            Plaintext::Allow,
            Kind::Unsupported,
        ),
        (
            ("http_proxy", "http://u:hunter2@p.test:3128"),
            Plaintext::Refuse,
            Kind::Misuse,
        ),
        (
            ("ALL_PROXY", "socks5://u:hunter2@p.test"),
            Plaintext::Refuse,
            Kind::Misuse,
        ),
        (("http_proxy", "http://u:%zz@p.test"), Plaintext::Allow, Kind::Misuse),
    ] {
        let error = policy(&[var], plaintext).err().unwrap();
        let shown = format!("{error} {error:?}");
        assert_eq!(error.kind(), kind, "{var:?}");
        assert!(shown.contains(var.0) && !shown.contains("hunter2"), "{shown}");
    }
    // An https proxy protects its credentials, and it needs its own TLS configuration.
    policy(&[("https_proxy", "https://u:pq@p.test")], Plaintext::Refuse).unwrap();
    let vars = [(OsString::from("https_proxy"), OsString::from("https://p.test"))];
    let error = from_env(vars, Plaintext::Refuse, None, &budget()).err().unwrap();
    assert_eq!(error.kind(), Kind::Misuse);
}

#[test]
fn no_proxy_sends_the_hosts_that_curl_documents_directly() {
    let none: &[&str] = &[];
    for (list, direct, proxied) in [
        ("*", &["example.com", "192.0.2.1"][..], none),
        (
            ".example.com",
            &["www.example.com", "home.example.com"],
            &["nonexample.com"],
        ),
        (
            "local.com",
            &["local.com", "local.com:80", "www.local.com"],
            &["www.notlocal.com"],
        ),
        (
            "direct.example.com",
            &["direct.example.com"],
            &["somewhere.example.com"],
        ),
        ("192.168.0.0/16", &["192.168.1.2"], &["192.169.0.1", "example.com"]),
        ("::1", &["[::1]"], &["[::2]"]),
        ("fd00::/8", &["[fd12::1]"], &["[fe80::1]"]),
        // curl 8.24's source, for the rules that the manual leaves open.
        (".example.com", &["example.com"], none),
        ("LOCAL.COM.", &["www.local.com"], none),
        ("a.test , b.test", &["a.test", "b.test"], none),
        ("a.test b.test", &["a.test"], &["b.test"]),
        ("*,a.test", &["a.test"], &["x.test"]),
        ("localhost:8080,[::1]", none, &["localhost", "[::1]"]),
        ("10.0.0.1,0.0.0.0/0", &["203.0.113.9", "10.0.0.1"], &["[::1]"]),
    ] {
        let vars = [("all_proxy", "p.test:1080"), ("no_proxy", list)];
        let policy = policy(&vars, Plaintext::Refuse).unwrap();
        for (hosts, expected) in [(direct, "direct"), (proxied, "http p.test:1080")] {
            for host in hosts {
                assert_eq!(route(&policy, Scheme::HTTPS, host), expected, "{list:?} {host}");
            }
        }
    }
    let vars = [
        ("all_proxy", "p.test:1080"),
        ("no_proxy", "a.test"),
        ("NO_PROXY", "b.test"),
    ];
    let policy = policy(&vars, Plaintext::Refuse).unwrap();
    let routes = ["a.test", "b.test"].map(|host| route(&policy, Scheme::HTTP, host));
    assert_eq!(routes, ["direct", "http p.test:1080"]);
}
