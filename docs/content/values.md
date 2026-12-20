# Checked HTTP values

The `rsnetwork::value` module holds the checked values of HTTP: methods, request targets,
statuses, field lines, authorities, and schemes. Each constructor checks bytes against the grammar
of RFC 9110, RFC 9112, and RFC 3986. It refuses the bytes, or it gives a view of the same bytes.
A constructor allocates nothing, so a refusal comes before any allocation.

The parsers of the core make their values with the same rules. Thus a value from a parser needs
no second check. Use the constructors for values that your own code makes, and for values from a
source that the core did not parse.

rsnetwork is in development and has no release.

## Example

The code runs in a function that returns `Result<(), InvalidValue>`. The module documentation of
`rsnetwork::value` runs the same example as a test.

```rust
use core::net::Ipv4Addr;

use rsnetwork::value::{Authority, Host, Method, Scheme, Status, Target, TargetForm};

// An extension method stays as it is. The case of a method has a meaning.
let method = Method::new(b"PURGE")?;
assert_eq!(method.as_bytes(), b"PURGE");
assert_ne!(Method::new(b"get")?, Method::GET);

// A target keeps its exact bytes. Its form gives its parts as views of these bytes.
let target = Target::new(b"/where?q=now")?;
assert_eq!(target.as_bytes(), b"/where?q=now");
assert!(matches!(target.form(), TargetForm::Origin { path: b"/where", query: Some(b"q=now") }));

// An authority: the value of a Host field, or the authority of a target.
let authority = Authority::new(b"192.0.2.16:8080")?;
assert_eq!(authority.host(), Host::Ip(Ipv4Addr::new(192, 0, 2, 16).into()));
assert_eq!(authority.port(), Some(8080));

// The case of a scheme has no meaning. A status is in 100 to 599.
assert_eq!(Scheme::new(b"HTTPS")?, Scheme::HTTPS);
assert_eq!(Status::new(404)?.code(), 404);
assert!(Status::new(600).is_err());
```

## Values

| Value | Constructor | Accepts | Read with |
| --- | --- | --- | --- |
| `Method` | `Method::new(bytes)` | A token (RFC 9110, section 9.1) | `as_bytes()`. Compare with `Method::GET` and the other RFC 9110 methods |
| `Target` | `Target::new(bytes)` | One of the four forms below | `as_bytes()` for the exact bytes, `form()` for the parts |
| `Status` | `Status::new(code)` | A number from 100 to 599 | `code()` |
| `Field` | `Field::new(name, value)` | A token name, and a value with no control byte except HTAB and no edge whitespace | `name()`, `value()`, `is_never_indexed()` |
| `Authority` | `Authority::new(bytes)` | A host and an optional port, as in a Host field value | `as_bytes()`, `host()`, `port()` |
| `Scheme` | `Scheme::new(bytes)` | A letter, then letters, digits, `+`, `-`, and `.` | `as_bytes()`. Compare with `Scheme::HTTP` and `Scheme::HTTPS` |

Each value is a view of the bytes that you give, with the same lifetime. To keep a value after its
bytes, keep the bytes. A parsed request head can keep its received region with no copy: see
`retain` in [parsers and writers](http1.md#parsers-and-writers).

## Find a field

Call `head.fields()` or `trailers.fields()` to get a `message::Fields` iterator.
Use `fields.get(b"content-type")` for the first match. It returns `None` if the field is absent.
Use `fields.named(b"set-cookie")` for all matches in received order. Each repeated field keeps its own value.

Both calls search the remaining lines without advancing `fields`. They ignore ASCII case in the name.
The returned fields borrow the original bytes. Neither call allocates.

## Mark a secret field

Call `never_indexed` on each field that holds a secret, for example an API key or a long session cookie.
HTTP/2 and HTTP/3 then send the field as a literal that no compression table keeps, also when its value repeats.
Thus a peer that adds lines to the same connection cannot find the value by the size of the blocks (RFC 7541, section 7.1.3).
`authorization`, `proxy-authorization`, and a `cookie` or `set-cookie` value of fewer than 20 bytes go this way with no mark.

```rust
use rsnetwork::value::Field;

let key = Field::new(b"x-api-key", b"k-7f3a")?.never_indexed();
assert!(key.is_never_indexed());
// The mark has no effect on equality.
assert_eq!(key, Field::new(b"x-api-key", b"k-7f3a")?);
```

Give the marked field in the `fields` of a request, a response, or a trailer section.
A field of a received HTTP/2 or HTTP/3 head or trailer section has the mark of its line on the wire.
If you send a received field on, it keeps its mark, as RFC 7541 and RFC 9204 require of an intermediary.
HTTP/1.1 has no compression and no mark: its received fields have no mark, and it sends a marked field as an ordinary line.
The mark applies only to fields. The method, the target, and the authority have no mark, so do not put a secret in a target.

## Methods

A method is case-sensitive, and an extension method stays as it is. Two methods are equal only
when their bytes are equal. Thus `get`, or a method that the core does not know, is never equal to
`Method::GET`.

## Request targets

Use `Target::as_bytes()` for the whole checked target. Call `Target::form()` to split it into borrowed parts.
The first `?` separates the path from the query. A later `?` stays in the query, and `%3F` stays encoded.

| Form | Example | Parts | Request |
| --- | --- | --- | --- |
| `Origin` | `/where?q=now` | `path` (starts with `/`), `query` | A request to an origin server |
| `Absolute` | `http://www.example.org/pub?q=1` | `scheme`, `authority`, `path` (empty or starts with `/`), `query` | A request to a proxy |
| `Authority` | `www.example.com:443` | The authority, which always has a port | A CONNECT request |
| `Asterisk` | `*` | None | An OPTIONS request for the server as a whole |

The query is `None` when the target has no `?`, and `Some(b"")` when the `?` has nothing after
it. RFC 9110 makes an empty path of an absolute form equivalent to `/`. The value keeps the empty
path as it is.

A target refuses each other form. Examples: a relative target such as `a/b`, a fragment (`#`), a
space or other byte that RFC 3986 does not permit, a `%` that is not before two hexadecimal
digits, and an absolute form with no `//` and authority. An absolute form also refuses user
information and an empty host. An authority form refuses a missing or empty port.

## Authorities and hosts

`Authority::host()` gives a `Host`:

- `Host::Ip(address)` for an IPv4 address, such as `192.0.2.16`, or an IPv6 address in brackets,
  such as `[2001:db8::7]`. An IPv4-mapped IPv6 address such as `[::ffff:127.0.0.1]` gives `127.0.0.1`.
  Other IPv6 addresses stay IPv6, even when they end in decimal octets, as in `[2001:db8::192.0.2.1]`.
- `Host::Name(bytes)` for a registered name, such as a DNS name, in the case that it was given.
  A name has only ASCII letters, digits, `-`, `.`, and `_`. An internationalized name arrives in
  its `xn--` ASCII form, such as `xn--bcher-kva.example`. Compare names with
  `eq_ignore_ascii_case`, because the case has no meaning.

`Authority::port()` gives the port, or `None` for no port. An empty port, as in `example.com:`,
also gives `None`, because RFC 9110 makes it equivalent to no port.

`Authority::new` rejects the following forms to prevent different readings of the same host.

- User information, such as `user@example.com`, which RFC 9110 forbids in HTTP.
- A byte outside the name alphabet above, even if RFC 3986 permits it.
  Examples include `ex%61mple.com`, `exa$mple.com` and `a!b.com`. Another parser could decode `ex%61mple.com` to `example.com`.
- An empty host, such as `:80`.
- A port above 65535, or a port with a byte that is not a digit.
- An IPv6 address with no brackets, a zone such as `%25eth0`, or a future IP literal such as
  `[v1.fe]`.
- A numeric final label, including one before a trailing dot, unless the host is a strict IPv4 address.
  Use four decimal octets without leading zeros. Other parsers can treat `127.1`, `0x7f.0.0.1`, `0177.0.0.1` or `2130706433` as addresses.
  `Authority::new` also rejects `1.2.3.4.`.

## Errors

Each constructor gives `Err(InvalidValue)` with the kind of the refused value: `Method`, `Target`,
`Status`, `Field`, `Authority`, or `Scheme`. A refusal changes nothing and allocates nothing.
For bytes from a peer, the recovery is a refusal of the message: the H1 parser refuses a request
head with an invalid value as `ParseError::Malformed`.

## Debug output

The `Debug` output of a method, a target, a target form, a field, an authority, a host, or a
scheme shows none of its bytes, because they can be credentials or other peer text. A `Status`
shows its number.
