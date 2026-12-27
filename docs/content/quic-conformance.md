# The QUIC conformance suite

The QUIC conformance suite checks the QUIC engines under the faults of a network: loss,
reordering, delay, a path that drops large datagrams, cleared ECN marks, a shared bottleneck, and
a flood of new handshakes. It runs the client and server engines of the core in memory, with no
socket and no runtime. The test gives each call its time, so a run takes no wall-clock time to
wait. The cells on a pair also run through the UDP sockets of the caller-driven host and of each
binding: see [use the suite in a binding](#use-the-suite-in-a-binding).

rsnetwork is in development.

## Run the suite

```sh
cargo xtask test -E 'binary(quic_conformance) | binary(quic_streams) | binary(quic_handshake) | binary(quic_rogue)'
```

`cargo xtask test` with no argument also runs these tests. A failure names the cell and its
expected result.

## Run the QUIC tests on WebAssembly

The QUIC core and its tests build for `wasm32-wasip1`, and the tests run in Wasmtime. This is a
compile and test target only: no browser run and no other WebAssembly host has a claim.

The library also builds for `wasm32-unknown-unknown`, with no run claim. That target has no
operating system, so the caller gives each configuration its randomness (`tls::Entropy::Seeded`)
and its clock (a `tls::TimeProvider`). `Entropy::System` and `DefaultTimeProvider` do not exist
there. TLS over TCP refuses with `Kind::Unsupported`.

Prerequisites: `wasmtime` on the `PATH`. `rust-toolchain.toml` installs the `wasm32-wasip1`
target, and `.cargo/config.toml` makes Wasmtime the test runner of that target.

```sh
cargo xtask test -p rsnetwork --target wasm32-wasip1 --cargo-profile release \
  -E 'binary(/^quic/) | (kind(lib) & test(/^quic::/))'
```

The command runs the QUIC unit tests and the QUIC test binaries. The release profile keeps the
overflow checks and runs about four times faster than the test profile in Wasmtime. A test that
needs a thread, a socket, or a process cannot run on `wasm32-wasip1`. `cargo xtask check` lints the
core and all of its tests for this target, and the library for `wasm32-unknown-unknown`, so a
change that cannot build there fails the check.

## Replay a run

A seeded run gives each end its own child of the seed as its entropy, and the faults of the path
another child. The test gives the time of each call. Thus two runs with the same seed send the same
datagrams, with the same bytes, at the same times. The replay cell compares each datagram of two
runs of one seed, and a second seed must change the bytes. An engine whose bytes or times depend
on the system clock fails this cell.

## The cells

Each expected result comes from the RFC that the cell names, or from a run of the same engines
with the fault off. It never comes from the code under test.

| Cell | Tests | Expected result |
| --- | --- | --- |
| Replay | `quic_conformance`: `a_seeded_run_replays_each_byte_and_time_and_another_seed_changes_them` | An upload through delay, jitter, loss, late datagrams, and cleared ECN marks, then over a path that drops datagrams above 1,200 bytes: two runs of one seed send the same datagrams at the same times. Another seed sends other bytes. |
| Loss and reordering | `quic_conformance`: `a_transfer_through_seeded_loss_and_reordering_delivers_each_byte_once_in_order`; `quic_streams`: `the_declared_reordering_interval_preserves_goodput_and_delivers_each_datagram_once`, `newreno_grows_on_delivery_and_halves_once_for_packet_and_time_threshold_losses` | A 1 MiB upload through 3% loss and 10% of datagrams 20 ms late gives each byte once and in order, and no end closes. Loss detection and the window follow RFC 9002, sections 6 and 7. |
| Probe timeouts and key updates | `quic_handshake`: `a_probe_timeout_of_a_client_sends_its_client_hello_again`, `a_server_sends_its_initial_data_again_at_once_when_the_client_hello_comes_again`, `a_client_sends_its_client_hello_again_at_once_when_a_handshake_packet_comes_first`, `a_client_sends_its_last_flight_again_at_once_one_time_when_the_server_repeats_its_flight`, `a_probe_timeout_sends_again_the_data_of_each_space_in_flight`, `the_second_probe_of_the_last_client_flight_completes_the_handshake_alone`, `the_wait_of_a_packet_for_its_keys_does_not_change_the_round_trip_time`; `quic_streams`: `a_full_congestion_window_admits_two_probes_and_counts_their_bytes`; `quic_conformance`: `an_end_that_sends_only_acknowledgements_updates_its_keys_at_each_limit`; `quic` of `rsnetwork-tokio`: `a_client_whose_probes_get_no_answer_sends_the_next_probe_at_each_timeout` | RFC 9002, section 6.2.2: before the first round-trip sample, the first probe timeout is 300 ms, as in Chrome and Firefox. The RFC recommends 1 s. RFC 9002, section 6.2.3: an end that gets the handshake data of its peer again, and a client that gets a Handshake packet with no ServerHello, send their data in flight again before the probe timeout, one time for each level. RFC 9002, section 6.2.4: each probe timeout sends two datagrams, also when the congestion window is full. They carry the frames of the two oldest packets with no acknowledgement and the data in flight of each other space, and those packets stay in flight. The second datagram repeats the first one when nothing else waits, so the loss of one datagram costs no timeout. Each probe timeout gives a server the whole ClientHello with no datagram from the server. RFC 9000, section 13.2.5: the delay of an acknowledgement contains the wait of its packet for the keys. On Tokio, a client whose datagrams 2 to 7 are lost sends each next probe at its timeout and completes the handshake. RFC 9001, section 6.1: the first packet of each key phase elicits an acknowledgement, so an end that sends only ACK frames updates its keys again at its next limit |
| Packets ahead of their keys | `quic_rogue`: `a_server_opens_four_1_rtt_packets_that_arrive_before_its_handshake_completes_when_it_completes`; `quic_handshake`: `a_client_opens_the_handshake_packets_that_arrive_before_the_server_hello_when_it_arrives` | RFC 9001, sections 4.1.4 and 5.7: a server reads no 1-RTT packet before its handshake completes. Each end keeps up to four packets that arrive ahead of their keys, charged to the budget, and opens them when the keys come. So a late or lost datagram of the handshake costs no further round trip. The peer sends a fifth packet again. |
| Early data | `quic_handshake`: `a_marked_request_of_a_resumed_client_gets_its_answer_in_the_first_round_trip`, `a_copy_of_the_first_flight_gives_no_early_data`, `early_data_that_the_server_refuses_goes_again_after_the_handshake_within_the_new_limits`, `early_data_goes_again_with_the_client_hello_after_a_retry_and_after_a_lost_flight`; `quic_rogue`: `early_data_takes_no_unreliable_datagram_and_no_frame_that_only_a_later_packet_carries`, `a_server_that_takes_only_p_256_adds_one_round_trip_and_gets_an_early_request_one_time`; `http3`: `only_a_marked_request_goes_before_the_handshake_completes_and_the_server_sees_its_mark`, `a_server_that_does_not_keep_its_settings_gets_the_early_request_one_time_after_a_full_handshake` | RFC 9001, sections 4.6 and 9.2, and RFC 9000, section 7.4.1: only a stream that the caller marks sends early data. The server takes one copy of a flight. Early data that it refuses goes again after the handshake, within the new limits. A HelloRetryRequest also refuses the early data, and adds one round trip (RFC 8446, section 4.2.10). RFC 9114, section 7.2.4.2: a server that lowers an HTTP/3 setting refuses the early data of an older session. |
| Anti-amplification | `quic_handshake`: `an_unvalidated_server_counts_udp_bytes_and_stops_its_probe_timer_at_the_limit`; `quic_streams`: `data_to_a_new_peer_address_stays_within_three_times_its_received_bytes_until_validation`; `quic_rogue`: `a_datagram_from_a_new_address_pays_for_three_times_its_bytes_one_time` | Before an address is valid, an end sends at most three times the bytes that came from it (RFC 9000, sections 8.1 and 9.3.1). |
| Address validation and migration | `quic_handshake`: `retry_validates_the_first_address_and_new_token_validates_a_repeat_connection_on_a_new_port`, `a_client_moves_to_a_new_local_address_with_new_connection_ids_and_the_listener_follows`; `quic_streams`: `a_rebound_client_keeps_its_connection_after_path_validation`, `the_validation_of_an_address_that_never_answers_ends_at_its_timer_and_the_old_path_keeps_its_window`; `quic_handshake`: `a_client_validates_the_preferred_address_moves_there_and_the_server_follows_after_its_own_validation`, `a_client_that_gets_no_answer_from_the_preferred_address_stays_on_the_handshake_address`, `a_server_on_its_preferred_address_drops_newer_packets_that_arrive_at_its_first_address`, `a_client_that_keeps_the_handshake_address_sends_nothing_to_the_preferred_address`; `quic_rogue`: `the_first_datagram_from_a_preferred_address_asks_its_path_and_the_server_moves_after_a_packet_that_is_no_probe`; `quic` of `rsnetwork-tokio`: `the_token_of_a_server_name_goes_to_one_connection_only`, `a_client_moves_to_a_preferred_address_on_a_second_socket_and_the_server_sends_from_it` | RFC 9000, sections 8 and 9. When a client appears at a new address, the first datagram of the server goes there and asks that path. Only then does the server ask the old address (section 9.3.3), so a full queue does not drop the more important datagram. A client validates the preferred address of the server before it moves there, and stays when the address does not answer. The first datagram of the server from its preferred address answers the client and asks that path. The server sends there after the client answers and sends a packet there that is not a probe. It then drops newer packets at its first address (section 9.6). On Tokio, the Initial packets of one address token go to one connection only (section 8.1.3), and a server sends from the socket of its preferred address after the move. |
| MTU black holes | `quic_streams`: `the_search_finds_the_datagram_size_of_the_path_and_a_lost_probe_is_no_congestion`, `a_path_that_starts_to_drop_large_datagrams_returns_to_1200_bytes_in_three_probe_timeouts` | RFC 8899, and RFC 9000, section 14. |
| ECN and pacing | `quic_streams`: `a_valid_ce_mark_reduces_cubic_once_and_a_cleared_mark_disables_ecn`, `after_a_silence_the_initial_window_leaves_together_and_then_each_datagram_at_its_deadline`, `a_batch_holds_one_millisecond_of_the_pacing_rate_and_the_next_waits_for_its_departure`; `quic_handshake`: `the_last_client_flight_leaves_when_the_flight_of_the_server_arrives` | RFC 9000, section 13.4, and RFC 9002, sections 7.1 and 7.7: after a silence, the initial window leaves together, so a request or a short response does not wait. The rate of the path paces the datagrams after it. |
| Faulty network drivers | `quic_streams`: `a_driver_that_loses_segmented_sends_costs_a_client_no_probe_and_then_gets_each_datagram_alone`, `a_server_keeps_segmented_sends_after_one_lost_flight_and_ends_them_after_two` | A driver loses each datagram of a segmented send after the first one. The handshake of a client needs no probe. After the loss of two batches, each datagram goes alone, and each byte arrives. |
| Idle ends | `quic_handshake`: `an_idle_connection_reaches_its_idle_deadline_with_no_peer_traffic`; `quic_conformance`: `an_idle_end_takes_the_deadline_of_new_work_at_once_and_acts_at_it` | With no traffic, the next deadline is the idle timeout, and the end ends at it (RFC 9000, section 10.1). Work from the application gives an earlier deadline at once. The probe leaves at that deadline and not before it (RFC 9002, section 6.2). |
| Fairness under overload | `quic_conformance`: `connections_that_share_a_bottleneck_each_get_their_fair_share_within_25_percent` | Four connections share a bottleneck of 600 KB/s with a 24 KB drop-tail queue, on a 40 ms round trip. After the first 5 s, each connection gets its fair share within 25% for 20 s. |
| Full budget | `quic_conformance`: `a_full_budget_slows_a_connection_and_ends_it_at_no_point_of_its_life` | Another owner leaves both ends 0 to 8 KiB of their budgets, for one second of the handshake and then for the rest of the connection, with 5% loss. The handshake completes, and eight streams give each byte once and in order in both directions. |
| Host slower than its window | `quic_conformance`: `a_window_that_the_host_does_not_use_does_not_grow` | A host with data that waits sends four datagrams in each round trip. The congestion window stays at its initial ten datagrams (RFC 9002, section 7.8). |
| Flood of new handshakes | `quic_conformance`: `a_flood_of_new_handshakes_leaves_an_established_upload_within_1_percent`; `quic_handshake`: `full_handshake_admission_still_routes_an_established_connection_and_releases_removed_slots` | 1,000 handshakes in each second, each from a new address, pass the Retry threshold of the listener. An established upload on an uplink of 1 MB/s keeps its bytes within 1% of a run with no flood. |
| Worker routes | `quic_handshake`: `the_connection_ids_of_one_connection_share_no_visible_field`, `one_live_listener_holds_each_worker_and_a_listener_of_another_worker_resets_no_live_connection`; `quic_workers` of `rsnetwork-rsasync`: `a_datagram_that_reaches_another_worker_goes_to_the_worker_of_its_connection`, `a_full_forward_queue_drops_and_counts_each_region_and_the_connection_recovers` (macOS), `a_client_that_rebinds_reaches_another_worker_and_its_connection_goes_on_at_its_own_worker`, `a_server_whose_worker_cannot_make_its_listener_serves_on_no_worker` (Linux) | Each connection ID names its worker in one encrypted block: at each byte position, the eight IDs of one connection take more than one value. A listener routes a packet of another worker of the same keys to that worker (`Route::Forward`), with no reset. A datagram that reaches another worker goes to the worker of its connection, and a full queue drops and counts each region. |

The handshake work of a flood costs CPU time, which a simulated clock does not show. The cells
check the state of the protocol: routes, tables, and admission.

The fuzz targets `quic_packet`, `quic_frame`, and `quic_params` drive the packet layer, the frame
codec, and the transport parameters with coverage-guided input. The [fuzz README](../../fuzz/README.md)
gives the commands.

## The path of a pair

`tests/quic_path/mod.rs` holds the path. A `Pair` is a client and a server after their handshake,
with one `Link` in each direction. The handshake runs on a path with no delay and no fault, and
then the links of its `Setup` apply. `Pair::start` gives a pair before its handshake, which then
runs on the links of its `Setup`. The tests on a pair are in `tests/quic_path/streams.rs`
(the binary `quic_streams`) and `tests/quic_path/cells.rs` (four cells of `quic_conformance`). The
other cells of `quic_conformance` are in `tests/quic_conformance.rs`.

| Field | Effect |
| --- | --- |
| `Link::delay` | The time from the entry of a datagram, or from its exit from the bottleneck, to its arrival |
| `Link::jitter` | An extra delay of each datagram, up to this value |
| `Link::loss_per_mille` | The datagrams of each 1,000 that the link drops |
| `Link::late_per_mille`, `Link::late` | The datagrams of each 1,000 that arrive `late` after their time, so that later datagrams pass them |
| `Link::marks` | `Marks::Clear` delivers each datagram as Not-ECT |
| `Link::bottleneck` | A queue with a fixed rate and a drop-tail limit. The clones of a link share one queue |
| `Pair::path_bytes` | The link drops each datagram above this size |
| `Pair::seen` | The client address that the server sees, for a rebinding |

Each fault that is on draws from the seed for each datagram. A link with no fault draws nothing.
`run_together` moves several pairs on one clock. Each pair moves only at its own deadlines and
arrivals, as a host of its own does.

## Use the suite in a binding

A `Pair` gives each datagram that arrives to the `Net` of its test binary. The root of each binary
names it:

| `type Net` | Binary | Each datagram |
| --- | --- | --- |
| `quic_path::Memory` | `quic_streams`, `quic_conformance`, `h3_connection` | Arrives in a region of its own, with no socket |
| `datagram_suite::Sockets<Udp>` | `quic_udp` of `rsnetwork` | Goes through the sockets of the caller-driven host (`host::udp`) |
| `datagram_suite::Sockets<Tokio>` | `quic_udp` of `rsnetwork-tokio` | Goes through the sockets of the Tokio binding |
| `datagram_suite::Sockets<Rsasync<local::UdpSocket>>` | `quic_udp_local` of `rsnetwork-rsasync` | Goes through the sockets of the local mode of the rsasync binding |
| `datagram_suite::Sockets<Rsasync<movable::UdpSocket>>` | `quic_udp_movable` of `rsnetwork-rsasync` | Goes through the sockets of the movable mode of the rsasync binding |

A binary with sockets includes the path, the tests, and the cells, and names its `Net`. It
implements `datagram_suite::Socket` for the socket of its binding: `open`, `local_addr`,
`segments`, `report`, and `send` and `recv` in the owned forms that the QUIC driver of the binding
calls, an `Outgoing` and an `Option<Backing>`.

```rust
#[path = "../../tests/datagram_suite/mod.rs"]
mod datagram_suite;
#[path = "../../tests/quic_path/mod.rs"]
mod quic_path;
#[path = "../../tests/quic_path/streams.rs"]
mod streams;
#[path = "../../tests/quic_path/cells.rs"]
mod cells;

type Net = datagram_suite::Sockets<Tokio>;
```

`Sockets` opens one socket for each address of the path, bound to the wildcard address. A
datagram goes from the socket of its sender to the socket of its receiver, at the arrival time that
its link gives, with its ECN mark. Datagrams that arrive together go as one segmented send where
the socket can segment. The receiver gives the end what its socket received. Each cell keeps its
expected result, and it also fails when:

- the socket names a wrong local or peer address for a datagram, or
- the host refuses a datagram that the path of the test carries.

The sockets have a send buffer of 64 KiB, so macOS carries datagrams up to its loopback MTU. See
[move QUIC datagrams through a UDP socket](quic-datagrams.md) for the calls of each host.

```sh
cargo xtask test -E 'binary(quic_udp) | binary(quic_udp_local) | binary(quic_udp_movable)'
```
