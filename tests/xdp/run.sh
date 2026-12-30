#!/usr/bin/env bash
# Runs the tests of the datagrams past the network stack (N608) on Linux, with sudo:
#
#   1. The tests of `tests/xdp.rs`.
#   2. The path and stream cells of N310 in each binding, with each socket on a host of its own.
#
# Each host is a network namespace with a virtual Ethernet, so no interface of the machine changes. One
# cell needs datagrams of 4,800 bytes. An interface with a program carries at most one page in a packet.
set -euo pipefail
cd "$(dirname "$0")/../.."
cells='binary(/quic_udp/) and test(/^(cells|streams)::/)'
large='test(the_search_starts_on_an_idle_path_whose_limit_is_above_the_window)'
exec cargo xtask test --config "target.'cfg(all())'.runner='sudo env RSNETWORK_XDP=1'" --run-ignored all \
	-E "binary(xdp) or (not package(rsnetwork) and $cells and not $large)"
