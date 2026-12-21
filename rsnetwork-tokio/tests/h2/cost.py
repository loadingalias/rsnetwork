"""Sums the self profile of each server of a cost run of `probe.sh` (`PROBE_COST=1`) into the
components of a cost record (N239): the kernel, AES-GCM, the TLS records, HPACK, the HTTP/2 engine,
the binding and its runtime, the allocator, and libc.

    python3 -I rsnetwork-tokio/tests/h2/cost.py <log of the run>

Each `SELF` line of the log gives the share of the samples of one library and symbol. The first rule
that matches a line takes it. Multiply a share by the CPU of each response of its server, from its
`WINDOW` lines, to get the time of the component for each response.
"""

import collections
import re
import sys

RULES = [
    ("kernel: syscalls", lambda dso, sym: dso.startswith("[kernel") and re.search(r"entry_SYSCALL|syscall|__x64_sys|ret_from", sym)),
    ("kernel: TCP/IP", lambda dso, sym: dso.startswith("[kernel") and re.search(r"tcp_|ip_|dev_|skb|net_|sock_|inet_|napi|netif|loopback|nf_|copy_user|_copy_to_iter|_copy_from_iter|csum", sym)),
    ("kernel: scheduler", lambda dso, sym: dso.startswith("[kernel") and re.search(r"schedule|futex|ep_|epoll|wake|finish_task|pick_|enqueue|dequeue|hrtimer|__switch_to|switch_mm|io_uring", sym)),
    ("kernel: other", lambda dso, sym: dso.startswith("[kernel")),
    ("AES-GCM", lambda dso, sym: re.search(r"aes|gcm|ghash|polyval|aead|ctr32|clmul", sym, re.I)),
    ("TLS records", lambda dso, sym: re.search(r"rustls|rsnetwork::tls|record", sym)),
    ("HPACK", lambda dso, sym: re.search(r"hpack|huffman", sym, re.I)),
    ("HTTP/2 engine", lambda dso, sym: re.search(r"rsnetwork::(h2|server|message|value|body|drive)|\bh2::|hyper::(proto|server|body|common)|bytes::|http::header", sym)),
    ("binding and runtime", lambda dso, sym: re.search(r"rsnetwork::(bind|host)|rsnetwork_(rsasync|tokio|rival)|rsasync|rssocket|rstypes|tokio|mio::|hyper_util|futures|\[vdso\]", f"{dso} {sym}")),
    ("allocator", lambda dso, sym: re.search(r"malloc|free|realloc|alloc::|__rust_(alloc|dealloc)|tcache", sym)),
    ("libc", lambda dso, sym: "libc" in dso),
]


def main(path):
    servers = collections.OrderedDict()
    name = None
    for line in open(path):
        server = re.match(r"== server (\S+)", line)
        if server:
            name = server.group(1)
            servers[name] = collections.Counter()
            continue
        sample = re.match(r"SELF\s+([\d.]+)%\s+(\S+)\s+\[[.k]\]\s+(.*)", line)
        if sample and name:
            share, dso, symbol = float(sample.group(1)), sample.group(2), sample.group(3).strip()
            component = next((label for label, rule in RULES if rule(dso, symbol)), "other")
            servers[name][component] += share
    labels = [label for label, _ in RULES] + ["other"]
    print(f"{'component':24}" + "".join(f"{server:>10}" for server in servers))
    for label in labels:
        print(f"{label:24}" + "".join(f"{servers[server][label]:9.1f}%" for server in servers))
    print(f"{'total of the lines':24}" + "".join(f"{sum(servers[server].values()):9.1f}%" for server in servers))


if __name__ == "__main__":
    main(sys.argv[1])
