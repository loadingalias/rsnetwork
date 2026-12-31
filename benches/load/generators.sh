#!/usr/bin/env bash
# Builds the closed-loop generators of the load suite on Ubuntu 26.04 into `target/bin/`: h2load with
# HTTP/3, whose QUIC is ngtcp2 on the OpenSSL of the system, and gcannon, with the three requests of its
# mixed load in `target/`. `run.py` installs the packages.
set -euo pipefail
cd "$(dirname "$0")"
prefix="$PWD/target"
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
# Builds the release `$3` of `$1/$2` with the SHA-256 `$4` and the other arguments for `configure`.
build() {
	mkdir -p "$prefix/src/$2"
	curl -fsSL -o "$prefix/src/$2.tar.xz" "https://github.com/$1/$2/releases/download/v$3/$2-$3.tar.xz"
	echo "$4  $prefix/src/$2.tar.xz" | sha256sum -c --quiet
	tar -xf "$prefix/src/$2.tar.xz" -C "$prefix/src/$2" --strip-components 1
	(cd "$prefix/src/$2" && ./configure -q --prefix="$prefix" "${@:5}" && make -s -j"$(nproc)" && make -s install) > "$prefix/$2.log" 2>&1
}
build ngtcp2 nghttp3 1.19.0 228e17f5cc3d4de7bfced9912bd09de30e7f45741cc47503cf88d3fa9209e155 --enable-lib-only
build ngtcp2 ngtcp2 1.26.0 7804aa0fa1c39942ba322a90805824c37231f7675b08d0c3cc4332858a7b085e --enable-lib-only --with-openssl
build nghttp2 nghttp2 1.71.0 c0f55121d88650e4b9227aec28cebaf664d2417ca60fe70be0f8d38829f52116 --enable-app --enable-http3 LDFLAGS="-Wl,-rpath,$prefix/lib"
target/bin/h2load --version

mkdir -p "$prefix/src/gcannon"
cd "$prefix/src/gcannon"
git init -q
git fetch -q --depth 1 https://github.com/MDA2AV/gcannon 43b30bc24c8cc6aab37dd7d718b47ffb985e6558
git checkout -q FETCH_HEAD
make -s > "$prefix/gcannon.log" 2>&1
install gcannon "$prefix/bin"
printf 'GET /2 HTTP/1.1\r\nHost: server.test\r\n\r\n' > "$prefix/get.raw"
printf 'POST /2 HTTP/1.1\r\nHost: server.test\r\nContent-Length: 2\r\n\r\n20' > "$prefix/post.raw"
printf 'POST /2 HTTP/1.1\r\nHost: server.test\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n20\r\n0\r\n\r\n' > "$prefix/chunked.raw"
