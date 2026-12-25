#!/usr/bin/env bash
# Runs the automatic client against h2o with Encrypted Client Hello over HTTP/2 and HTTP/3 (N612).
# Run it from the repository, on Ubuntu 26.04. h2o has the commit of ../h2/peers.sh, and listens on
# loopback only.
set -euo pipefail
ROOT=$(git rev-parse --show-toplevel)
PEERS=${PEERS:-$HOME/peers}
OUT=$(mktemp -d)
trap 'kill $(jobs -p) 2> /dev/null; rm -rf "$OUT"' EXIT

if [ ! -x "$PEERS/bin/h2o" ]; then
	sudo apt-get update -qq
	sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
		build-essential cmake pkg-config libssl-dev zlib1g-dev > /dev/null
	git clone -q https://github.com/h2o/h2o "$PEERS/src/h2o"
	cd "$PEERS/src/h2o"
	git checkout -q d3e43fcf00c3e6b17826b95d2d362d646185918a
	cmake -S . -B build -DWITH_MRUBY=OFF -DWITH_H2OLOG=OFF -DCMAKE_BUILD_TYPE=Release > /dev/null
	cmake --build build -j"$(nproc)" --target h2o > /dev/null
	install -D -m 755 build/h2o "$PEERS/bin/h2o"
fi
"$PEERS/bin/h2o" --version | head -1

openssl x509 -inform der -in "$ROOT/tests/tls/server.der" -out "$OUT/server.pem"
openssl pkey -inform der -in "$ROOT/tests/tls/server.key.der" -out "$OUT/server.key.pem"
# h2o gets the first key only. The test reads the 32 bytes of each public key.
for key in present stale; do
	openssl genpkey -algorithm X25519 -out "$OUT/$key.pem"
	openssl pkey -in "$OUT/$key.pem" -pubout -outform der | tail -c 32 > "$OUT/$key"
done
mkdir "$OUT/www"
printf ok > "$OUT/www/ok"
cat > "$OUT/h2o.conf" << EOF
listen: &tcp
  host: 127.0.0.1
  port: 8443
  ssl:
    certificate-file: $OUT/server.pem
    key-file: $OUT/server.key.pem
    minimum-version: TLSv1.3
    ech:
      - key-file: $OUT/present.pem
        config-id: 7
        public-name: server.test
        cipher-suite: [HKDF-SHA256/AES-128-GCM]
listen:
  <<: *tcp
  type: quic
hosts:
  default:
    paths:
      "/":
        file.dir: $OUT/www
EOF
"$PEERS/bin/h2o" -c "$OUT/h2o.conf" > "$OUT/h2o.log" 2>&1 &
timeout 30 bash -c 'until : < /dev/tcp/127.0.0.1/8443; do sleep 0.1; done' 2> /dev/null ||
	{ cat "$OUT/h2o.log"; exit 1; }
cd "$ROOT"
ECH=$OUT cargo xtask test --run-ignored only -E 'binary(auto) & test(h2o)' || { tail -50 "$OUT/h2o.log"; exit 1; }
