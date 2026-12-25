#!/usr/bin/env bash
# Runs the gRPC client of each binding against two independent servers (N621): the interop service of
# gRPC on its C core, and bazel-remote on gRPC-Go. Run it from the repository, on Ubuntu 26.04 on
# x86_64. Each download has a pinned version and a SHA-256, and each server listens on loopback only.
# With SERVE=1, it runs no test and keeps the servers, so another host can test through a tunnel:
# ssh -N -L 8980:127.0.0.1:8980 -L 8981:127.0.0.1:8981 -L 8982:127.0.0.1:8982 -L 8983:127.0.0.1:8983
set -euo pipefail
ROOT=$(git rev-parse --show-toplevel)
PEERS=${PEERS:-$HOME/peers}/grpc
OUT=$(mktemp -d)
trap 'kill $(jobs -p) 2> /dev/null; rm -rf "$OUT"' EXIT
mkdir -p "$PEERS"
cd "$PEERS"

# Downloads $2 into $1, and checks its SHA-256 $3.
fetch() {
	curl -fsSL --create-dirs -o "$1" "$2"
	echo "$3  $1" | sha256sum -c --quiet
}

fetch bazel-remote https://github.com/buchgr/bazel-remote/releases/download/v2.6.1/bazel-remote-2.6.1-linux-amd64 \
	025d53aeb03a7fdd4a0e76262a5ae9eeee9f64d53ca510deff1c84cf3f276784
chmod +x bazel-remote

# The service and its messages, from grpc v1.86.1.
grpc=https://raw.githubusercontent.com/grpc/grpc/a06dd0e97b42bebc077fb49c369bffe8308c578e
protos=src/proto/grpc/testing
fetch service.py $grpc/src/python/grpcio_tests/tests/interop/service.py \
	25be4028ba5e1524a43b751daa408aaaa22492e3fc0245d2e167b835c545ade1
fetch $protos/empty.proto $grpc/$protos/empty.proto 20d9f7b4cbdc299d82e8dec6019bbfc546534b51056824229777cdc9976f16a2
fetch $protos/messages.proto $grpc/$protos/messages.proto d10a590d8f02f33e22512590572e69bc8a2bd3ee61299ed1dac7e5c23f415a42
fetch $protos/test.proto $grpc/$protos/test.proto 2aa66f253fb47daa6a9dc8eca5af18f5e6124bb09dcf0aab66e9b92df41590a4
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y python3-venv > /dev/null
python3 -m venv venv
venv/bin/pip install -q --only-binary :all: --require-hashes -r /dev/stdin << EOF
grpcio==1.86.1 --hash=sha256:85e08f5c95683a33ec4ddf77a2a05c7ac1a20cc42de0a748186eca6cf5a21823
grpcio-tools==1.86.1 --hash=sha256:c8d11f0796f985d70ca55195658307ee1755671b6d09c7f0528858f197b91cf0
protobuf==7.37.0 --hash=sha256:b711b8fea9ed92527a2239b1fc22b6f70a05ef1d58ff602d4698e35f10b271c7
typing-extensions==4.16.0 --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8
EOF
venv/bin/python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. $protos/*.proto

# The certificate and the key of `server.test` in PEM.
openssl x509 -inform der -in "$ROOT/tests/tls/server.der" -out "$OUT/server.pem"
openssl pkey -inform der -in "$ROOT/tests/tls/server.key.der" -out "$OUT/server.key.pem"

venv/bin/python - "$OUT/server.key.pem" "$OUT/server.pem" << EOF &
import sys
from concurrent.futures import ThreadPoolExecutor

import grpc
import service
from src.proto.grpc.testing import test_pb2_grpc

key, chain = (open(path, "rb").read() for path in sys.argv[1:])
# One worker: a call that its client left without a reset stops the next one.
server = grpc.server(ThreadPoolExecutor(1))
test_pb2_grpc.add_TestServiceServicer_to_server(service.TestService(), server)
server.add_insecure_port("127.0.0.1:8980")
server.add_secure_port("127.0.0.1:8981", grpc.ssl_server_credentials([(key, chain)]))
server.start()
server.wait_for_termination()
EOF
# Starts bazel-remote on port $1 with an empty cache of 1 GiB, and with the flags after $1.
cache() {
	./bazel-remote --dir "$OUT/$1" --max_size 1 --grpc_address "127.0.0.1:$1" --http_address "unix://$OUT/$1.sock" \
		"${@:2}" > "$OUT/$1.log" 2>&1 &
}
cache 8982
cache 8983 --tls_cert_file "$OUT/server.pem" --tls_key_file "$OUT/server.key.pem"
for port in 8980 8981 8982 8983; do
	timeout 30 bash -c "until : < /dev/tcp/127.0.0.1/$port; do sleep 0.1; done" 2> /dev/null ||
		{ echo "no server on port $port"; cat "$OUT"/*.log; exit 1; }
done

if [ "${SERVE:-0}" = 1 ]; then
	wait
else
	(cd "$ROOT" && cargo xtask test --no-fail-fast --run-ignored only -E 'binary(grpc_peers)')
fi
