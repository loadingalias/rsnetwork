#!/usr/bin/env bash
# The nginx rival of the load suite, from the package of Ubuntu 26.04. `run.sh <address:port> <tls-dir>`
# serves `/1k` and the files of `target/files` over HTTP/1.1, HTTP/2, and HTTP/3 with TLS 1.3, with
# the certificate of `server.test` in `<tls-dir>`, and one worker for each CPU that it can use.
set -euo pipefail
tls="$(realpath "$2")"
cd "$(dirname "$0")"
mkdir -p target/files
openssl x509 -inform der -in "$tls/server.der" -out target/cert.pem
openssl pkey -inform der -in "$tls/server.key.der" -out target/key.pem
cat > target/nginx.conf <<CONF
daemon off;
worker_processes $(nproc);
pid $PWD/target/nginx.pid;
error_log $PWD/target/error.log;
# A QUIC connection takes several of these connections.
events { worker_connections 65536; }
http {
	access_log off;
	server_tokens off;
	keepalive_requests 1000000000;
	http2_max_concurrent_streams 128;
	server {
		listen $1 ssl;
		listen $1 quic rcvbuf=8m sndbuf=8m;
		http2 on;
		quic_gso on;
		ssl_certificate $PWD/target/cert.pem;
		ssl_certificate_key $PWD/target/key.pem;
		ssl_protocols TLSv1.3;
		ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
		root $PWD/target/files;
		location = /1k { return 200 "$(printf 'k%.0s' $(seq 1024))"; }
	}
}
CONF
exec nginx -c "$PWD/target/nginx.conf"
