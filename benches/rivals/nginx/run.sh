#!/usr/bin/env bash
# The nginx rival of the load suite, from the package of Ubuntu 26.04. `run.sh <address:port> <tls-dir>`
# serves the files of `target/files`, whose names are their sizes, over HTTP/1.1, HTTP/2, and HTTP/3 with
# TLS 1.3, with the certificate of `server.test` in `<tls-dir>`, and over cleartext on the port that is
# 100 higher. A file below the 4 KiB of one parameter is a string of the configuration, so that each
# method gets it. nginx has one worker for each CPU that it can use.
set -euo pipefail
tls="$(realpath "$2")"
cd "$(dirname "$0")"
openssl x509 -inform der -in "$tls/server.der" -out target/cert.pem
openssl pkey -inform der -in "$tls/server.key.der" -out target/key.pem
for file in target/files/*; do
	size="${file##*/}"
	[ "$size" -ge 4000 ] || echo "location = /$size { return 200 \"$(head -c "$size" /dev/zero | tr '\0' k)\"; }"
done > target/small.conf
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
	sendfile on;
	tcp_nopush on;
	open_file_cache max=100;
	server {
		listen ${1%:*}:$((${1##*:} + 100)) backlog=16384;
		listen $1 ssl backlog=16384;
		# Without reuseport, a worker drops the datagrams of the connections of the others.
		listen $1 quic reuseport rcvbuf=8m sndbuf=8m;
		http2 on;
		quic_gso on;
		# With the default of 64k, a file of 200 KiB costs 11 to 21% more CPU. A size above 256k saves no more.
		http3_stream_buffer_size 256k;
		ssl_certificate $PWD/target/cert.pem;
		ssl_certificate_key $PWD/target/key.pem;
		ssl_protocols TLSv1.3;
		ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
		root $PWD/target/files;
		include $PWD/target/small.conf;
		location = /alt-svc {
			add_header alt-svc 'h3=":${1##*:}"';
			return 200;
		}
	}
}
CONF
exec nginx -c "$PWD/target/nginx.conf"
