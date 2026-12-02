// The Go peer of the HTTP/1.1 interop runs with independent peers (N110): the net/http client and
// server of the Go standard library, over TLS 1.3 with ALPN http/1.1 only. Of the peers of the
// runs, it is the one that sends request trailers and shows the trailers that it receives. It uses
// only the standard library, so it builds with no module: `go build -o peer peer.go`.
//
//	peer server <address> <cert.pem> <key.pem>
//	peer client <url> <ca.pem> upload|trailers
//
// The server prints `LISTEN <address>`, and `ECHO <bytes> <trailer names>` for each `/echo`
// request. Each response has the field `X-Connection`, the serial number of its connection. Its
// routes:
//
//   - `/echo`: reads the request body to its end, and then answers in chunks with the trailers
//     `X-Echo-Bytes` and `X-Echo-Trailers`, the names of the request trailers.
//   - `/trailers`: 64 KiB in chunks, and then the trailer `X-Trailer: done`.
//   - `/slow`: 10 KiB with its length, in parts of 1 KiB, one each 200 ms.
//   - `/small`: 48 KiB, and `/big`: 16 MiB, each with its length.
//   - `/`: 16 bytes.
//
// The client verifies the name `server.test` with the root `<ca.pem>`, and prints
// `RESULT status=<code> bytes=<n> trailers=<names> group=<group>`. `upload` is a PUT of 1 MiB in
// 16 chunks with the trailer `X-Trailer: done`; `trailers` is a GET.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type connectionKey struct{}

func main() {
	if len(os.Args) < 5 {
		fail("expected `server <address> <cert.pem> <key.pem>` or `client <url> <ca.pem> <case>`")
	}
	switch os.Args[1] {
	case "server":
		serve(os.Args[2], os.Args[3], os.Args[4])
	case "client":
		client(os.Args[2], os.Args[3], os.Args[4])
	default:
		fail("expected server or client")
	}
}

func fail(text string) {
	fmt.Fprintln(os.Stderr, text)
	os.Exit(1)
}

// The pattern of the bodies, as the rsnetwork endpoints write it.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func names(header http.Header) string {
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, strings.ToLower(key))
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// HTTP/1.1 only.
func http1() *http.Protocols {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &protocols
}

func serve(address, cert, key string) {
	var serial atomic.Uint64
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		bytes, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			fmt.Printf("ECHO-INCOMPLETE %d %v\n", bytes, err)
			return
		}
		received := names(r.Trailer)
		fmt.Printf("ECHO %d %s\n", bytes, received)
		w.Header().Set("Trailer", "X-Echo-Bytes, X-Echo-Trailers")
		w.Write([]byte("echoed"))
		w.Header().Set("X-Echo-Bytes", strconv.FormatInt(bytes, 10))
		w.Header().Set("X-Echo-Trailers", received)
	})
	mux.HandleFunc("/trailers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Trailer")
		w.Write(pattern(64 * 1024))
		w.Header().Set("X-Trailer", "done")
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "10240")
		part := pattern(1024)
		for range 10 {
			w.Write(part)
			w.(http.Flusher).Flush()
			time.Sleep(200 * time.Millisecond)
		}
	})
	sized := func(n int) http.HandlerFunc {
		body := pattern(n)
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(n))
			w.Write(body)
		}
	}
	mux.HandleFunc("/small", sized(48*1024))
	mux.HandleFunc("/big", sized(16<<20))
	mux.HandleFunc("/{$}", sized(16))
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Connection", strconv.FormatUint(r.Context().Value(connectionKey{}).(uint64), 10))
			mux.ServeHTTP(w, r)
		}),
		Protocols: http1(),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, serial.Add(1))
		},
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		fail(err.Error())
	}
	fmt.Printf("LISTEN %s\n", listener.Addr())
	fail(server.ServeTLS(listener, cert, key).Error())
}

func client(url, ca, name string) {
	pem, err := os.ReadFile(ca)
	if err != nil {
		fail(err.Error())
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail("no certificate in " + ca)
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: "server.test",
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"http/1.1"},
		},
		Protocols: http1(),
	}
	var request *http.Request
	switch name {
	case "upload":
		reader, writer := io.Pipe()
		request, err = http.NewRequest(http.MethodPut, url, reader)
		if err != nil {
			fail(err.Error())
		}
		request.ContentLength = -1
		request.Trailer = http.Header{"X-Trailer": nil}
		go func() {
			part := pattern(64 * 1024)
			for range 16 {
				writer.Write(part)
			}
			request.Trailer.Set("X-Trailer", "done")
			writer.Close()
		}()
	case "trailers":
		request, err = http.NewRequest(http.MethodGet, url, nil)
	default:
		fail("no case " + name)
	}
	if err != nil {
		fail(err.Error())
	}
	response, err := (&http.Client{Transport: transport, Timeout: 20 * time.Second}).Do(request)
	if err != nil {
		fail(err.Error())
	}
	bytes, err := io.Copy(io.Discard, response.Body)
	if err != nil {
		fail(err.Error())
	}
	response.Body.Close()
	fmt.Printf("RESULT status=%d bytes=%d trailers=%s group=%s\n", response.StatusCode, bytes,
		names(response.Trailer), tls.CurveID(response.TLS.CurveID))
}
