// The h2o rival of the load suite: libh2o with picotls and the AEAD of OpenSSL, as h2o has it for TCP.
// `rsnetwork-rival-h2o <address:port> <tls-dir>` serves n bytes to `GET /<n>`, and the request body to a
// POST. It serves HTTP/1.1 and HTTP/2 over TLS 1.3, with the certificate of `server.test` in
// `<tls-dir>` (`server.der` and `server.key.der`), and cleartext on the port that is 100 higher. It has
// one event loop for each CPU that the process can use. A thread for each port accepts, and gives the
// connections to the loops in turn, so each loop has its share of a few long connections.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

#include "h2o.h"
#include "h2o/http2.h"
#include "picotls/openssl.h"

struct worker {
    h2o_context_t context;
    h2o_accept_ctx_t accept[2]; // for TLS, and for cleartext
    h2o_multithread_receiver_t inbox;
};

struct arrival {
    h2o_multithread_message_t message;
    int fd, cleartext;
};

struct port {
    struct sockaddr_in address;
    int cleartext;
};

static struct worker *workers;
static int count;
static char body[1 << 20];

static int respond(h2o_handler_t *self, h2o_req_t *request)
{
    static h2o_generator_t generator;
    h2o_iovec_t bytes = request->entity;
    if (bytes.base == NULL)
        bytes = h2o_iovec_init(body, h2o_strtosize(request->path.base + 1, request->path.len - 1));
    request->res.status = 200;
    request->res.reason = "OK";
    request->res.content_length = bytes.len;
    h2o_start_response(request, &generator);
    h2o_send(request, &bytes, 1, H2O_SEND_STATE_FINAL);
    return 0;
}

static int select_protocol(ptls_on_client_hello_t *self, ptls_t *tls, ptls_on_client_hello_parameters_t *hello)
{
    const char *protocol = "http/1.1";
    for (size_t i = 0; i != hello->negotiated_protocols.count; ++i)
        if (h2o_memis(hello->negotiated_protocols.list[i].base, hello->negotiated_protocols.list[i].len, H2O_STRLIT("h2")))
            protocol = "h2";
    return ptls_set_negotiated_protocol(tls, protocol, 0);
}

static void on_arrivals(h2o_multithread_receiver_t *inbox, h2o_linklist_t *messages)
{
    struct worker *worker = H2O_STRUCT_FROM_MEMBER(struct worker, inbox, inbox);
    while (!h2o_linklist_is_empty(messages)) {
        struct arrival *arrival = H2O_STRUCT_FROM_MEMBER(struct arrival, message.link, messages->next);
        h2o_linklist_unlink(&arrival->message.link);
        h2o_accept(&worker->accept[arrival->cleartext], h2o_evloop_socket_create(worker->context.loop, arrival->fd, 0));
        free(arrival);
    }
}

static void *run(void *worker)
{
    while (1)
        h2o_evloop_run(((struct worker *)worker)->context.loop, INT32_MAX);
}

static void check(int passed, const char *step)
{
    if (!passed) {
        perror(step);
        exit(1);
    }
}

static void *accept_on(void *port)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0), on = 1, cleartext = ((struct port *)port)->cleartext;
    check(setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == 0, "reuse");
    check(bind(listener, port, sizeof(struct sockaddr_in)) == 0, "bind");
    check(listen(listener, SOMAXCONN) == 0, "listen");
    for (unsigned turn = 0;; ++turn) {
        struct arrival *arrival = calloc(1, sizeof(*arrival));
        arrival->fd = accept(listener, NULL, NULL);
        arrival->cleartext = cleartext;
        check(arrival->fd >= 0, "accept");
        h2o_multithread_send_message(&workers[turn % count].inbox, &arrival->message);
    }
}

static FILE *open_in(const char *directory, const char *name)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", directory, name);
    FILE *file = fopen(path, "rb");
    check(file != NULL, path);
    return file;
}

int main(int argc, char **argv)
{
    char *colon = argc == 3 ? strrchr(argv[1], ':') : NULL;
    if (colon == NULL) {
        fprintf(stderr, "expected <address:port> <tls-dir>\n");
        return 1;
    }
    *colon = 0;
    static struct port ports[2];
    for (int i = 0; i != 2; ++i) {
        ports[i] = (struct port){{.sin_family = AF_INET, .sin_port = htons(atoi(colon + 1) + 100 * i)}, i};
        check(inet_pton(AF_INET, argv[1], &ports[i].address.sin_addr) == 1, "address");
    }
    signal(SIGPIPE, SIG_IGN);
    memset(body, 'k', sizeof(body));

    // The suite that each other server takes from the offer of the generator.
    static ptls_cipher_suite_t *suites[] = {&ptls_openssl_aes128gcmsha256, NULL};
    static ptls_on_client_hello_t hello = {select_protocol};
    static ptls_openssl_sign_certificate_t signer;
    static ptls_context_t tls = {.random_bytes = ptls_openssl_random_bytes,
                                 .get_time = &ptls_get_time,
                                 .key_exchanges = ptls_openssl_key_exchanges_all,
                                 .cipher_suites = suites,
                                 .on_client_hello = &hello,
                                 .sign_certificate = &signer.super};
    X509 *certificate = d2i_X509_fp(open_in(argv[2], "server.der"), NULL);
    EVP_PKEY *key = d2i_PrivateKey_fp(open_in(argv[2], "server.key.der"), NULL);
    check(certificate != NULL && key != NULL, "certificate");
    check(ptls_openssl_load_certificates(&tls, certificate, NULL) == 0, "chain");
    check(ptls_openssl_init_sign_certificate(&signer, key) == 0, "key");
    SSL_CTX *ssl = SSL_CTX_new(TLS_server_method());
    h2o_socket_ssl_set_picotls_context(ssl, &tls);

    static h2o_globalconf_t config;
    h2o_config_init(&config);
    // No response field that the other servers do not send, and their count of streams.
    config.server_name = h2o_iovec_init(NULL, 0);
    config.http2.max_streams = 128;
    // The idle cell keeps its connections open for longer than the limits of h2o.
    config.http1.req_timeout = config.http1.req_io_timeout = config.http2.idle_timeout = 120 * 1000;
    h2o_hostconf_t *host = h2o_config_register_host(&config, h2o_iovec_init(H2O_STRLIT("default")), 65535);
    h2o_create_handler(h2o_config_register_path(host, "/", 0), sizeof(h2o_handler_t))->on_req = respond;

    cpu_set_t cpus;
    check(sched_getaffinity(0, sizeof(cpus), &cpus) == 0, "affinity");
    count = CPU_COUNT(&cpus);
    workers = calloc(count, sizeof(*workers));
    for (int i = 0; i != count; ++i) {
        struct worker *worker = &workers[i];
        h2o_context_init(&worker->context, h2o_evloop_create(), &config);
        worker->accept[0] = (h2o_accept_ctx_t){.ctx = &worker->context, .hosts = config.hosts, .ssl_ctx = ssl};
        worker->accept[1] = (h2o_accept_ctx_t){.ctx = &worker->context, .hosts = config.hosts};
        h2o_multithread_register_receiver(worker->context.queue, &worker->inbox, on_arrivals);
        pthread_t thread;
        check(pthread_create(&thread, NULL, run, worker) == 0, "thread");
    }

    pthread_t cleartext;
    check(pthread_create(&cleartext, NULL, accept_on, &ports[1]) == 0, "thread");
    printf("LISTEN %s:%s\n", argv[1], colon + 1);
    fflush(stdout);
    accept_on(&ports[0]);
}
