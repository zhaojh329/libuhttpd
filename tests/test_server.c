/*
 * MIT License
 *
 * Copyright (c) 2026 Yegor Yefremov
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * The server that test_http.py runs its requests against. Besides the
 * built-in file and CGI handlers it has a few handlers that report what
 * the library handed them, so that the tests can check it:
 *
 *   /echo           the method, path, query, a header and the body
 *   /upload         the size and FNV-1a hash of a body read with extract_body()
 *   /send?N         N bytes in one conn->send(), with a Content-Length
 *   /send-chunked?N the same with chunked encoding
 *   /error          a 403 from send_error()
 *   /redirect       a 302 from send_redirect()
 *   /error-lines    a 400 from send_error(), with line breaks in the message
 *
 * SIGINT and SIGTERM stop the server cleanly, so that leak checkers can
 * look at what is left.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "uhttpd.h"
#include "handler.h"

struct upload {
    uint64_t size;
    uint64_t hash;
};

static void echo_handler(struct uh_connection *conn, int event)
{
    struct uh_str path, query, header, body;
    uint64_t *content_length = conn->userdata;

    /*
     * get_content_length() counts down while the body is read, so take it
     * when the headers are complete.
     */
    if (event == UH_EV_HEAD_COMPLETE) {
        content_length = malloc(sizeof(*content_length));
        if (!content_length) {
            conn->send_error(conn, UH_STATUS_INTERNAL_SERVER_ERROR, NULL);
            return;
        }

        *content_length = conn->get_content_length(conn);
        conn->userdata = content_length;
        return;
    }

    if (event != UH_EV_COMPLETE || !content_length)
        return;

    path = conn->get_path(conn);
    query = conn->get_query(conn);
    header = conn->get_header(conn, "X-Test");
    body = conn->get_body(conn);

    conn->send_head(conn, UH_STATUS_OK, -1, NULL);
    conn->send_header(conn, "Content-Type", "text/plain");
    conn->end_headers(conn);

    conn->printf(conn, "Method: %s\n", conn->get_method_str(conn));
    conn->printf(conn, "Path: %.*s\n", (int)path.len, path.p);
    conn->printf(conn, "Query: %.*s\n", (int)query.len, query.p);
    conn->printf(conn, "X-Test: %.*s\n", (int)header.len, header.p);

    if (*content_length == UINT64_MAX)
        conn->printf(conn, "Content-Length: none\n");
    else
        conn->printf(conn, "Content-Length: %" PRIu64 "\n", *content_length);

    conn->printf(conn, "Body: ");
    /* send() of 0 bytes would end a chunked response, see test_http.py */
    if (body.len > 0)
        conn->send(conn, body.p, body.len);
    conn->printf(conn, "\n");

    conn->end_response(conn);

    free(content_length);
    conn->userdata = NULL;
}

static void upload_handler(struct uh_connection *conn, int event)
{
    struct upload *up = conn->userdata;

    if (event == UH_EV_HEAD_COMPLETE) {
        up = calloc(1, sizeof(*up));
        if (!up) {
            conn->send_error(conn, UH_STATUS_INTERNAL_SERVER_ERROR, NULL);
            return;
        }

        up->hash = 0xcbf29ce484222325ULL;
        conn->userdata = up;

        conn->check_expect_100_continue(conn);
    } else if (!up) {
        return;
    } else if (event == UH_EV_BODY) {
        struct uh_str body = conn->extract_body(conn);
        size_t i;

        for (i = 0; i < body.len; i++) {
            up->hash ^= (uint8_t)body.p[i];
            up->hash *= 0x100000001b3ULL;
        }

        up->size += body.len;
    } else if (event == UH_EV_COMPLETE) {
        conn->send_head(conn, UH_STATUS_OK, -1, NULL);
        conn->end_headers(conn);
        conn->printf(conn, "size=%" PRIu64 " fnv=%016" PRIx64 "\n", up->size, up->hash);
        conn->end_response(conn);

        free(up);
        conn->userdata = NULL;
    }
}

static void send_bytes(struct uh_connection *conn, bool chunked)
{
    struct uh_str query = conn->get_query(conn);
    char num[21] = "";
    size_t n, i;
    char *data;

    if (query.len < sizeof(num))
        memcpy(num, query.p, query.len);

    n = strtoul(num, NULL, 10);

    data = malloc(n ? n : 1);
    if (!data) {
        conn->send_error(conn, UH_STATUS_INTERNAL_SERVER_ERROR, NULL);
        return;
    }

    for (i = 0; i < n; i++)
        data[i] = 'a' + i % 26;

    conn->send_head(conn, UH_STATUS_OK, chunked ? -1 : (int64_t)n, NULL);
    conn->end_headers(conn);
    conn->send(conn, data, n);
    conn->end_response(conn);

    free(data);
}

static void send_handler(struct uh_connection *conn, int event)
{
    if (event == UH_EV_COMPLETE)
        send_bytes(conn, false);
}

static void send_chunked_handler(struct uh_connection *conn, int event)
{
    if (event == UH_EV_COMPLETE)
        send_bytes(conn, true);
}

static void error_handler(struct uh_connection *conn, int event)
{
    if (event == UH_EV_COMPLETE)
        conn->send_error(conn, UH_STATUS_FORBIDDEN, "Nope %d", 42);
}

static void error_lines_handler(struct uh_connection *conn, int event)
{
    if (event == UH_EV_COMPLETE)
        conn->send_error(conn, UH_STATUS_BAD_REQUEST, "%s", "Bad value\r\nX-Injected: 1\r\n\r\nmore\n");
}

static void redirect_handler(struct uh_connection *conn, int event)
{
    if (event == UH_EV_COMPLETE)
        conn->send_redirect(conn, UH_STATUS_FOUND, "/%s", "b.txt");
}

static void conn_closed_cb(struct uh_connection *conn)
{
    /* a request that was cut off */
    free(conn->userdata);
    conn->userdata = NULL;
}

static void signal_cb(struct ev_loop *loop, ev_signal *w, int revents)
{
    ev_break(loop, EVBREAK_ALL);
}

static void usage(const char *prog)
{
    fprintf(stderr, "Usage: %s [-h docroot] [-a addr] [-s addr -C cert -K key] [-r]\n"
            "          -h docroot  # document root, default is .\n"
            "          -a addr     # address to listen on\n"
            "          -s addr     # address to listen on with TLS\n"
            "          -C cert     # TLS certificate\n"
            "          -K key      # TLS private key\n"
            "          -r          # redirect HTTP requests to HTTPS\n", prog);
    exit(1);
}

int main(int argc, char **argv)
{
    struct ev_loop *loop = EV_DEFAULT;
    struct ev_signal sigint_watcher, sigterm_watcher;
    const char *cert = NULL, *key = NULL;
    const char *docroot = ".";
    struct uh_server *srv;
    bool redirect = false;
    bool tls = false;
    int ret = 1;
    int opt;

    srv = uh_server_new(loop);
    if (!srv)
        return 1;

    while ((opt = getopt(argc, argv, "h:a:s:C:K:r")) != -1) {
        switch (opt) {
        case 'h':
            docroot = optarg;
            break;
        case 'a':
            if (srv->listen(srv, optarg, false) < 1)
                goto err;
            break;
        case 's':
            if (srv->listen(srv, optarg, true) < 1)
                goto err;
            tls = true;
            break;
        case 'C':
            cert = optarg;
            break;
        case 'K':
            key = optarg;
            break;
        case 'r':
            redirect = true;
            break;
        default:
            usage(argv[0]);
        }
    }

    if (tls) {
#ifdef SSL_SUPPORT
        if (!cert || !key || srv->ssl_init(srv, cert, key) < 0)
            goto err;
#else
        (void)cert;
        (void)key;
        fprintf(stderr, "built without SSL support\n");
        goto err;
#endif
    }

    signal(SIGPIPE, SIG_IGN);

    srv->https_redirect(srv, redirect);
    srv->set_docroot(srv, docroot);
    srv->set_index_page(srv, "index.html");
    srv->set_conn_closed_cb(srv, conn_closed_cb);

    srv->set_default_handler(srv, file_handler);
    srv->add_path_handler(srv, "^/cgi-bin/", cgi_handler);
    srv->add_path_handler(srv, "^/echo$", echo_handler);
    srv->add_path_handler(srv, "^/upload$", upload_handler);
    srv->add_path_handler(srv, "^/send$", send_handler);
    srv->add_path_handler(srv, "^/send-chunked$", send_chunked_handler);
    srv->add_path_handler(srv, "^/error$", error_handler);
    srv->add_path_handler(srv, "^/redirect$", redirect_handler);
    srv->add_path_handler(srv, "^/error-lines$", error_lines_handler);

    ev_signal_init(&sigint_watcher, signal_cb, SIGINT);
    ev_signal_start(loop, &sigint_watcher);
    ev_signal_init(&sigterm_watcher, signal_cb, SIGTERM);
    ev_signal_start(loop, &sigterm_watcher);

    /* tell the test that the server is ready */
    printf("ready\n");
    fflush(stdout);

    ev_run(loop, 0);
    ret = 0;

err:
    srv->free(srv);
    free(srv);

    ev_loop_destroy(loop);

    return ret;
}
