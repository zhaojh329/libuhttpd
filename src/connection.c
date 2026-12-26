/*
 * MIT License
 *
 * Copyright (c) 2019 Jianhui Zhao <zhaojh329@gmail.com>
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

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <assert.h>
#include <sys/sendfile.h>

#include "uhttpd_internal.h"
#include "utils.h"
#include "file.h"
#include "cgi.h"

static void conn_send(struct uh_connection *conn, const void *data, size_t len)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    if (unlikely(conni->flags & CONN_F_CLOSED))
        return;

    buffer_put_data(&conni->wb, data, len);
    ev_io_start(conni->l->srv->loop, &conni->iow);
}

static void conn_send_chunk(struct uh_connection *conn, const void *data, size_t len)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct buffer *wb = &conni->wb;

    if (unlikely(conni->flags & CONN_F_CLOSED))
        return;

    /* a zero-length chunk would end the response */
    if (len == 0)
        return;

    buffer_put_printf(wb, "%zX\r\n", len);
    buffer_put_data(wb, data, len);
    buffer_put_data(wb, "\r\n", 2);
    ev_io_start(conni->l->srv->loop, &conni->iow);
}

static void conn_vprintf(struct uh_connection *conn, const char *format, va_list arg)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    if (unlikely(conni->flags & CONN_F_CLOSED))
        return;

    buffer_put_vprintf(&conni->wb, format, arg);
    ev_io_start(conni->l->srv->loop, &conni->iow);
}

static void conn_vprintf_chunk(struct uh_connection *conn, const char *format, va_list arg)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct buffer *wb = &conni->wb;
    va_list ap;
    int len;

    if (unlikely(conni->flags & CONN_F_CLOSED))
        return;

    va_copy(ap, arg);
    len = vsnprintf(NULL, 0, format, ap);
    va_end(ap);

    /* a zero-length chunk would end the response */
    if (len <= 0)
        return;

    buffer_put_printf(wb, "%X\r\n", len);
    buffer_put_vprintf(wb, format, arg);
    buffer_put_data(wb, "\r\n", 2);

    ev_io_start(conni->l->srv->loop, &conni->iow);
}

static inline void conn_printf(struct uh_connection *conn, const char *format, ...)
{
    va_list arg;

    va_start(arg, format);
    conn_vprintf(conn, format, arg);
    va_end(arg);
}

static inline void conn_printf_chunk(struct uh_connection *conn, const char *format, ...)
{
    va_list arg;

    va_start(arg, format);
    conn_vprintf_chunk(conn, format, arg);
    va_end(arg);
}

static void conn_send_header_v(struct uh_connection *conn, const char *name, const char *value, va_list arg)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct buffer *wb = &conni->wb;

    buffer_put_printf(wb, "%s: ", name);
    buffer_put_vprintf(wb, value, arg);
    buffer_put_data(wb, "\r\n", 2);
    ev_io_start(conni->l->srv->loop, &conni->iow);
}

static inline void conn_send_header(struct uh_connection *conn, const char *name, const char *value, ...)
{
    va_list arg;

    va_start(arg, value);
    conn_send_header_v(conn, name, value, arg);
    va_end(arg);
}

static inline void conn_end_headers(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    buffer_put_data(&conni->wb, "\r\n", 2);
    ev_io_start(conni->l->srv->loop, &conni->iow);

    if (conni->resp.chunked) {
        conn->send = conn_send_chunk;
        conn->printf = conn_printf_chunk;
        conn->vprintf = conn_vprintf_chunk;
    } else {
        conn->send = conn_send;
        conn->printf = conn_printf;
        conn->vprintf = conn_vprintf;
    }
}

static inline bool conn_is_http11(struct uh_connection_internal *conn)
{
    const llhttp_t *parser = &conn->parser;

    return parser->http_major > 1 || (parser->http_major == 1 && parser->http_minor > 0);
}

static void conn_send_head_v(struct uh_connection *conn, int code, int64_t content_length, const char *reason, va_list arg)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    const struct uh_str path = conn->get_path(conn);
    struct buffer *wb = &conni->wb;
    char addr_str[INET6_ADDRSTRLEN];
    int port;

    /* HTTP/1.0 has no chunked encoding, and RFC 9112 section 6.1 forbids sending it */
    conni->resp.until_close = content_length == UH_CONTENT_LENGTH_NONE ||
        (content_length < 0 && !conn_is_http11(conni));
    conni->resp.chunked = content_length < 0 && !conni->resp.until_close;

    if (likely(!reason))
        reason = uh_status_str(code);

    log_info("%s %d  %s %.*s - %d %s\n", addr_str, (saddr2str(&conni->paddr.sa, addr_str, sizeof(addr_str), &port) ? port : 0),
        uh_method_str(conni->parser.method), (int)path.len, path.p, code, reason);

    buffer_put_printf(wb, "HTTP/1.1 %d ", code);
    buffer_put_vprintf(wb, reason, arg);
    buffer_put_printf(wb, "\r\nServer: Libuhttpd/%s\r\n", UHTTPD_VERSION_STRING);

    if (conni->resp.chunked)
        buffer_put_printf(wb, "%s", "Transfer-Encoding: chunked\r\n");
    else if (!conni->resp.until_close)
        buffer_put_printf(wb, "Content-Length: %" PRIu64 "\r\n", content_length);

    if (conni->resp.until_close || !llhttp_should_keep_alive(&conni->parser))
        buffer_put_printf(wb, "%s", "Connection: close\r\n");

    conn->send_header = conn_send_header;
    conn->end_headers = conn_end_headers;

    ev_io_start(conni->l->srv->loop, &conni->iow);
}

static inline void conn_send_head(struct uh_connection *conn, int code, int64_t content_length, const char *reason, ...)
{
    va_list arg;

    va_start(arg, reason);
    conn_send_head_v(conn, code, content_length, reason, arg);
    va_end(arg);
}

static void conn_end_response(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct ev_loop *loop = conni->l->srv->loop;

    if (unlikely(conni->flags & CONN_F_CLOSED))
        return;

    if (conni->resp.until_close || !llhttp_should_keep_alive(&conni->parser))
        conni->flags |= CONN_F_SEND_AND_CLOSE;

    if (conni->flags & CONN_F_SEND_AND_CLOSE)
        ev_io_stop(loop, &conni->ior);

    /* last chunk */
    if (conni->resp.chunked)
        buffer_put_data(&conni->wb, "0\r\n\r\n", 5);

    ev_io_start(loop, &conni->iow);

    /*
     * Keep timing the connection: the response still has to be written, and
     * after it a keep-alive connection may sit idle.  Stopping the timer here
     * left both untimed, so a client that stopped reading, or simply went
     * quiet after its request, held the connection for ever.
     */
    conni->activity = ev_now(loop);
    ev_timer_stop(loop, &conni->timer);
    ev_timer_set(&conni->timer, UHTTPD_CONNECTION_TIMEOUT, 0.0);
    ev_timer_start(loop, &conni->timer);

    conni->handler = NULL;

    conn->send_header = NULL;
    conn->end_headers = NULL;
    conn->send = NULL;
    conn->printf = NULL;
    conn->vprintf = NULL;
}

static void conn_send_error(struct uh_connection *conn, int code, const char *message, ...)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    va_list arg;
    int len = 0;

    if (unlikely(conni->flags & CONN_F_SEND_AND_CLOSE))
        return;

    if (message) {
        va_start(arg, message);
        len = vsnprintf(NULL, 0, message, arg);
        va_end(arg);

        if (len < 0)
            len = 0;
    }

    /* the message goes to the body: in the head, a line break in it would start a new header */
    conn_send_head(conn, code, len, NULL);

    conn_send_header(conn, "Content-Type", "text/plain");

    if (llhttp_should_keep_alive(&conni->parser))
        conn_send_header(conn, "Connection", "close");

    conni->flags |= CONN_F_SEND_AND_CLOSE;

    conn_end_headers(conn);

    if (len > 0 && conni->parser.method != HTTP_HEAD) {
        va_start(arg, message);
        conn_vprintf(conn, message, arg);
        va_end(arg);
    }

    conn_end_response(conn);
}

static void conn_send_redirect(struct uh_connection *conn, int code, const char *location, ...)
{
    va_list arg;

    conn_send_head(conn, code, 0, NULL);

    va_start(arg, location);
    conn_send_header_v(conn, "Location", location, arg);
    va_end(arg);

    conn_end_headers(conn);
    conn_end_response(conn);
}

static bool conn_https_redirect(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_str host = conn->get_header(conn, "host");
    struct uh_str url = conn->get_uri(conn);
    struct sockaddr_in6 sin6;
    struct uh_listener *l;
    int tls_port = -1;
    int host_len = 0;
    const char *p;

    if (conni->l->ssl)
        return false;

    list_for_each_entry(l, &conni->l->srv->listeners, list) {
        socklen_t sl = sizeof(struct sockaddr_in6);

        if (!l->ssl)
            continue;

        getsockname(l->sock, (struct sockaddr *)&sin6, &sl);

        if (sin6.sin6_family != conni->saddr.sa.sa_family)
            continue;

        if (tls_port != -1 && ntohs(sin6.sin6_port) != 443)
			continue;

		tls_port = ntohs(sin6.sin6_port);
    }

    if (tls_port == -1)
        return false;

    if (host.len == 0)
        return false;

    host_len = 0;
    p = host.p;

    while (p < host.p + host.len) {
        if (*p++ == ']') {
            host_len = p - host.p - 1;
            break;
        }
    }

    if (host_len == 0) {
        p = host.p;
        while (p < host.p + host.len) {
            if (*p++ == ':') {
                host_len = p - host.p - 1;
                break;
            }
        }
    }

    if (host_len == 0)
        host_len = host.len;

    if (tls_port == 443)
        conn->send_redirect(conn, UH_STATUS_TEMPORARY_REDIRECT,
            "https://%.*s%.*s", host_len, host.p, (int)url.len, url.p);
    else
        conn->send_redirect(conn, UH_STATUS_TEMPORARY_REDIRECT,
            "https://%.*s:%d%.*s", host_len, host.p, tls_port, (int)url.len, url.p);

    return true;
}

static void conn_check_expect_100_continue(struct uh_connection *conn)
{
    struct uh_str expect = conn->get_header(conn, "Expect");

    if (uh_str_equal_case(&expect, "100-continue")) {
        conn->send_head(conn, UH_STATUS_CONTINUE, 0, NULL);
        conn->end_headers(conn);
    }
}

static inline const struct sockaddr *conn_get_paddr(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return &conni->paddr.sa;
}

static inline const struct sockaddr *conn_get_saddr(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return &conni->saddr.sa;
}

static inline enum uh_method conn_get_method(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return conni->parser.method;
}

static inline const char *conn_get_method_str(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return uh_method_str(conni->parser.method);
}

/* offset of the request field */
#define ROF(c, a) (a - (const char *)c->rb.data)

/* data of the request field */
#define O2D(c, o) ((const char *)c->rb.data + o)

static struct uh_str conn_get_uri(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_request *req = &conni->req;
    struct uh_str uri;

    uri.p = O2D(conni, req->url.offset);
    uri.len = req->url.length;

    return uri;
}

static struct uh_str conn_get_path(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_request *req = &conni->req;
    struct uh_str path;

    path.p = O2D(conni, req->path.offset);
    path.len = req->path.length;

    return path;
}

static struct uh_str conn_get_query(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_request *req = &conni->req;
    struct uh_str query = {};

    if (!req->has_query)
        return query;

    query.p = O2D(conni, req->query.offset);
    query.len = req->query.length;

    return query;
}

static struct uh_str conn_get_header(struct uh_connection *conn, const char *name)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_request *req = &conni->req;
    int name_len = strlen(name);
    struct uh_str value = {};
    int i;

    for (i = 0; i < UHTTPD_MAX_HEADER_NUM; i++) {
        if (req->headers[i].field.offset == 0)
            return value;

        if (req->headers[i].field.length != name_len)
            continue;

        if (!strncasecmp(O2D(conni, req->headers[i].field.offset), name, name_len)) {
            value.p = O2D(conni, req->headers[i].value.offset);
            value.len = req->headers[i].value.length;
        }
    }

    return value;
}

static void conn_traverse_headers(struct uh_connection *conn,
        bool (*cb)(const struct uh_str name, const struct uh_str value, void *arg), void *arg)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_request *req = &conni->req;
    struct uh_str name, value;
    int i;

    for (i = 0; i < UHTTPD_MAX_HEADER_NUM; i++) {
        if (req->headers[i].field.offset == 0)
            return;

        name.p = O2D(conni, req->headers[i].field.offset);
        name.len = req->headers[i].field.length;

        value.p = O2D(conni, req->headers[i].value.offset);
        value.len = req->headers[i].value.length;

        if (!cb(name, value, arg))
            return;
    }
}

static uint64_t conn_get_content_length(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    /*
     * Like http-parser did: UINT64_MAX if the request has no Content-Length
     * header (no body, or a chunked one). llhttp would report 0.
     */
    if (!(conni->parser.flags & F_CONTENT_LENGTH))
        return UINT64_MAX;

    return conni->parser.content_length;
}

static struct uh_str conn_get_body(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_request *req = &conni->req;
    struct uh_str body;

    body.p = O2D(conni, req->body.offset);
    body.len = req->body.length;

    return body;
}

static struct uh_str conn_extract_body(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;
    struct uh_str body = conn_get_body(conn);

    conni->req.body.consumed = true;

    return body;
}

static void conn_close(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    /*
     * This may be called from a handler while llhttp is running one of our
     * callbacks, where llhttp_pause() must not be used: the callbacks check
     * the flag and pause the parser instead, and conn_http_parse() frees the
     * connection.
     */
    conni->flags |= CONN_F_CLOSED;
}

static int on_message_begin_cb(llhttp_t *parser)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_request *req = &conn->req;

    memset(req, 0, sizeof(struct uh_request));
    memset(&conn->resp, 0, sizeof(struct uh_response));

    req->last_was_header_value = true;

    ev_timer_start(conn->l->srv->loop, &conn->timer);

    return 0;
}

static int on_url_cb(llhttp_t *parser, const char *at, size_t length)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_request *req = &conn->req;

    if (req->url.offset == 0)
        req->url.offset = ROF(conn, at);
    req->url.length += length;

    return 0;
}

static int on_header_field_cb(llhttp_t *parser, const char *at, size_t length)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_request *req = &conn->req;

    if (req->last_was_header_value) {
        req->last_was_header_value = false;
        req->header_num++;

        if (req->header_num == UHTTPD_MAX_HEADER_NUM) {
            log_err("Header too more\n");
            llhttp_set_error_reason(parser, "Too many headers");
            return HPE_USER;
        }

        req->headers[req->header_num - 1].field.offset = ROF(conn, at);
    }

    req->headers[req->header_num - 1].field.length += length;

    return 0;
}

static int on_header_value_cb(llhttp_t *parser, const char *at, size_t length)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_request *req = &conn->req;

    if (!req->last_was_header_value) {
        req->last_was_header_value = true;
        req->headers[req->header_num - 1].value.offset = ROF(conn, at);
    }

    req->headers[req->header_num - 1].value.length += length;

    return 0;
}

static bool match_path(struct uh_str *path, const char *needle, int needlelen, uint8_t flags)
{
    int match = 0;

    if (path->len < needlelen)
        return false;

    if (flags & UH_PATH_MATCH_START) {
        if (strncmp(path->p, needle, needlelen))
            return false;
        match++;
    }

    if (flags & UH_PATH_MATCH_END) {
        if (strncmp(path->p + (path->len - needlelen), needle, needlelen))
            return false;
        match++;
    }

    if (!match && !memmem(path->p, path->len, needle, needlelen))
        return false;

    return true;
}

static void *find_path_handler(struct uh_connection_internal *conn, struct list_head *head, struct uh_str *path)
{
    struct uh_path_handler *h;

    list_for_each_entry(h, head, list) {
        if (match_path(path, h->path, h->len, h->flags))
            return h->handler;
    }

    return NULL;
}

static void *find_plugin_handler(struct uh_connection_internal *conn, struct list_head *head, struct uh_str *path)
{
    struct uh_plugin *p;

    list_for_each_entry(p, head, list) {
        if (match_path(path, p->path, p->len, p->flags))
            return p->h->handler;
    }

    return NULL;
}

/*
 * Find the path and the query string in the request target. llhttp has no URL
 * parser: skip the scheme and authority of an absolute-form target
 * ("http://host/path?x"), then the path ends at '?' or '#' and the query at '#'.
 */
static void split_url(struct uh_connection_internal *conn)
{
    struct uh_request *req = &conn->req;
    const char *url = O2D(conn, req->url.offset);
    size_t len = req->url.length;
    size_t start = 0, end, qend;

    if (len > 0 && url[0] != '/') {
        const char *sep = memmem(url, len, "://", 3);

        if (sep) {
            start = sep - url + 3;
            while (start < len && url[start] != '/' && url[start] != '?' && url[start] != '#')
                start++;
        }
    }

    for (end = start; end < len && url[end] != '?' && url[end] != '#'; end++)
        ;

    req->path.offset = req->url.offset + start;
    req->path.length = end - start;

    if (end < len && url[end] == '?') {
        for (qend = end + 1; qend < len && url[qend] != '#'; qend++)
            ;

        req->has_query = true;
        req->query.offset = req->url.offset + end + 1;
        req->query.length = qend - end - 1;
    }
}

static int on_headers_complete(llhttp_t *parser)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_server_internal *srv = conn->l->srv;
    struct uh_request *req = &conn->req;
    uh_path_handler_prototype handler;
    struct uh_str path;

    /* the server is no proxy: what follows a CONNECT request is tunnel data */
    if (parser->method == HTTP_CONNECT) {
        conn_send_error(&conn->com, UH_STATUS_NOT_IMPLEMENTED, NULL);
        return -1;
    }

    /*
     * The server speaks no other protocol, so ignore Upgrade, as RFC 9110
     * section 7.8 allows, and answer the request with HTTP/1.1. llhttp would
     * otherwise stop after the request and leave the rest of the connection
     * to the other protocol.
     */
    parser->upgrade = 0;

    canonpath((char *)O2D(conn, req->url.offset), &req->url.length);

    split_url(conn);

    path.p = O2D(conn, req->path.offset);
    path.len = req->path.length;

    handler = find_path_handler(conn, &srv->handlers, &path);
    if (!handler)
        handler = find_plugin_handler(conn, &srv->plugins, &path);

    if (!handler)
        handler = srv->default_handler;

    if (!handler) {
        conn_send_error(&conn->com, UH_STATUS_NOT_FOUND, NULL);
        return -1;
    }

    conn->handler = handler;
    handler(&conn->com, UH_EV_HEAD_COMPLETE);

    if (conn->flags & CONN_F_CLOSED)
        return HPE_PAUSED;

    if (conn->flags & CONN_F_SEND_AND_CLOSE)
        return -1;

    return 0;
}

static int on_body_cb(llhttp_t *parser, const char *at, size_t length)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_request *req = &conn->req;

    if (req->body.offset == 0) {
        req->body.offset = ROF(conn, at);
    } else {
        char *end = (char *)O2D(conn, req->body.offset + req->body.length);

        /*
         * With chunked encoding the chunk framing lies between the pieces of
         * the body. Move this piece next to the previous one, over framing
         * that the parser has already read, so that get_body() returns the
         * body alone.
         */
        if (end != at)
            memmove(end, at, length);
    }
    req->body.length += length;

    conn->handler(&conn->com, UH_EV_BODY);

    if (conn->flags & CONN_F_CLOSED)
        return HPE_PAUSED;

    if (conn->flags & CONN_F_SEND_AND_CLOSE)
        return -1;

    if (req->body.consumed) {
        req->body.consumed = false;

        /*
         * Only note what can go: the parser is still reading from the buffer,
         * and with chunked encoding more data follows the body. Everything
         * from the first extracted byte to here has been parsed and is either
         * extracted body or chunk framing.
         */
        if (req->discard.end == 0)
            req->discard.start = req->body.offset;
        req->discard.end = ROF(conn, at + length);

        req->body.offset = 0;
        req->body.length = 0;
    }

    return 0;
}

static int on_message_complete_cb(llhttp_t *parser)
{
    struct uh_connection_internal *conn = (struct uh_connection_internal *)parser->data;
    struct uh_server_internal *srv = conn->l->srv;

    ev_timer_stop(srv->loop, &conn->timer);

    if (!conn->l->srv->https_redirect || !conn_https_redirect(&conn->com))
        conn->handler(&conn->com, UH_EV_COMPLETE);

    /* parse the next request only after this response has been sent */
    return HPE_PAUSED;
}

static llhttp_settings_t settings = {
    .on_message_begin = on_message_begin_cb,
    .on_url = on_url_cb,
    .on_header_field = on_header_field_cb,
    .on_header_value = on_header_value_cb,
    .on_headers_complete = on_headers_complete,
    .on_body = on_body_cb,
    .on_message_complete = on_message_complete_cb
};

static bool conn_closed(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return __sync_fetch_and_or(&conni->closed, 0);
}

static void conn_incref(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    if (!conni)
        return;

    __sync_add_and_fetch(&conni->refcount, 1);
}

static void conn_decref(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    if (!conni)
        return;

    if (__sync_sub_and_fetch(&conni->refcount, 1))
        return;

    log_debug("Free connection: %p\n", conn);

    free(conn);
}

void conn_free(struct uh_connection_internal *conn)
{
    struct ev_loop *loop = conn->l->srv->loop;
    char addr_str[INET6_ADDRSTRLEN];
    int port;

    conn->flags |= CONN_F_CLOSED;

    if (__sync_fetch_and_or(&conn->closed, 1)) {
        conn_decref((struct uh_connection *)conn);
        return;
    }

    ev_timer_stop(loop, &conn->timer);
    ev_io_stop(loop, &conn->ior);
    ev_io_stop(loop, &conn->iow);

    buffer_free(&conn->rb);
    buffer_free(&conn->wb);

    if (conn->file.fd > 0)
        close(conn->file.fd);

    list_del(&conn->list);

#ifdef SSL_SUPPORT
    ssl_session_free(conn->ssl);
#endif

  if (conn->l->srv->conn_closed_cb)
        conn->l->srv->conn_closed_cb(&conn->com);

    if (conn->sock > 0)
        close(conn->sock);

    cgi_free(conn);

    log_debug("Connection(%s %d) closed\n", addr_str,
            (saddr2str(&conn->paddr.sa, addr_str, sizeof(addr_str), &port) ? port : 0));

    conn_decref((struct uh_connection *)conn);
}

static void conn_http_parse(struct uh_connection_internal *conn)
{
    llhttp_t *parser = &conn->parser;
    struct uh_request *req = &conn->req;
    struct buffer *rb = &conn->rb;
    const char *data = (const char *)buffer_data(rb) + req->length;
    size_t length = buffer_length(rb) - req->length;
    const char *reason;
    llhttp_errno_t err;
    size_t nparsed;

    /* closed by a handler outside of a parser callback */
    if (conn->flags & CONN_F_CLOSED) {
        conn_free(conn);
        return;
    }

    if (llhttp_get_errno(parser) == HPE_PAUSED)
        return;

    err = llhttp_execute(parser, data, length);
    if (conn->flags & CONN_F_CLOSED) {
        conn_free(conn);
        return;
    }

    switch (err) {
    case HPE_OK:
    case HPE_PAUSED:
        /* when paused, llhttp stopped right after the completed request */
        if (err == HPE_OK)
            nparsed = length;
        else
            nparsed = llhttp_get_error_pos(parser) - data;

        req->length += nparsed;

        /* drop the body data the handler extracted, now that the parser has returned */
        if (req->discard.end > 0) {
            size_t start = req->discard.start;
            size_t end = req->discard.end;
            uint8_t *p = buffer_data(rb);

            memmove(p + start, p + end, buffer_length(rb) - end);
            buffer_truncate(rb, buffer_length(rb) - (end - start));
            req->length -= end - start;

            req->discard.start = 0;
            req->discard.end = 0;
        }

        /* paused in on_message_complete */
        if (err == HPE_PAUSED) {
            buffer_pull(rb, NULL, req->length);
            req->length = 0;
        }
        return;

    default:
        reason = llhttp_get_error_reason(parser);
        if (!reason)
            reason = llhttp_errno_name(err);
        conn_send_error(&conn->com, UH_STATUS_BAD_REQUEST, "%s", reason);
        return;
    }
}

#ifdef SSL_SUPPORT
static void on_ssl_verify_error(int error, const char *str, void *arg)
{
    log_warn("SSL certificate error(%d): %s\n", error, str);
}

/* -1 error, 0 pending, 1 ok */
static int ssl_negotiated(struct uh_connection_internal *conn)
{
    char err_buf[128];
    int ret;

    ret = ssl_accept(conn->ssl, on_ssl_verify_error, NULL);
    if (ret == SSL_WANT_READ || ret == SSL_WANT_WRITE)
        return 0;

    if (ret == SSL_ERROR) {
        log_err("ssl connect error: %s\n", ssl_last_error_string(conn->ssl, err_buf, sizeof(err_buf)));
        return -1;
    }

    conn->flags |= CONN_F_SSL_HANDSHAKE_DONE;

    return 1;
}

static int conn_ssl_read(int fd, void *buf, size_t count, void *arg)
{
    struct uh_connection_internal *conn = arg;
    static char err_buf[128];
    int ret;

    ret = ssl_read(conn->ssl, buf, count);
    if (ret == SSL_ERROR) {
        log_err("ssl_read: %s\n", ssl_last_error_string(conn->ssl, err_buf, sizeof(err_buf)));
        return P_FD_ERR;
    }

    if (ret == SSL_WANT_READ || ret == SSL_WANT_WRITE)
        return P_FD_PENDING;

    return ret;
}
#endif

static void conn_write_cb(struct ev_loop *loop, struct ev_io *w, int revents)
{
    struct uh_connection_internal *conn = container_of(w, struct uh_connection_internal, iow);
    int ret;

    if (conn->ssl) {
#ifdef SSL_SUPPORT
        static char err_buf[128];
        struct buffer *b = &conn->wb;

        if (!likely((conn->flags & CONN_F_SSL_HANDSHAKE_DONE))) {
            ret = ssl_negotiated(conn);
            if (ret < 0)
                goto err;
            if (ret == 0)
                return;
        }

        ret = ssl_write(conn->ssl, buffer_data(b), buffer_length(b));
        if (ret == SSL_ERROR) {
            log_err("ssl_write: %s\n", ssl_last_error_string(conn->ssl, err_buf, sizeof(err_buf)));
            goto err;
        }

        if (ret == SSL_WANT_READ || ret == SSL_WANT_WRITE)
            return;

        buffer_pull(b, NULL, ret);
#endif
    } else {
        ret = buffer_pull_to_fd(&conn->wb, w->fd, -1);
        if (ret < 0) {
            log_err("write error: %s\n", strerror(errno));
            goto err;
        }
    }

    /* a peer that is still taking the response is not idle */
    conn->activity = ev_now(loop);

    if (buffer_length(&conn->wb) == 0) {
        if (conn->file.fd > 0) {
#ifdef SSL_SUPPORT
            if (conn->ssl) {
                bool eof;
                if (buffer_put_fd(&conn->wb, conn->file.fd, 8192, &eof) < 0 || eof) {
                    close(conn->file.fd);
                    conn->file.fd = -1;
                }
                return;
            } else {
#endif
                ret = sendfile(w->fd, conn->file.fd, NULL, conn->file.size);
                if (ret < 0) {
                    if (errno != EAGAIN) {
                        log_err("write error: %s\n", strerror(errno));
                        goto err;
                    }
                    return;
                }

                if (ret < conn->file.size) {
                    conn->file.size -= ret;
                    return;
                }

                close(conn->file.fd);
                conn->file.fd = -1;
#ifdef SSL_SUPPORT
            }
#endif
        }

        if (conn->flags & CONN_F_SEND_AND_CLOSE) {
            goto err;
        } else {
            char addr_str[INET6_ADDRSTRLEN];
            int port;

            ev_io_stop(loop, w);

            /* already called conn_end_response, then enable parsing */
            if (!conn->handler && !conn->cgi) {
                log_debug("%s %d response end\n", addr_str,
                    (saddr2str(&conn->paddr.sa, addr_str, sizeof(addr_str), &port) ? port : 0));

                llhttp_resume(&conn->parser);

                if (buffer_length(&conn->rb) > 0)
                    conn_http_parse(conn);
            }
        }
    }

    return;

err:
    conn_free(conn);
}

static void conn_read_cb(struct ev_loop *loop, struct ev_io *w, int revents)
{
    struct uh_connection_internal *conn = container_of(w, struct uh_connection_internal, ior);
    struct buffer *rb = &conn->rb;
    bool eof;
    int ret;

    if (conn->flags & CONN_F_SEND_AND_CLOSE) {
        ev_io_stop(loop, w);
        return;
    }

    conn->activity = ev_now(loop);

    if (conn->ssl) {
#ifdef SSL_SUPPORT
        if (!likely((conn->flags & CONN_F_SSL_HANDSHAKE_DONE))) {
            ret = ssl_negotiated(conn);
            if (ret < 0)
                goto err;
            if (ret == 0)
                return;
        }

        ret = buffer_put_fd_ex(&conn->rb, w->fd, -1, &eof, conn_ssl_read, conn);
        if (ret < 0)
            goto err;
#endif
    } else {
        ret = buffer_put_fd(rb, w->fd, -1, &eof);
        if (ret < 0) {
            log_err("read error: %s\n", strerror(errno));
            goto err;
        }
    }

    if (eof)
        goto err;

    conn_http_parse(conn);

    return;

err:
    conn_free(conn);
}

static void keepalive_cb(struct ev_loop *loop, struct ev_timer *w, int revents)
{
    struct uh_connection_internal *conn = container_of(w, struct uh_connection_internal, timer);
    ev_tstamp after = conn->activity + UHTTPD_CONNECTION_TIMEOUT - ev_now(loop);

    if (after > 0) {
        ev_timer_set(w, after, 0.0);
        ev_timer_start(loop, w);
        return;
    }

    /*
     * No request is being received: the connection is idle between
     * requests, or a response is stuck because the peer stopped reading it.
     * There is nobody to send a 408 to - it would queue behind the stuck
     * response, or answer a request that was never made - so just close.
     * A request whose head is still arriving gets the 408 as before.
     */
    if ((!conn->handler && buffer_length(&conn->rb) == 0) ||
            (conn->flags & CONN_F_SEND_AND_CLOSE) ||
            buffer_length(&conn->wb) > 0) {
        conn_free(conn);
        return;
    }

    conn_send_error(&conn->com, UH_STATUS_REQUEST_TIMEOUT, NULL);
}

static struct uh_server *conn_get_server(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return &conni->l->srv->com;
}

static struct ev_loop *conn_get_loop(struct uh_connection *conn)
{
    struct uh_connection_internal *conni = (struct uh_connection_internal *)conn;

    return conni->l->srv->loop;
}

static void conn_init_cb(struct uh_connection *conn)
{
    conn->get_server = conn_get_server;
    conn->get_loop = conn_get_loop;

    conn->get_paddr = conn_get_paddr;
    conn->get_saddr = conn_get_saddr;
    conn->get_method = conn_get_method;
    conn->get_method_str = conn_get_method_str;
    conn->get_uri = conn_get_uri;
    conn->get_path = conn_get_path;
    conn->get_query = conn_get_query;
    conn->get_header = conn_get_header;
    conn->traverse_headers = conn_traverse_headers;
    conn->get_content_length = conn_get_content_length;
    conn->get_body = conn_get_body;
    conn->extract_body = conn_extract_body;

    conn->send_head = conn_send_head;

    conn->send_error = conn_send_error;
    conn->send_redirect = conn_send_redirect;
    conn->https_redirect = conn_https_redirect;

    conn->check_expect_100_continue = conn_check_expect_100_continue;

    conn->end_response = conn_end_response;

    conn->serve_file = serve_file;
    conn->download_file = download_file;
    conn->serve_cgi = serve_cgi;

    conn->closed = conn_closed;
    conn->close = conn_close;

    conn->incref = conn_incref;
    conn->decref = conn_decref;
}

void uh_new_connection(struct uh_listener *l, int sock, struct sockaddr *addr)
{
    socklen_t sl = sizeof(struct sockaddr_in6);
    struct uh_server_internal *srv = l->srv;
    struct uh_connection_internal *conn;

    conn = calloc(1, sizeof(struct uh_connection_internal));
    if (!conn) {
        log_err("malloc: %s\n", strerror(errno));
        return;
    }

    /* calloc() is not enough: buffer_init() sets the defaults, growth among them */
    buffer_init(&conn->rb, 0);
    buffer_init(&conn->wb, 0);

    conn->l = l;
    conn->sock = sock;
    conn->activity = ev_now(srv->loop);

    if (addr->sa_family == AF_INET)
        memcpy(&conn->paddr, addr, sizeof(struct sockaddr_in));
    else
        memcpy(&conn->paddr, addr, sizeof(struct sockaddr_in6));

    getsockname(sock, &conn->saddr.sa, &sl);

    ev_io_init(&conn->iow, conn_write_cb, sock, EV_WRITE);

    ev_io_init(&conn->ior, conn_read_cb, sock, EV_READ);
    ev_io_start(srv->loop, &conn->ior);

    ev_timer_init(&conn->timer, keepalive_cb, UHTTPD_CONNECTION_TIMEOUT, 0.0);
    ev_timer_start(srv->loop, &conn->timer);

#ifdef SSL_SUPPORT
    if (l->ssl)
        conn->ssl = ssl_session_new(srv->ssl_ctx, sock);
#endif

    llhttp_init(&conn->parser, HTTP_REQUEST, &settings);

    conn->parser.data = conn;

    conn_init_cb(&conn->com);

    conn_incref((struct uh_connection *)conn);

    list_add(&conn->list, &srv->conns);

    log_debug("Alloc connection: %p\n", conn);
}
