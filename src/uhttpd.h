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

#ifndef LIBUHTTPD_UHTTPD_H
#define LIBUHTTPD_UHTTPD_H

#include <sys/types.h>
#include <stdbool.h>
#include <stdarg.h>
#include <ev.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "config.h"
#include "utils.h"
#include "log.h"

/*
 * Request methods: UH_HTTP_GET, UH_HTTP_POST, ...
 * XX(number, name, string)
 */
#define UH_METHOD_MAP(XX) \
    XX(0, DELETE, DELETE) \
    XX(1, GET, GET) \
    XX(2, HEAD, HEAD) \
    XX(3, POST, POST) \
    XX(4, PUT, PUT) \
    XX(5, CONNECT, CONNECT) \
    XX(6, OPTIONS, OPTIONS) \
    XX(7, TRACE, TRACE) \
    XX(8, COPY, COPY) \
    XX(9, LOCK, LOCK) \
    XX(10, MKCOL, MKCOL) \
    XX(11, MOVE, MOVE) \
    XX(12, PROPFIND, PROPFIND) \
    XX(13, PROPPATCH, PROPPATCH) \
    XX(14, SEARCH, SEARCH) \
    XX(15, UNLOCK, UNLOCK) \
    XX(16, BIND, BIND) \
    XX(17, REBIND, REBIND) \
    XX(18, UNBIND, UNBIND) \
    XX(19, ACL, ACL) \
    XX(20, REPORT, REPORT) \
    XX(21, MKACTIVITY, MKACTIVITY) \
    XX(22, CHECKOUT, CHECKOUT) \
    XX(23, MERGE, MERGE) \
    XX(24, MSEARCH, M-SEARCH) \
    XX(25, NOTIFY, NOTIFY) \
    XX(26, SUBSCRIBE, SUBSCRIBE) \
    XX(27, UNSUBSCRIBE, UNSUBSCRIBE) \
    XX(28, PATCH, PATCH) \
    XX(29, PURGE, PURGE) \
    XX(30, MKCALENDAR, MKCALENDAR) \
    XX(31, LINK, LINK) \
    XX(32, UNLINK, UNLINK) \
    XX(33, SOURCE, SOURCE) \
    XX(34, PRI, PRI) \
    XX(46, QUERY, QUERY)

enum uh_method {
#define XX(num, name, string) UH_HTTP_##name = num,
    UH_METHOD_MAP(XX)
#undef XX
};

/*
 * Response status codes: UH_STATUS_OK, UH_STATUS_NOT_FOUND, ...
 * XX(code, name, reason phrase)
 */
#define UH_STATUS_MAP(XX) \
    XX(100, CONTINUE, "Continue") \
    XX(101, SWITCHING_PROTOCOLS, "Switching Protocols") \
    XX(102, PROCESSING, "Processing") \
    XX(103, EARLY_HINTS, "Early Hints") \
    XX(200, OK, "OK") \
    XX(201, CREATED, "Created") \
    XX(202, ACCEPTED, "Accepted") \
    XX(203, NON_AUTHORITATIVE_INFORMATION, "Non-Authoritative Information") \
    XX(204, NO_CONTENT, "No Content") \
    XX(205, RESET_CONTENT, "Reset Content") \
    XX(206, PARTIAL_CONTENT, "Partial Content") \
    XX(207, MULTI_STATUS, "Multi-Status") \
    XX(208, ALREADY_REPORTED, "Already Reported") \
    XX(226, IM_USED, "IM Used") \
    XX(300, MULTIPLE_CHOICES, "Multiple Choices") \
    XX(301, MOVED_PERMANENTLY, "Moved Permanently") \
    XX(302, FOUND, "Found") \
    XX(303, SEE_OTHER, "See Other") \
    XX(304, NOT_MODIFIED, "Not Modified") \
    XX(305, USE_PROXY, "Use Proxy") \
    XX(307, TEMPORARY_REDIRECT, "Temporary Redirect") \
    XX(308, PERMANENT_REDIRECT, "Permanent Redirect") \
    XX(400, BAD_REQUEST, "Bad Request") \
    XX(401, UNAUTHORIZED, "Unauthorized") \
    XX(402, PAYMENT_REQUIRED, "Payment Required") \
    XX(403, FORBIDDEN, "Forbidden") \
    XX(404, NOT_FOUND, "Not Found") \
    XX(405, METHOD_NOT_ALLOWED, "Method Not Allowed") \
    XX(406, NOT_ACCEPTABLE, "Not Acceptable") \
    XX(407, PROXY_AUTHENTICATION_REQUIRED, "Proxy Authentication Required") \
    XX(408, REQUEST_TIMEOUT, "Request Timeout") \
    XX(409, CONFLICT, "Conflict") \
    XX(410, GONE, "Gone") \
    XX(411, LENGTH_REQUIRED, "Length Required") \
    XX(412, PRECONDITION_FAILED, "Precondition Failed") \
    XX(413, PAYLOAD_TOO_LARGE, "Payload Too Large") \
    XX(414, URI_TOO_LONG, "URI Too Long") \
    XX(415, UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type") \
    XX(416, RANGE_NOT_SATISFIABLE, "Range Not Satisfiable") \
    XX(417, EXPECTATION_FAILED, "Expectation Failed") \
    XX(418, IM_A_TEAPOT, "I'm a teapot") \
    XX(421, MISDIRECTED_REQUEST, "Misdirected Request") \
    XX(422, UNPROCESSABLE_ENTITY, "Unprocessable Entity") \
    XX(423, LOCKED, "Locked") \
    XX(424, FAILED_DEPENDENCY, "Failed Dependency") \
    XX(425, TOO_EARLY, "Too Early") \
    XX(426, UPGRADE_REQUIRED, "Upgrade Required") \
    XX(428, PRECONDITION_REQUIRED, "Precondition Required") \
    XX(429, TOO_MANY_REQUESTS, "Too Many Requests") \
    XX(431, REQUEST_HEADER_FIELDS_TOO_LARGE, "Request Header Fields Too Large") \
    XX(451, UNAVAILABLE_FOR_LEGAL_REASONS, "Unavailable For Legal Reasons") \
    XX(500, INTERNAL_SERVER_ERROR, "Internal Server Error") \
    XX(501, NOT_IMPLEMENTED, "Not Implemented") \
    XX(502, BAD_GATEWAY, "Bad Gateway") \
    XX(503, SERVICE_UNAVAILABLE, "Service Unavailable") \
    XX(504, GATEWAY_TIMEOUT, "Gateway Timeout") \
    XX(505, HTTP_VERSION_NOT_SUPPORTED, "HTTP Version Not Supported") \
    XX(506, VARIANT_ALSO_NEGOTIATES, "Variant Also Negotiates") \
    XX(507, INSUFFICIENT_STORAGE, "Insufficient Storage") \
    XX(508, LOOP_DETECTED, "Loop Detected") \
    XX(510, NOT_EXTENDED, "Not Extended") \
    XX(511, NETWORK_AUTHENTICATION_REQUIRED, "Network Authentication Required")

enum uh_status {
#define XX(num, name, string) UH_STATUS_##name = num,
    UH_STATUS_MAP(XX)
#undef XX
};

/* Returns the method name, such as "GET", or "<unknown>" */
const char *uh_method_str(enum uh_method m);

/* Returns the reason phrase of a status code, such as "Not Found", or "<unknown>" */
const char *uh_status_str(int code);

struct uh_str {
    const char *p;
    size_t len;
};

enum {
    UH_EV_HEAD_COMPLETE,
    UH_EV_BODY,
    UH_EV_COMPLETE
};

/* Values of the content_length argument of send_head() for a body of unknown length */
enum {
    UH_CONTENT_LENGTH_CHUNKED = -1, /* use chunked transfer encoding */
    UH_CONTENT_LENGTH_NONE = -2     /* end the body by closing the connection */
};

struct uh_server;

struct uh_connection {
    struct uh_server *(*get_server)(struct uh_connection *conn);
    struct ev_loop *(*get_loop)(struct uh_connection *conn);

    const struct sockaddr *(*get_paddr)(struct uh_connection *conn); /* peer address */
    const struct sockaddr *(*get_saddr)(struct uh_connection *conn); /* server address */
    enum uh_method (*get_method)(struct uh_connection *conn);
    const char *(*get_method_str)(struct uh_connection *conn);
    struct uh_str (*get_uri)(struct uh_connection *conn);
    struct uh_str (*get_path)(struct uh_connection *conn);
    struct uh_str (*get_query)(struct uh_connection *conn);
    struct uh_str (*get_header)(struct uh_connection *conn, const char *name);
    void (*traverse_headers)(struct uh_connection *conn,
            bool (*cb)(const struct uh_str name, const struct uh_str value, void *arg), void *arg);
    uint64_t (*get_content_length)(struct uh_connection *conn);
    struct uh_str (*get_body)(struct uh_connection *conn);
    /* The remain body data will be discurd after this function called */
    struct uh_str (*extract_body)(struct uh_connection *conn);

    /*
    ** This must be called first.
    ** Sends a response head to the client which consist of a status line and some headers.
    ** This method will sends a HTTP header 'Content-Length: num' if content_length is nonnegative,
    ** otherwise sends a HTTP header 'Transfer-Encoding: chunked' for chunked transfer.
    **
    ** If content_length is UH_CONTENT_LENGTH_NONE, it sends neither, but 'Connection: close', and
    ** end_response closes the connection to end the body. This suits event streams (server-sent
    ** events). Otherwise prefer UH_CONTENT_LENGTH_CHUNKED: it keeps the connection open for more
    ** requests, and lets the client detect a truncated body.
    ** HTTP/1.0 has no chunked transfer, so there any negative content_length has this effect.
    */
    void (*send_head)(struct uh_connection *conn, int code, int64_t content_length,
        const char *reason, ...) __attribute__((format(printf, 4, 5)));

    /* Sends a HTTP header */
    void (*send_header)(struct uh_connection *conn,
        const char *name, const char *value, ...) __attribute__((format(printf, 3, 4)));
    /*
    ** Sends a blank line (indicating the end of the HTTP headers in the response).
    ** This must be called before send body.
    */
    void (*end_headers)(struct uh_connection *conn);

    /*
    ** Sends a complete error reply to the client.
    ** The numeric code specifies the HTTP error code. The message is an optional, human
    ** readable description of the error, sent as a text/plain body. If it is NULL, the body
    ** is empty. The connection is closed after the reply.
    */
    void (*send_error)(struct uh_connection *conn, int code, const char *message, ...)
        __attribute__((format(printf, 3, 4)));

    /*
    ** Sends a complete redirect reply to the client.
    ** The numeric code specifies the redirect type:
    **   301: UH_STATUS_MOVED_PERMANENTLY
    **   302: UH_STATUS_FOUND
    **   307: UH_STATUS_TEMPORARY_REDIRECT
    **   308: UH_STATUS_PERMANENT_REDIRECT
    ** The location specifies the resource path.
    */
    void (*send_redirect)(struct uh_connection *conn, int code, const char *location, ...)
        __attribute__((format(printf, 3, 4)));

    /* Redirect HTTP requests to HTTPS if possible */
    bool (*https_redirect)(struct uh_connection *conn);

    /* If received the header 'Expect: 100-continue', then response 'HTTP/1.1 100 Continue' */
    void (*check_expect_100_continue)(struct uh_connection *conn);

    /*
    ** These three methods sends HTTP body to the client.
    ** These three methods can only be called after calls 'end_headers'.
    */
    void (*send)(struct uh_connection *conn, const void *data, size_t len);
    /* restriction: cannot send over 6553 bytes */
    void (*printf)(struct uh_connection *conn, const char *format, ...)
        __attribute__((format(printf, 2, 3)));
    /* restriction: cannot send over 6553 bytes */
    void (*vprintf)(struct uh_connection *conn, const char *format, va_list arg);

    /* Tells libuhttpd that we has replied all data to the client, no any more data to send */
    void (*end_response)(struct uh_connection *conn);

    /* handle file */
    void (*serve_file)(struct uh_connection *conn);

    /*
    ** Content-Disposition: attachment; filename="filename.jpg"
    **
    ** path: The physical path which to download in the server
    ** filename: Most browsers presenting a 'Save as' dialog, prefilled with the value of the filename parameters.
    */
    void (*download_file)(struct uh_connection *conn, const char *path, const char *filename);

    /* handle cgi */
    void (*serve_cgi)(struct uh_connection *conn, int event);

    bool (*closed)(struct uh_connection *conn);
    void (*close)(struct uh_connection *conn);  /* close low level TCP connection */
    void (*incref)(struct uh_connection *conn);
    void (*decref)(struct uh_connection *conn);

    void *userdata;
};

typedef void (*uh_con_closed_cb_prototype)(struct uh_connection *conn);
typedef void (*uh_path_handler_prototype)(struct uh_connection *conn, int event);

struct uh_server {
    struct ev_loop *(*get_loop)(struct uh_server *srv);
    /* Replace the existing loop. Can only be called before calling the listen */
    void (*set_loop)(struct uh_server *srv, struct ev_loop *loop);
    void (*free)(struct uh_server *srv);
    void (*reuse_port)(struct uh_server *srv, bool val);
    /*
    ** listen an address, multiple call allowed
    ** returns the number of successful listen
    **
    ** :80 0:80 0.0.0.0:80 [::]:80
    ** localhost:80 [::1]:80
    */
    int (*listen)(struct uh_server *srv, const char *addr, bool ssl);
#ifdef SSL_SUPPORT
    int (*ssl_init)(struct uh_server *srv, const char *cert, const char *key);
#endif
    int (*load_plugin)(struct uh_server *srv, const char *path);
    void (*set_conn_closed_cb)(struct uh_server *srv, uh_con_closed_cb_prototype cb);
    void (*set_default_handler)(struct uh_server *srv, uh_path_handler_prototype handler);
    /*
    ** ^/cgi-bin/         matches the starting position within the path
    ** ^/cgi-bin/test$    matches the starting position and the ending position within the path
    ** /test               matches any position within the path
    */
    int (*add_path_handler)(struct uh_server *srv, const char *path, uh_path_handler_prototype handler);
    int (*set_docroot)(struct uh_server *srv, const char *path);
    int (*set_index_page)(struct uh_server *srv, const char *name);

    /* Redirect HTTP requests to HTTPS if possible */
    void (*https_redirect)(struct uh_server *srv, bool enable);

    void *userdata;
};

enum {
    UH_PATH_MATCH_START = (1 << 0),
    UH_PATH_MATCH_END   = (1 << 1)
};

struct uh_plugin_handler {
    const char *path;
    uh_path_handler_prototype handler;
};

/*
 *  uh_server_new - creat an uh_server struct and init it
 *  @loop: If NULL will use EV_DEFAULT
 */
struct uh_server *uh_server_new(struct ev_loop *loop);

void uh_server_init(struct uh_server *srv, struct ev_loop *loop);


static inline bool uh_str_equal(const struct uh_str *us, const char *s)
{
    size_t len = strlen(s);

    if (len != us->len)
        return false;

    return !memcmp(us->p, s, len);
}

/* ignoring case */
static inline bool uh_str_equal_case(const struct uh_str *us, const char *s)
{
    size_t len = strlen(s);

    if (len != us->len)
        return false;

    return !strncasecmp(us->p, s, len);
}

#include "handler.h"

#ifdef __cplusplus
}
#endif

#endif
