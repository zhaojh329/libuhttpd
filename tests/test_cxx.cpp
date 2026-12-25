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
 * Checks that uhttpd.h can be used from C++. Don't wrap the include in
 * extern "C": the header has to do that itself, or this fails to link.
 */

#include "uhttpd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            failures++;                                                     \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        }                                                                   \
    } while (0)

/* Never called, but its use of the connection API has to compile */
static void handler(struct uh_connection *conn, int event)
{
    if (event != UH_EV_COMPLETE)
        return;

    struct uh_str path = conn->get_path(conn);

    conn->send_head(conn, UH_STATUS_OK, -1, NULL);
    conn->end_headers(conn);
    conn->printf(conn, "Path: %.*s\n", (int)path.len, path.p);
    conn->end_response(conn);
}

int main()
{
    struct ev_loop *loop = ev_loop_new(EVFLAG_AUTO);
    struct uh_server *srv;
    char path[] = "/a/../b";
    size_t len = strlen(path);

    /* log.h */
    log_level(LOG_ERR);
    log_debug("not printed\n");

    /* utils.h */
    canonpath(path, &len);
    CHECK(len == 2 && !memcmp(path, "/b", 2));

    /* uhttpd.h */
    CHECK(!strcmp(uh_method_str(UH_HTTP_GET), "GET"));
    CHECK(!strcmp(uh_status_str(UH_STATUS_NOT_FOUND), "Not Found"));

    srv = uh_server_new(loop);
    if (!srv) {
        fprintf(stderr, "uh_server_new() failed\n");
        return 1;
    }

    CHECK(srv->get_loop(srv) == loop);
    srv->set_default_handler(srv, handler);
    CHECK(srv->add_path_handler(srv, "^/file$", file_handler) == 0);
    CHECK(srv->add_path_handler(srv, "^/cgi-bin/", cgi_handler) == 0);

    srv->free(srv);
    free(srv);
    ev_loop_destroy(loop);

    return failures ? 1 : 0;
}
