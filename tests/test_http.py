#!/usr/bin/env python3
#
# MIT License
#
# Copyright (c) 2026 Yegor Yefremov
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""HTTP tests for libuhttpd, run against tests/test_server.c.

The requests are written by hand on raw sockets, so that the tests can send
malformed, pipelined or fragmented requests. Only the Python standard
library is used.

Run them through ctest (configure with -DBUILD_TESTS=ON), or directly:

    python3 tests/test_http.py --server build/tests/test_server [--tls] [-v]

With --tls the tests are run a second time over HTTPS; this needs the
openssl command to create a certificate. After each run the server is
stopped and must exit cleanly: a non-zero exit status or a sanitizer report
in its output fails the tests.
"""

import argparse
import hashlib
import os
import random
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

SERVER = None
TLS = False
WORKDIR = None
WWW = None

ROOT_TXT = b"ROOT"
INNER_TXT = b"INNER"
INDEX_HTML = b"<h1>index</h1>\n"
SECRET = b"SECRET"
BIG = random.Random(1).randbytes(3 * 1024 * 1024 + 123)

CGI_SCRIPT = b"""#!/bin/sh
printf 'Content-Type: text/plain\\r\\n\\r\\n'
echo "METHOD=$REQUEST_METHOD"
echo "QUERY=$QUERY_STRING"
if [ -n "$CONTENT_LENGTH" ]; then
    echo "BODY=$(head -c "$CONTENT_LENGTH")"
fi
"""

SANITIZER_REPORT = re.compile(
    rb"ERROR: (Address|Leak|Memory|Thread|UndefinedBehavior)Sanitizer|runtime error:")


def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def setUpModule():
    global WORKDIR, WWW

    WORKDIR = tempfile.mkdtemp(prefix="uhttpd-test-")
    WWW = os.path.join(WORKDIR, "www")

    write(os.path.join(WWW, "b.txt"), ROOT_TXT)
    write(os.path.join(WWW, "a", "b.txt"), INNER_TXT)
    write(os.path.join(WWW, "a", "..x"), b"DOTS")
    write(os.path.join(WWW, "index.html"), INDEX_HTML)
    write(os.path.join(WWW, "big.bin"), BIG)
    write(os.path.join(WWW, "cgi-bin", "env.sh"), CGI_SCRIPT, 0o755)
    # outside of the document root
    write(os.path.join(WORKDIR, "secret.txt"), SECRET)


def tearDownModule():
    shutil.rmtree(WORKDIR, ignore_errors=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """A test_server process, stopped with SIGTERM and checked for a clean exit."""

    count = 0

    def __init__(self, args):
        Server.count += 1
        self.log_path = os.path.join(WORKDIR, "server-%d.log" % Server.count)
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen([SERVER, "-h", WWW] + args, cwd=WORKDIR,
                                     stdout=subprocess.PIPE, stderr=self.log)
        ready, _, _ = select.select([self.proc.stdout], [], [], 30)
        if not ready or self.proc.stdout.readline() != b"ready\n":
            self.proc.kill()
            self.proc.wait()
            raise RuntimeError("test_server did not start:\n" + self.output())

    def output(self):
        if not self.log.closed:
            self.log.flush()
        with open(self.log_path, "rb") as f:
            return f.read().decode("utf-8", "replace")

    def stop(self):
        """Stop the server; return a description of what went wrong, if anything."""
        self.proc.send_signal(signal.SIGTERM)
        try:
            status = self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            return "test_server did not exit on SIGTERM\n" + self.output()
        finally:
            self.proc.stdout.close()
            self.log.close()

        output = self.output()
        if status != 0:
            return "test_server exited with status %d:\n%s" % (status, output)
        if SANITIZER_REPORT.search(output.encode()):
            return "sanitizer report from test_server:\n" + output
        return None


class Response:
    def __init__(self, status, reason, headers, body):
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body

    def __repr__(self):
        return "<Response %d %s %r %r>" % (self.status, self.reason, self.headers, self.body[:100])


def parse_responses(data, methods):
    """Split the bytes a server sent into responses; methods are the request methods in order."""
    responses = []
    methods = list(methods)

    while data:
        end = data.find(b"\r\n\r\n")
        if end < 0:
            raise AssertionError("incomplete response head: %r" % data[:200])

        lines = data[:end].decode("latin-1").split("\r\n")
        data = data[end + 4:]

        m = re.match(r"HTTP/1\.[01] (\d{3}) ?(.*)", lines[0])
        if not m:
            raise AssertionError("bad status line: %r" % lines[0])
        status = int(m.group(1))

        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()

        if status < 200:
            responses.append(Response(status, m.group(2), headers, b""))
            continue

        method = methods.pop(0) if methods else "GET"
        body = b""

        if method == "HEAD" or status in (204, 304):
            pass
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            while True:
                end = data.find(b"\r\n")
                size = int(data[:end].split(b";")[0], 16)
                body += data[end + 2:end + 2 + size]
                data = data[end + 2 + size + 2:]
                if size == 0:
                    break
        elif "content-length" in headers:
            size = int(headers["content-length"])
            body, data = data[:size], data[size:]
        else:
            body, data = data, b""

        responses.append(Response(status, m.group(2), headers, body))

    return responses


def request(method, target, headers=(), body=b"", version="HTTP/1.1", close=True, host=True):
    lines = ["%s %s %s" % (method, target, version)]
    names = [name.lower() for name, _ in headers]
    if host and "host" not in names:
        lines.append("Host: localhost")
    lines += ["%s: %s" % h for h in headers]
    if body and "content-length" not in names and "transfer-encoding" not in names:
        lines.append("Content-Length: %d" % len(body))
    if close:
        lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def chunked(payload, sizes, ext=False):
    """Chunked encoding of payload, with the chunk sizes taken from sizes in turn."""
    out, i, n = [], 0, 0
    while i < len(payload):
        part = payload[i:i + sizes[n % len(sizes)]]
        e = b";name=v%d" % n if ext and n % 3 == 0 else b""
        out.append(b"%x%s\r\n%s\r\n" % (len(part), e, part))
        i += len(part)
        n += 1
    out.append(b"0\r\n\r\n")
    return b"".join(out)


def fnv1a(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return h


def echo_fields(body):
    """The fields of an /echo response; Body is the rest of the response."""
    head, _, rest = body.partition(b"Body: ")
    fields = dict(line.split(": ", 1) for line in head.decode().splitlines())
    fields["Body"] = rest[:-1] if rest.endswith(b"\n") else rest
    return fields


class HttpTests(unittest.TestCase):
    """Requests over plain HTTP; HttpsTests runs them again over TLS."""

    tls = False

    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.server = Server(["-a", "127.0.0.1:%d" % cls.port])

    @classmethod
    def tearDownClass(cls):
        problem = cls.server.stop()
        if problem:
            raise AssertionError(problem)

    def connect(self, port=None, tls=None):
        s = socket.create_connection(("127.0.0.1", port or self.port), timeout=10)
        if self.tls if tls is None else tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname="localhost")
        return s

    def exchange(self, *chunks, delay=0, timeout=10, port=None, tls=None):
        """Send chunks, then read until the server closes; return (data, closed)."""
        s = self.connect(port, tls)
        try:
            for c in chunks:
                s.sendall(c)
                if delay:
                    time.sleep(delay)

            s.settimeout(timeout)
            data = b""
            while True:
                try:
                    d = s.recv(65536)
                except socket.timeout:
                    return data, False
                except (ssl.SSLEOFError, ConnectionResetError):
                    return data, True
                if not d:
                    return data, True
                data += d
        finally:
            s.close()

    def responses(self, *chunks, methods=(), **kw):
        data, closed = self.exchange(*chunks, **kw)
        return parse_responses(data, methods), closed

    def one(self, method, target, **kw):
        """Send one request with Connection: close; return its response."""
        rs, closed = self.responses(request(method, target, **kw), methods=[method])
        self.assertEqual(len(rs), 1, rs)
        self.assertTrue(closed, "connection not closed")
        return rs[0]

    def assertStatus(self, resp, status):
        self.assertEqual(resp.status, status, resp)

    # files

    def test_get_file(self):
        r = self.one("GET", "/b.txt")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, ROOT_TXT)
        self.assertTrue(r.headers["content-type"].startswith("text/plain"), r.headers)

    def test_head_file(self):
        r = self.one("HEAD", "/b.txt")
        self.assertStatus(r, 200)
        self.assertEqual(r.headers["content-length"], str(len(ROOT_TXT)))
        self.assertEqual(r.body, b"")

    def test_not_found(self):
        self.assertStatus(self.one("GET", "/nope"), 404)

    def test_index_page(self):
        r = self.one("GET", "/")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, INDEX_HTML)

    def test_big_file(self):
        r = self.one("GET", "/big.bin")
        self.assertStatus(r, 200)
        self.assertEqual(hashlib.sha256(r.body).hexdigest(), hashlib.sha256(BIG).hexdigest())

    def test_range(self):
        r = self.one("GET", "/b.txt", headers=[("Range", "bytes=1-2")])
        self.assertStatus(r, 206)
        self.assertEqual(r.body, ROOT_TXT[1:3])
        self.assertEqual(r.headers["content-range"], "bytes 1-2/%d" % len(ROOT_TXT))

    def test_range_suffix(self):
        r = self.one("GET", "/big.bin", headers=[("Range", "bytes=-10")])
        self.assertStatus(r, 206)
        self.assertEqual(r.body, BIG[-10:])

    def test_range_unsatisfiable(self):
        r = self.one("GET", "/b.txt", headers=[("Range", "bytes=100-200")])
        self.assertStatus(r, 416)

    def test_post_to_file(self):
        r = self.one("POST", "/b.txt", body=b"x")
        self.assertNotEqual(r.status, 200, r)

    def test_if_modified_since(self):
        r = self.one("GET", "/b.txt")
        r = self.one("GET", "/b.txt", headers=[("If-Modified-Since", r.headers["last-modified"])])
        self.assertStatus(r, 304)

    # paths

    def test_dot_segments(self):
        r = self.one("GET", "/a/../a/./b.txt")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, INNER_TXT)

    def test_dotdot_collapses_to_root(self):
        r = self.one("GET", "/a/../b.txt")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, ROOT_TXT)

    def test_name_starting_with_dots(self):
        r = self.one("GET", "/a/..x")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, b"DOTS")

    def test_no_escape_from_docroot(self):
        for target in ["/../secret.txt",
                       "/%2e%2e/secret.txt",
                       "/a/%2e%2e/%2e%2e/secret.txt",
                       "/a%2f..%2f..%2fsecret.txt",
                       "/..%2fsecret.txt",
                       "/%2e%2e%2fsecret.txt"]:
            with self.subTest(target=target):
                r = self.one("GET", target)
                self.assertNotEqual(r.status, 200, r)
                self.assertNotIn(SECRET, r.body)

    # requests reaching a handler

    def test_echo(self):
        r = self.one("GET", "/echo?a=1&b=/../x", headers=[("X-Test", "hello")])
        self.assertStatus(r, 200)
        f = echo_fields(r.body)
        self.assertEqual(f["Method"], "GET")
        self.assertEqual(f["Path"], "/echo")
        self.assertEqual(f["Query"], "a=1&b=/../x")
        self.assertEqual(f["X-Test"], "hello")
        self.assertEqual(f["Content-Length"], "none")

    def test_echo_fragment(self):
        f = echo_fields(self.one("GET", "/echo?q=1#frag").body)
        self.assertEqual(f["Path"], "/echo")
        self.assertEqual(f["Query"], "q=1")

    def test_echo_empty_query(self):
        f = echo_fields(self.one("GET", "/echo?").body)
        self.assertEqual(f["Path"], "/echo")
        self.assertEqual(f["Query"], "")

    def test_absolute_form(self):
        r = self.one("GET", "http://localhost:1234/echo?q=1")
        self.assertStatus(r, 200)
        f = echo_fields(r.body)
        self.assertEqual(f["Path"], "/echo")
        self.assertEqual(f["Query"], "q=1")

    def test_method_names(self):
        for method in ["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "M-SEARCH"]:
            with self.subTest(method=method):
                f = echo_fields(self.one(method, "/echo").body)
                self.assertEqual(f["Method"], method)

    def test_post_body(self):
        f = echo_fields(self.one("POST", "/echo", body=b"hello world").body)
        self.assertEqual(f["Content-Length"], "11")
        self.assertEqual(f["Body"], b"hello world")

    def test_post_chunked_body(self):
        r = self.one("POST", "/upload", headers=[("Transfer-Encoding", "chunked")],
                     body=b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        self.assertStatus(r, 200)
        self.assertEqual(r.body.decode().strip(), "size=11 fnv=%016x" % fnv1a(b"hello world"))

    def test_get_body_chunked(self):
        """get_body() of a chunked request has no chunk framing in it."""
        r = self.one("POST", "/echo", headers=[("Transfer-Encoding", "chunked")],
                     body=b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        f = echo_fields(r.body)
        self.assertEqual(f["Content-Length"], "none")
        self.assertEqual(f["Body"], b"hello world")

    def test_get_body_chunked_split(self):
        """get_body() of a chunked request that arrives in many reads, then a pipelined request."""
        payload = BIG[:64 * 1024]
        wire = (request("POST", "/echo", headers=[("Transfer-Encoding", "chunked")],
                        body=chunked(payload, [1, 100, 4096, 7], ext=True), close=False)
                + request("POST", "/echo", body=b"next"))
        for split in (None, 1000, 4093):
            with self.subTest(split=split):
                chunks = [wire]
                if split:
                    chunks = [wire[i:i + split] for i in range(0, len(wire), split)]
                rs, closed = self.responses(*chunks, methods=["POST", "POST"])
                self.assertEqual([r.status for r in rs], [200, 200])
                self.assertEqual(echo_fields(rs[0].body)["Body"], payload)
                self.assertEqual(echo_fields(rs[1].body)["Body"], b"next")

    def test_send_error(self):
        r = self.one("GET", "/error")
        self.assertStatus(r, 403)
        self.assertEqual(r.reason, "Forbidden")
        self.assertTrue(r.headers["content-type"].startswith("text/plain"), r.headers)
        self.assertEqual(r.headers["content-length"], "7")
        self.assertEqual(r.body, b"Nope 42")

    def test_send_error_closes(self):
        """The server closes the connection, though the client didn't ask for that."""
        data, closed = self.exchange(request("GET", "/error", close=False), timeout=2)
        self.assertTrue(data.endswith(b"\r\n\r\nNope 42"), data)
        self.assertEqual(data.lower().count(b"connection: close"), 1, data)
        self.assertTrue(closed, "connection not closed")

    def test_send_error_head(self):
        """The response to HEAD has the Content-Length of the message, but no body."""
        data, closed = self.exchange(request("HEAD", "/error"))
        self.assertIn(b"\r\nContent-Length: 7\r\n", data)
        self.assertTrue(data.endswith(b"\r\n\r\n"), data)

    def test_send_error_no_message(self):
        r = self.one("GET", "/nope")
        self.assertStatus(r, 404)
        self.assertEqual(r.reason, "Not Found")
        self.assertEqual(r.headers["content-length"], "0")
        self.assertEqual(r.body, b"")

    def test_send_error_line_breaks(self):
        """Line breaks in the message must not add headers to the response."""
        r = self.one("GET", "/error-lines")
        self.assertStatus(r, 400)
        self.assertEqual(r.reason, "Bad Request")
        self.assertNotIn("x-injected", r.headers)
        self.assertEqual(r.body, b"Bad value\r\nX-Injected: 1\r\n\r\nmore\n")

    def test_send_redirect(self):
        r = self.one("GET", "/redirect")
        self.assertStatus(r, 302)
        self.assertEqual(r.headers["location"], "/b.txt")

    def test_large_send(self):
        for path in ["/send", "/send-chunked", "/send-close"]:
            for n in [1, 4095, 4096, 65537, 1024 * 1024]:
                with self.subTest(path=path, n=n):
                    r = self.one("GET", "%s?%d" % (path, n))
                    self.assertStatus(r, 200)
                    self.assertEqual(len(r.body), n)
                    self.assertEqual(r.body, bytes(b"abcdefghijklmnopqrstuvwxyz"[i % 26] for i in range(n)))

    def test_send_nothing(self):
        r = self.one("GET", "/send?0")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, b"")

    def test_send_nothing_chunked(self):
        """send() of 0 bytes must not write the last chunk early."""
        r = self.one("GET", "/send-chunked?0")
        self.assertStatus(r, 200)
        self.assertEqual(r.body, b"")

    def assertUntilClose(self, resp):
        """resp has no framing: the end of the connection ends its body."""
        self.assertStatus(resp, 200)
        self.assertNotIn("content-length", resp.headers)
        self.assertNotIn("transfer-encoding", resp.headers)
        self.assertEqual(resp.headers["connection"], "close")

    def test_send_until_close(self):
        """The server closes the connection, though the client didn't ask for that."""
        for n in [0, 10, 65537]:
            with self.subTest(n=n):
                rs, closed = self.responses(request("GET", "/send-close?%d" % n, close=False), timeout=2)
                self.assertEqual(len(rs), 1, rs)
                self.assertUntilClose(rs[0])
                self.assertEqual(len(rs[0].body), n)
                self.assertTrue(closed, "connection not closed")

    def test_send_until_close_then_next_request(self):
        """A pipelined request gets no answer: it would be taken for the body."""
        wire = request("GET", "/send-close?3", close=False) + request("GET", "/b.txt")
        rs, closed = self.responses(wire, timeout=2)
        self.assertEqual(len(rs), 1, rs)
        self.assertEqual(rs[0].body, b"abc")
        self.assertTrue(closed, "connection not closed")

    def test_event_stream(self):
        """The connection stays open until end_response(), and the events are sent as they are."""
        rs, closed = self.responses(request("GET", "/events", close=False), timeout=2)
        self.assertEqual(len(rs), 1, rs)
        self.assertUntilClose(rs[0])
        self.assertEqual(rs[0].body, b"data:0\n\ndata:1\n\ndata:2\n\n")
        self.assertTrue(closed, "connection not closed")

    # uploads through extract_body()

    def upload(self, wire, size, digest, split=None):
        chunks = [wire]
        if split:
            chunks = [wire[i:i + split] for i in range(0, len(wire), split)]
        rs, closed = self.responses(*chunks, methods=["POST"])
        self.assertEqual(len(rs), 1, rs)
        self.assertStatus(rs[0], 200)
        self.assertEqual(rs[0].body.decode().strip(), "size=%d fnv=%016x" % (size, digest))

    def test_upload_content_length(self):
        payload = BIG[:1024 * 1024]
        self.upload(request("POST", "/upload", body=payload), len(payload), fnv1a(payload))

    def test_upload_chunked(self):
        te = [("Transfer-Encoding", "chunked")]
        p = BIG[:200000]
        cases = [
            ("1-7 byte chunks with extensions", p, [1, 2, 3, 5, 7], True, None),
            ("mixed chunks in 1000-byte writes", p, [100, 4096, 1, 70000, 33], False, 1000),
            ("small chunks in 7-byte writes", p[:20000], [13, 1, 500], False, 7),
            ("3 MiB in 16 KiB chunks", BIG, [16384], False, None),
        ]
        for name, payload, sizes, ext, split in cases:
            with self.subTest(name):
                wire = request("POST", "/upload", headers=te, body=chunked(payload, sizes, ext))
                self.upload(wire, len(payload), fnv1a(payload), split)

    def test_upload_chunked_then_next_request(self):
        """The receive buffer is reused for a pipelined request after a chunked upload."""
        payload = BIG[:3 * 1024 * 1024]
        wire = (request("POST", "/upload", headers=[("Transfer-Encoding", "chunked")],
                        body=chunked(payload, [16384]), close=False)
                + request("GET", "/b.txt"))
        rs, closed = self.responses(wire, methods=["POST", "GET"])
        self.assertEqual([r.status for r in rs], [200, 200])
        self.assertEqual(rs[0].body.decode().strip(), "size=%d fnv=%016x" % (len(payload), fnv1a(payload)))
        self.assertEqual(rs[1].body, ROOT_TXT)

    def test_expect_100_continue(self):
        head = request("PUT", "/upload", headers=[("Content-Length", "4"), ("Expect", "100-continue")])
        rs, closed = self.responses(head, b"DATA", delay=0.3, methods=["PUT"])
        self.assertEqual([r.status for r in rs], [100, 200], rs)
        self.assertEqual(rs[1].body.decode().strip(), "size=4 fnv=%016x" % fnv1a(b"DATA"))

    # CGI

    def test_cgi_get(self):
        r = self.one("GET", "/cgi-bin/env.sh?k=v")
        self.assertStatus(r, 200)
        self.assertIn(b"METHOD=GET\n", r.body)
        self.assertIn(b"QUERY=k=v\n", r.body)

    def test_cgi_post(self):
        r = self.one("POST", "/cgi-bin/env.sh", body=b"DATA")
        self.assertStatus(r, 200)
        self.assertIn(b"METHOD=POST\n", r.body)
        self.assertIn(b"BODY=DATA\n", r.body)

    # connection handling

    def test_keep_alive(self):
        rs, closed = self.responses(request("GET", "/b.txt", close=False), request("GET", "/a/b.txt"),
                                    delay=0.3, methods=["GET", "GET"])
        self.assertEqual([r.body for r in rs], [ROOT_TXT, INNER_TXT])
        self.assertTrue(closed)

    def test_pipelining(self):
        wire = (request("GET", "/b.txt", close=False)
                + request("POST", "/echo", body=b"abc", close=False)
                + request("GET", "/a/b.txt"))
        rs, closed = self.responses(wire, methods=["GET", "POST", "GET"])
        self.assertEqual([r.status for r in rs], [200, 200, 200], rs)
        self.assertEqual(rs[0].body, ROOT_TXT)
        self.assertEqual(echo_fields(rs[1].body)["Body"], b"abc")
        self.assertEqual(rs[2].body, INNER_TXT)

    def test_request_split_into_bytes(self):
        wire = request("GET", "/echo?x=y")
        rs, closed = self.responses(*[wire[i:i + 1] for i in range(len(wire))], delay=0.002)
        self.assertEqual(len(rs), 1, rs)
        self.assertEqual(echo_fields(rs[0].body)["Query"], "x=y")

    def test_http10_closes(self):
        rs, closed = self.responses(request("GET", "/b.txt", version="HTTP/1.0", close=False, host=False))
        self.assertEqual(rs[0].body, ROOT_TXT)
        self.assertTrue(closed)

    def test_http10_keep_alive(self):
        rs, closed = self.responses(request("GET", "/b.txt", version="HTTP/1.0", close=False, host=False,
                                            headers=[("Connection", "keep-alive")]), timeout=1)
        self.assertEqual(rs[0].body, ROOT_TXT)
        self.assertFalse(closed, "HTTP/1.0 keep-alive connection was closed")

    def test_http10_not_chunked(self):
        """HTTP/1.0 clients don't know chunked encoding; keep-alive is not possible without it."""
        for headers in [(), [("Connection", "keep-alive")]]:
            for path, body in [("/send-chunked?3", b"abc"), ("/cgi-bin/env.sh", None)]:
                with self.subTest(path=path, headers=headers):
                    rs, closed = self.responses(request("GET", path, version="HTTP/1.0", close=False,
                                                        headers=headers), timeout=2)
                    self.assertEqual(len(rs), 1, rs)
                    self.assertUntilClose(rs[0])
                    if body is not None:
                        self.assertEqual(rs[0].body, body)
                    self.assertTrue(closed, "connection not closed")

    # bad requests

    def assertRejected(self, wire, status=400):
        rs, closed = self.responses(wire)
        self.assertEqual(len(rs), 1, rs)
        self.assertStatus(rs[0], status)
        self.assertTrue(closed, "connection not closed after an error")

    def test_malformed_request_line(self):
        self.assertRejected(b"GARBAGE\r\n\r\n")

    def test_bad_header(self):
        self.assertRejected(b"GET / HTTP/1.1\r\nBad Header\r\n\r\n")

    def test_unknown_method(self):
        self.assertRejected(b"FOO / HTTP/1.1\r\nHost: localhost\r\n\r\n")

    def test_bad_content_length(self):
        self.assertRejected(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\n")

    def test_bad_chunk_size(self):
        self.assertRejected(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
                            b"zz\r\nhello\r\n0\r\n\r\n")

    def test_too_many_headers(self):
        self.assertRejected(request("GET", "/echo", headers=[("X-%d" % i, "v") for i in range(100)],
                                    close=False))

    def test_upgrade_ignored(self):
        """Upgrade is ignored: the request is answered, and the connection stays HTTP."""
        upgrade = [("Connection", "Upgrade"), ("Upgrade", "websocket")]
        wire = (request("GET", "/echo", headers=upgrade, close=False)
                + request("POST", "/echo", headers=upgrade, body=b"abc", close=False)
                + request("GET", "/b.txt"))
        for split in (None, 1):
            with self.subTest(split=split):
                chunks = [wire] if not split else [wire[i:i + split] for i in range(len(wire))]
                rs, closed = self.responses(*chunks, methods=["GET", "POST", "GET"])
                self.assertEqual([r.status for r in rs], [200, 200, 200], rs)
                self.assertNotIn("upgrade", rs[0].headers)
                self.assertEqual(echo_fields(rs[0].body)["Method"], "GET")
                self.assertEqual(echo_fields(rs[1].body)["Body"], b"abc")
                self.assertEqual(rs[2].body, ROOT_TXT)
                self.assertTrue(closed)

    def test_connect_not_implemented(self):
        rs, closed = self.responses(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
                                    b"\x16\x03\x01 tunnel data",
                                    methods=["CONNECT"])
        self.assertEqual(len(rs), 1, rs)
        self.assertStatus(rs[0], 501)
        self.assertTrue(closed)

    def test_client_disconnects_mid_upload(self):
        s = self.connect()
        s.sendall(request("POST", "/upload", headers=[("Content-Length", "100000")]) + b"x" * 1000)
        time.sleep(0.2)
        s.close()
        # the server must still answer
        self.assertStatus(self.one("GET", "/b.txt"), 200)


class HttpsTests(HttpTests):
    """The same requests over TLS, with HTTP redirected to HTTPS."""

    tls = True

    @classmethod
    def setUpClass(cls):
        if not TLS:
            raise unittest.SkipTest("test_server built without SSL support")

        openssl = shutil.which("openssl")
        if not openssl:
            raise unittest.SkipTest("the openssl command is needed to create a certificate")

        cert = os.path.join(WORKDIR, "cert.pem")
        key = os.path.join(WORKDIR, "key.pem")
        if not os.path.exists(cert):
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                            "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        cls.port = free_port()
        cls.http_port = free_port()
        cls.server = Server(["-a", "127.0.0.1:%d" % cls.http_port, "-s", "127.0.0.1:%d" % cls.port,
                             "-C", cert, "-K", key, "-r"])

    def test_https_redirect(self):
        data, closed = self.exchange(request("GET", "/b.txt?x=1"), port=self.http_port, tls=False)
        r = parse_responses(data, ["GET"])[0]
        self.assertStatus(r, 307)
        self.assertEqual(r.headers["location"], "https://localhost:%d/b.txt?x=1" % self.port)

    def test_plain_http_on_tls_port(self):
        data, closed = self.exchange(request("GET", "/b.txt"), tls=False, timeout=5)
        self.assertNotIn(ROOT_TXT, data)
        self.assertTrue(closed, "connection not closed")


def main():
    global SERVER, TLS

    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--server", required=True, help="path to test_server")
    parser.add_argument("--tls", action="store_true", help="also run the tests over HTTPS")
    args, rest = parser.parse_known_args()

    SERVER = os.path.abspath(args.server)
    TLS = args.tls

    unittest.main(argv=[sys.argv[0]] + rest)


if __name__ == "__main__":
    main()
