# libuhttpd([中文](/README_ZH.md))

[1]: https://img.shields.io/badge/license-MIT-brightgreen.svg?style=plastic
[2]: /LICENSE
[3]: https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=plastic
[4]: https://github.com/zhaojh329/libuhttpd/pulls
[5]: https://img.shields.io/badge/Issues-welcome-brightgreen.svg?style=plastic
[6]: https://github.com/zhaojh329/libuhttpd/issues/new
[7]: https://img.shields.io/badge/release-3.14.3-blue.svg?style=plastic
[8]: https://github.com/zhaojh329/libuhttpd/releases
[9]: https://github.com/zhaojh329/libuhttpd/workflows/build/badge.svg

[![license][1]][2]
[![PRs Welcome][3]][4]
[![Issue Welcome][5]][6]
[![Release Version][7]][8]
![Build Status][9]

[libev]: http://software.schmorp.de/pkg/libev.html
[llhttp]: https://github.com/nodejs/llhttp
[openssl]: https://github.com/openssl/openssl
[mbedtls]: https://github.com/ARMmbed/mbedtls
[wolfssl]: https://github.com/wolfSSL/wolfssl

A very flexible, lightweight and high performance HTTP server library based on [libev] and [llhttp] for Embedded Linux.

# Features
* Lightweight and high performance
* Use [libev] as its event backend
* Support HTTPS - OpenSSL, mbedtls and CyaSSl(wolfssl)
* Support IPv6
* Support CGI
* Support plugin
* Support upload large file
* Support HTTP range requests
* Support multi-process model - The same multi-process model as Nginx
* Flexible - you can easily extend your application to have HTTP/HTTPS services
* Code structure is concise and understandable, also suitable for learning

# Dependencies
* [libev] - A full-featured and high-performance event loop
* [llhttp] - A port of http_parser to llparse, bundled as a git submodule
* [mbedtls] - If you choose mbedtls as your SSL backend
* [wolfssl] - If you choose wolfssl as your SSL backend
* [openssl] - If you choose openssl as your SSL backend

# Benchmark
## Nginx

	$ wrk -t4 -c400 -d10s http://localhost:80/test.html
	Running 10s test @ http://localhost:80/test.html
	4 threads and 400 connections
	Thread Stats   Avg      Stdev     Max   +/- Stdev
		Latency     3.54ms    7.32ms 224.58ms   93.30%
		Req/Sec    40.63k    12.49k   96.29k    74.50%
	1622012 requests in 10.05s, 385.09MB read
	Requests/sec: 161390.39
	Transfer/sec:     38.32MB

## libuhttpd

	$ wrk -t4 -c400 -d10s http://localhost:8080/test.html
	Running 10s test @ http://localhost:8080/test.html
	4 threads and 400 connections
	Thread Stats   Avg      Stdev     Max   +/- Stdev
		Latency     2.12ms    3.01ms  31.30ms   89.26%
		Req/Sec    70.87k    12.53k  142.54k    79.75%
	2826394 requests in 10.05s, 547.18MB read
	Requests/sec: 281328.83
	Transfer/sec:     54.46MB

# Build

	~$ git clone --recursive https://github.com/zhaojh329/libuhttpd.git
	~/libuhttpd/$ mkdir build && cd build
	~/libuhttpd/build$ cmake ..
	~/libuhttpd/build$ make

If you cloned without `--recursive`, fetch the submodules with `git submodule update --init`.

If libev is installed in a non-standard prefix, tell CMake where it is:

	~/libuhttpd/build$ cmake .. -DLibev_ROOT=/usr/local/libev

`-DCMAKE_PREFIX_PATH=<prefix>` works too, as does setting `-DLIBEV_INCLUDE_DIR=<dir>` and
`-DLIBEV_LIBRARY=<path to libev.so>` directly. These are CMake variables: exporting them as
environment variables has no effect (except `Libev_ROOT`).

To build against an llhttp installed on the system instead of the bundled one:

	~/libuhttpd/build$ cmake .. -DUSE_SYSTEM_LLHTTP=ON

# Upgrading from 3.x

Version 4 replaces http-parser, which is no longer maintained, with llhttp, and `uhttpd.h`
no longer includes the parser's header. The request methods and status codes are now
libuhttpd's own, with a `UH_` prefix:

* `HTTP_GET`, `HTTP_POST`, ... become `UH_HTTP_GET`, `UH_HTTP_POST`, ...
* `HTTP_STATUS_OK`, `HTTP_STATUS_NOT_FOUND`, ... become `UH_STATUS_OK`, `UH_STATUS_NOT_FOUND`, ...
* `get_method()` returns `enum uh_method` instead of `enum http_method`
* `http_method_str()` and `http_status_str()` become `uh_method_str()` and `uh_status_str()`

# Run Example	
Run

	~/libuhttpd/build$ ./example/simple_server -v -a :8080
	
Then use the curl to test

	$ curl 'http://127.0.0.1:8000/echo' -v

# Tests
The tests need python3, and the openssl command for the HTTPS tests.

	~/libuhttpd/build$ cmake .. -DBUILD_TESTS=ON
	~/libuhttpd/build$ make
	~/libuhttpd/build$ ctest --output-on-failure

`tests/test_utils.c` has unit tests for internal helpers. `tests/test_cxx.cpp` checks that `uhttpd.h`
can be used from C++, and is skipped without a C++ compiler. `tests/test_http.py` sends HTTP requests,
and HTTPS ones when SSL support is built in, to `tests/test_server.c`. To run single tests:

	~/libuhttpd/build$ python3 ../tests/test_http.py --server tests/test_server --tls -v HttpTests.test_range

CI also runs them under AddressSanitizer and UndefinedBehaviorSanitizer. To do that locally, configure with
`-DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"` and
`-DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"`.

# Install on OpenWrt
    opkg update
    opkg list | grep libuhttpd
    opkg install libuhttpd-nossl

If the install command fails, you can [compile it yourself](/BUILDOPENWRT.md).

# [Example](/example)

# Contributing
If you would like to help making [libuhttpd](https://github.com/zhaojh329/libuhttpd) better,
see the [CONTRIBUTING.md](https://github.com/zhaojh329/libuhttpd/blob/master/CONTRIBUTING.md) file.

