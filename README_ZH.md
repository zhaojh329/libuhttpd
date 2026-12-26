# libuhttpd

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

一个非常灵活的,轻量的,高性能的HTTP服务器C库，基于[libev]和[llhttp]，主要用于嵌入式Linux。

# 特性
* 轻量、高性能
* 使用[libev]作为其事件后端
* 支持HTTPS - OpenSSL, mbedtls 和 CyaSSl(wolfssl)
* 支持 IPv6
* 支持 CGI
* 支持插件
* 支持上传大文件
* 支持 HTTP 范围请求
* 支持多进程模型 - 和 Nginx 一样的多进程模型
* 可伸缩 - 你可以非常方便的扩展你的应用程序，使之具备 HTTP/HTTPS 服务
* 代码结构简洁通俗易懂，亦适合学习

# 依赖
* [libev] - 一个全功能和高性能的事件循环库
* [llhttp] - 基于 llparse 的 http_parser 移植版本，以 git 子模块的形式包含
* [mbedtls] - 如果你选择mbedtls作为你的SSL后端
* [wolfssl] - 如果你选择wolfssl作为你的SSL后端
* [openssl] - 如果你选择openssl作为你的SSL后端

# 基准测试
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

# 编译

	~$ git clone --recursive https://github.com/zhaojh329/libuhttpd.git
	~/libuhttpd/$ mkdir build && cd build
	~/libuhttpd/build$ cmake ..
	~/libuhttpd/build$ make

如果克隆时没有加 `--recursive`，请执行 `git submodule update --init` 获取子模块。

如果 libev 安装在非标准路径下，请告诉 CMake 它的位置：

	~/libuhttpd/build$ cmake .. -DLibev_ROOT=/usr/local/libev

也可以使用 `-DCMAKE_PREFIX_PATH=<prefix>`，或者直接设置 `-DLIBEV_INCLUDE_DIR=<目录>` 和
`-DLIBEV_LIBRARY=<libev.so 的路径>`。这些是 CMake 变量，导出为环境变量不起作用（`Libev_ROOT` 除外）。

使用系统中已安装的 llhttp，而不是自带的版本：

	~/libuhttpd/build$ cmake .. -DUSE_SYSTEM_LLHTTP=ON

# 从 3.x 升级

版本 4 使用 llhttp 替换了已不再维护的 http-parser，`uhttpd.h` 不再包含解析器的头文件。
请求方法和状态码改为 libuhttpd 自己的定义，带有 `UH_` 前缀：

* `HTTP_GET`、`HTTP_POST` 等改为 `UH_HTTP_GET`、`UH_HTTP_POST` 等
* `HTTP_STATUS_OK`、`HTTP_STATUS_NOT_FOUND` 等改为 `UH_STATUS_OK`、`UH_STATUS_NOT_FOUND` 等
* `get_method()` 返回 `enum uh_method`，而不是 `enum http_method`
* `http_method_str()` 和 `http_status_str()` 改为 `uh_method_str()` 和 `uh_status_str()`

# 运行示例程序
运行

	~/libuhttpd/build$ ./example/simple_server -v -a :8080
	
然后使用命令curl进行测试

	$ curl 'http://127.0.0.1:8000/echo'

# 测试
测试需要 python3，HTTPS 测试还需要 openssl 命令。

	~/libuhttpd/build$ cmake .. -DBUILD_TESTS=ON
	~/libuhttpd/build$ make
	~/libuhttpd/build$ ctest --output-on-failure

`tests/test_utils.c` 是内部辅助函数的单元测试。`tests/test_cxx.cpp` 检查能否在 C++ 中使用 `uhttpd.h`，
没有 C++ 编译器时会跳过。`tests/test_http.py` 向 `tests/test_server.c` 发送 HTTP 请求，
如果编译了 SSL 支持，还会发送 HTTPS 请求。运行单个测试：

	~/libuhttpd/build$ python3 ../tests/test_http.py --server tests/test_server --tls -v HttpTests.test_range

CI 还会在 AddressSanitizer 和 UndefinedBehaviorSanitizer 下运行这些测试。在本地运行时，配置时加上
`-DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"` 和
`-DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"`。

# 安装到OpenWRT
    opkg update
    opkg list | grep libuhttpd
    opkg install libuhttpd-nossl

如果安装失败，你可以[自己编译](/BUILDOPENWRT_ZH.md)。

# [示例程序](/example)

# 贡献代码
如果你想帮助[libuhttpd](https://github.com/zhaojh329/libuhttpd)变得更好，请参考
[CONTRIBUTING_ZH.md](https://github.com/zhaojh329/libuhttpd/blob/master/CONTRIBUTING_ZH.md)。

# 技术交流
QQ群：153530783

