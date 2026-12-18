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

#include <llhttp.h>

#include "uhttpd.h"

/*
 * enum uh_method uses the same numbers as llhttp, so the parser's method can
 * be returned as is. Fail the build if a future llhttp renumbers one.
 */
#define XX(num, name, string) \
    _Static_assert((int)UH_HTTP_##name == (int)HTTP_##name, "UH_HTTP_" #name " differs from llhttp");
UH_METHOD_MAP(XX)
#undef XX

const char *uh_method_str(enum uh_method m)
{
    switch (m) {
#define XX(num, name, string) case UH_HTTP_##name: return #string;
    UH_METHOD_MAP(XX)
#undef XX
    default:
        return "<unknown>";
    }
}

const char *uh_status_str(int code)
{
    switch (code) {
#define XX(num, name, string) case num: return string;
    UH_STATUS_MAP(XX)
#undef XX
    default:
        return "<unknown>";
    }
}
