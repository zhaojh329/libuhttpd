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

/* Unit tests for the helpers in src/utils.c */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utils.h"

static int failures;
static int checks;

#define CHECK(cond, ...)                                        \
    do {                                                        \
        checks++;                                               \
        if (!(cond)) {                                          \
            failures++;                                         \
            fprintf(stderr, "%s:%d: ", __FILE__, __LINE__);     \
            fprintf(stderr, __VA_ARGS__);                       \
            fputc('\n', stderr);                                \
        }                                                       \
    } while (0)

/*
 * Run canonpath() on a copy of in, in a heap buffer of exactly strlen(in)
 * bytes, so that ASan catches any access outside of the URL.
 */
static void check_canonpath(int line, const char *in, const char *want)
{
    size_t len = strlen(in);
    char *buf = malloc(len ? len : 1);
    const char *ret;

    memcpy(buf, in, len);
    ret = canonpath(buf, &len);

    checks++;
    if (ret != buf || len != strlen(want) || memcmp(buf, want, len)) {
        failures++;
        fprintf(stderr, "%s:%d: canonpath(\"%s\") = \"%.*s\", want \"%s\"\n",
                __FILE__, line, in, (int)len, buf, want);
    }

    free(buf);
}

#define CANONPATH(in, want) check_canonpath(__LINE__, in, want)

static void test_canonpath(void)
{
    CANONPATH("/", "/");
    CANONPATH("/a/b.txt", "/a/b.txt");
    CANONPATH("/a/", "/a/");

    /* repeated slashes and "." segments */
    CANONPATH("//a///b", "/a/b");
    CANONPATH("/./a/./b", "/a/b");
    CANONPATH("/a/.", "/a/");
    CANONPATH("/.", "/");

    /* ".." removes the previous segment, but never goes above the root */
    CANONPATH("/a/../b.txt", "/b.txt");
    CANONPATH("/a/b/../../c", "/c");
    CANONPATH("/a/..", "/");
    CANONPATH("/a/b/..", "/a/");
    CANONPATH("/..", "/");
    CANONPATH("/../../etc/passwd", "/etc/passwd");
    CANONPATH("/a/../../b", "/b");

    /* segments that only start with dots are ordinary names */
    CANONPATH("/a/..b/.c", "/a/..b/.c");
    CANONPATH("/.../x", "/.../x");

    /* the query string and fragment are left alone */
    CANONPATH("/a/../b?x=/../y", "/b?x=/../y");
    CANONPATH("/a/./b#/../c", "/a/b#/../c");
    CANONPATH("/..?q", "/?q");
    CANONPATH("/a?", "/a?");

    /* absolute-form: only the path after scheme://authority changes */
    CANONPATH("http://host:80/a/../b?q", "http://host:80/b?q");
    CANONPATH("http://host", "http://host");
    CANONPATH("http://host/", "http://host/");

    /* no path to canonicalize */
    CANONPATH("", "");
    CANONPATH("?q=/../", "?q=/../");
    CANONPATH("*", "*");
}

static void check_urldecode(int line, const char *src, int blen, int want_ret, const char *want)
{
    char buf[64];
    int ret;

    memset(buf, 'X', sizeof(buf));
    ret = urldecode(buf, blen, src, strlen(src));

    checks++;
    if (ret != want_ret || (want && (memcmp(buf, want, strlen(want) + 1)))) {
        failures++;
        fprintf(stderr, "%s:%d: urldecode(\"%s\", %d) = %d \"%s\", want %d \"%s\"\n",
                __FILE__, line, src, blen, ret, ret >= 0 ? buf : "", want_ret, want ? want : "");
    }

    /* never write past blen */
    if (blen >= 0 && blen < (int)sizeof(buf))
        CHECK(buf[blen] == 'X', "urldecode(\"%s\", %d) wrote past the buffer", src, blen);
}

#define URLDECODE(src, blen, ret, want) check_urldecode(__LINE__, src, blen, ret, want)

static void test_urldecode(void)
{
    URLDECODE("abc", 64, 3, "abc");
    URLDECODE("", 64, 0, "");
    URLDECODE("a%20b", 64, 3, "a b");
    URLDECODE("%2e%2E%2f", 64, 3, "../");
    URLDECODE("%41%42", 64, 2, "AB");
    URLDECODE("100%25", 64, 4, "100%");

    /* '+' is not a space in a path */
    URLDECODE("a+b", 64, 3, "a+b");

    /* malformed escapes */
    URLDECODE("%", 64, -2, NULL);
    URLDECODE("%4", 64, -2, NULL);
    URLDECODE("a%zz", 64, -2, NULL);
    URLDECODE("%g0", 64, -2, NULL);

    /* the output and its terminating NUL must fit into blen */
    URLDECODE("abc", 4, 3, "abc");
    URLDECODE("abcd", 4, -1, NULL);
    URLDECODE("%41%42%43", 4, 3, "ABC");
    URLDECODE("%41%42%43%44", 4, -1, NULL);
    URLDECODE("a", 1, -1, NULL);
    URLDECODE("a", 0, -1, NULL);
}

int main(void)
{
    test_canonpath();
    test_urldecode();

    printf("%d checks, %d failures\n", checks, failures);

    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
