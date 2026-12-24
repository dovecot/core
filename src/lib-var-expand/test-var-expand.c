/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "test-common.h"
#include "cpu-count.h"
#include "str.h"
#include "hostpid.h"
#include "var-expand-private.h"
#include "var-expand-split.h"
#include "expansion.h"
#include "dovecot-version.h"
#include "time-util.h"

#ifdef HAVE_SYS_UTSNAME_H
#  include <sys/utsname.h>
#endif

#include <time.h>
#include <unistd.h>

struct var_expand_test {
	const char *in;
	const char *out;
	int ret;
};

/* Run with -b to set TRUE */
static bool do_bench = FALSE;

static void test_assert_program_equal(const char *prog, int idx, const char *file, long long line)
{
	struct var_expand_program *program;
	const char *error;
	if (var_expand_program_create(prog, &program, &error) < 0) {
		test_assert_failed_idx(error, file, line, idx);
		return;
	}
	const char *str = var_expand_program_to_string(program);
	var_expand_program_free(&program);
	test_assert_strcmp_idx(prog, str, idx);
}

#define test_assert_program_equal_idx(prog, idx) \
	test_assert_program_equal((prog), (idx), __FILE__, __LINE__);

static void run_var_expand_tests(const struct var_expand_params *params,
				 const struct var_expand_test tests[],
				 size_t test_count)
{
	string_t *dest= str_new(default_pool, 128);

	for (size_t i = 0; i < test_count; i++) {
		const struct var_expand_test *test = &tests[i];
		const char *error = NULL;

		str_truncate(dest, 0);
		int ret = var_expand(dest, test->in, params, &error);
		test_assert_cmp_idx(test->ret, ==, ret, i);

		if (ret < 0) {
			test_assert_idx(error != NULL, i);
			test_assert_idx(dest->used == 0,i );
			if (test->ret < 0) {
				i_assert(test->out != NULL);
				const char *match = strstr(error, test->out);
				test_assert_idx(match != NULL, i);
				if (*test->out == '\0')
					i_debug("unexpected error '%s'", error);
				else if (match == NULL) {
					i_debug("error '%s' does not contain '%s'",
						error, test->out);
				}
			}
			if (test->ret != ret) {
				i_debug("%s", test->in);
				i_error("<%zu> %s", i, error);
				continue;
			}
		} else if (ret == 0) {
			if (test->ret != ret) {
				i_debug("%s", test->in);
				i_error("<%zu> Unexpected success", i);
				continue;
			}
			test_assert_strcmp_idx(str_c(dest), test->out, i);
			if (strcmp(str_c(dest), test->out) != 0)
				i_debug("%s", test->in);
		}
	}

	str_free(&dest);

}

static void test_var_expand_builtin_filters(void) {
	test_begin("var_expand(builtin filters)");

	const struct var_expand_table table[] = {
		{ .key = "first", .value = "hello", },
		{ .key = "second", .value = "world", },
		{ .key = "third", .value = "pointer" },
		{ .key = "pointer", .value = "portal" },
		{ .key = "port", .value = "143", },
		{ .key = "three", .value = "3", },
		{ .key = "encoded", .value = "68656c6c6f" },
		{ .key = "domain", .value = "test.dovecot.org" },
		{ .key = "user", .value ="user@test@domain" },
		{ .key = "multivalue", .value = "one\ttwo\tthree" },
		{ .key = "uidvalidity", .value = "1727121943" },
		{ .key = "empty", .value = "" },
		{ .key = "\xce\xb8", .value = "is theta" },
		{ .key = "null", .value = NULL },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		/* syntax */
		{ .in = "%{}", .out = "", .ret = 0 },
		{
			.in = "%{",
			.out = "expecting CCBRACE or PIPE or NAME",
			.ret = -1
		},
		{ .in = "%{\\", .out = "Unknown character '\\'", .ret = -1 },
		{ .in = "%{first", .out = "expecting CCBRACE or PIPE", .ret = -1 },
		/* unknown characters */
		{ .in = "%{\\}", .out = "Unknown character '\\'", .ret = -1 },
		{ .in = "%{first @}", .out = "Unknown character '@'", .ret = -1 },
		{ .in = "%{@first}", .out = "Unknown character '@'", .ret = -1 },
		{ .in = "%{first | @upper}", .out = "Unknown character '@'", .ret = -1 },
		{ .in = "%{first}%{second $}", .out = "Unknown character '$'", .ret = -1 },
		{ .in = "%{first \x01}", .out = "Unknown character 0x01", .ret = -1 },
		{ .in = "%{literal('a\\\n'')}", .out = "Invalid character escape", .ret = -1 },
		{ .in = "%{literal(\"a\\\n\"\")}", .out = "Invalid character escape", .ret = -1 },
		/* unknown characters outside of %{} and in strings are fine */
		{ .in = "@%{literal('@')}@", .out = "@@@", .ret = 0 },
		/* newlines are whitespace */
		{ .in = "%{first\n}", .out = "hello", .ret = 0 },
		{ .in = "%{first\r\n}", .out = "hello", .ret = 0 },
		{ .in = "%{\nfirst\n}", .out = "hello", .ret = 0 },
		{ .in = "%{first |\n\tupper}", .out = "HELLO", .ret = 0 },
		{ .in = "%{first |\r\n\tupper}", .out = "HELLO", .ret = 0 },
		{ .in = "%{first\n | substr(1,\n2\n)}", .out = "el", .ret = 0 },
		{ .in = "%{three\n+\n1}", .out = "4", .ret = 0 },
		{ .in = "hello%{}world", .out = "helloworld", .ret = 0 },
		/* basic lookup */
		{ .in = "%{first}", .out = "hello", .ret = 0 },
		{ .in = "%{lookup('first')}", .out = "hello", .ret = 0 },
		{ .in = "%{literal('hello')}", .out = "hello", .ret = 0 },
		{ .in = "%{lookup}", .out = "lookup: Missing name to lookup", .ret = -1 },
		{ .in = "%{literal}", .out = "literal: Missing parameters", .ret = -1 },
		/* lookup via variable */
		{ .in = "%{third}", .out = "pointer", .ret = 0 },
		{ .in = "%{lookup(third)}", .out = "portal", .ret = 0 },
		{ .in = "%{lookup(missing)}", .out = "lookup: Unknown variable 'missing'", .ret = -1 },
		/* default values */
		{ .in = "%{missing | default}", .out = "", .ret = 0 },
		{ .in = "%{missing | default(first)}", .out = "hello", .ret = 0 },
		{ .in = "%{missing | default('hello')}", .out = "hello", .ret = 0 },
		/* preserves first error */
		{ .in = "%{missing | default(missing)}", .out = "Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{missing | upper}", .out = "Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{missing | default(missing) | upper}", .out = "Unknown variable 'missing'", .ret = -1 },
		/* a later filter can still recover from the error */
		{ .in = "%{missing | default(missing) | default}", .out = "", .ret = 0 },
		{ .in = "%{missing | default(missing) | default('none')}", .out = "none", .ret = 0 },
		{ .in = "%{missing | default(missing) | default(first)}", .out = "hello", .ret = 0 },
		{ .in = "%{missing | upper | default('none')}", .out = "none", .ret = 0 },
		{ .in = "%{first | default(second)}", .out = "hello", .ret = 0 },
		{ .in = "%{first | default('world')}", .out = "hello", .ret = 0 },
		{ .in = "%{default(first)}", .out = "hello", .ret = 0 },
		{ .in = "%{default(missing)}", .out = "default: Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{empty | default('nonempty')}", .out = "nonempty", .ret = 0 },
		{ .in = "%{null}", .out = "", .ret = 0 },
		/* fail without default */
		{ .in = "%{missing}", .out = "Unknown variable 'missing'", .ret = -1 },
		/* casing */
		{ .in = "%{first | upper}", .out = "HELLO", .ret = 0 },
		{ .in = "%{first | upper | lower}", .out = "hello", .ret = 0 },
		/* substring */
		{ .in = "%{first | substr(0)}", .out = "hello", .ret = 0 },
		{ .in = "%{first | substr(5, 0)}", .out = "", .ret = 0 },
		{ .in = "%{first | substr(1, 2)}", .out = "el", .ret = 0 },
		{ .in = "%{first | substr(-2, 2)}", .out = "lo", .ret = 0 },
		{ .in = "%{first | substr(2, -2)}", .out = "l", .ret = 0 },
		{ .in = "%{first | substr(-1, -1)}", .out = "", .ret = 0 },
		{ .in = "%{first | substr(0, -1)}", .out = "hell", .ret = 0 },
		{ .in = "%{first | substr(-1)}", .out = "o", .ret = 0 },
		{ .in = "%{first | substr(-5)}", .out = "hello", .ret = 0 },
		{ .in = "%{first | substr(6)}", .out = "substr: Offset out of bounds", .ret = -1 },
		{ .in = "%{first | substr(-6)}", .out = "substr: Offset out of bounds", .ret = -1 },
		{ .in = "%{first | substr(1, 5)}", .out = "substr: Length out of bounds", .ret = -1 },
		{ .in = "%{first | substr(1, -5)}", .out = "substr: Length out of bounds", .ret = -1 },
		{ .in = "%{first | substr(-1, 5)}", .out = "substr: Length out of bounds", .ret = -1 },
		{ .in = "%{first | substr(-1, -5)}", .out = "substr: Length out of bounds", .ret = -1 },
		{ .in = "%{first | substr(5, 1)}", .out = "substr: Length out of bounds", .ret = -1 },
		{ .in = "%{first | substr(5, -1)}", .out = "substr: Length out of bounds", .ret = -1 },
		{ .in = "%{first | substr(-5, 1)}", .out = "h", .ret = 0 },
		{ .in = "%{first | substr(-5, -1)}", .out = "hell", .ret = 0 },
		{ .in = "%{first | substr(-6, 1)}", .out = "substr: Offset out of bounds", .ret = -1 },
		{ .in = "%{first | substr(-6, -1)}", .out = "substr: Offset out of bounds", .ret = -1 },
		{ .in = "%{substr}", .out = "substr: Missing parameters", .ret = -1 },
		{ .in = "%{substr(0,0)}", .out = "substr: No value to substring", .ret = -1 },
		/* reverse */
		{ .in = "%{first | reverse}", .out = "olleh", .ret = 0 },
		{ .in = "%{reverse}", .out = "reverse: No value to reverse", .ret = -1 },
		/* concatenate */
		{ .in = "%{first | concat(' ',second)}", .out = "hello world", .ret = 0 },
		{ .in = "%{concat(first,' ',second)}", .out = "hello world", .ret = 0 },
		{ .in = "%{concat}", .out = "Missing parameters", .ret = -1 },
		/* concat after a failed filter on binary input */
		{ .in = "%{literal('3132') | unhexlify | substr(10) | concat('x')}",
		  .out = "x", .ret = 0 },
		/* hash */
		{ .in = "%{first | sha1}", .out = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", .ret = 0 },
		{ .in = "%{first | sha1(rounds=1000)}", .out = "c0ddea212ee1af8d6401947d29c8bfab31f8ad93", .ret = 0 },
		{ .in = "%{first | sha1(salt='world')}", .out = "5715790a892990382d98858c4aa38d0617151575", .ret = 0 },
		{ .in = "%{first | sha1(rounds=1000,salt='world')}", .out = "a314ec3ef5103223a4c5bd285dbe4ea5534d4334", .ret = 0 },
		{ .in = "%{first | sha1(rounds=1)}", .out = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", .ret = 0 },
		{ .in = "%{first | sha1(rounds=0)}", .out = "sha1: rounds must be positive integer, at most 2147483647", .ret = -1 },
		{ .in = "%{first | sha1(rounds=-1)}", .out = "sha1: rounds must be positive integer, at most 2147483647", .ret = -1 },
		{ .in = "%{first | hash('sha1',rounds=0)}", .out = "hash: rounds must be positive integer, at most 2147483647", .ret = -1 },
		{ .in = "%{first | sha1(rounds=2147483648)}", .out = "sha1: rounds must be positive integer, at most 2147483647", .ret = -1 },
		{ .in = "%{literal('1724925643') | hex}", .out = "66d046cb" },
		{ .in = "%{hash}", .out = "hash: Missing parameters", .ret = -1 },
		{ .in = "%{hash(rounds=1000)}", .out = "hash: No algorithm as first parameter", .ret = -1 },
		{ .in = "%{hash('md5',fail=1)}", .out = "hash: Unsupported key 'fail'", .ret = -1 },
		{ .in = "%{md5(fail=1)}", .out = "md5: Unsupported key 'fail'", .ret = -1 },
		/* hexlify */
		{ .in = "%{encoded | unhexlify | text}", .out = "hello", .ret = 0 },
		{ .in = "%{encoded | unhexlify}", .out = "68656c6c6f", .ret = 0 },
		{ .in = "%{three | hexlify(4)}", .out = "0033", .ret = 0 },
		{ .in = "%{hexlify(fail=1)}", .out = "hexlify: Unsupported key 'fail'", .ret = -1 },
		{ .in = "%{encoded | hexlify(900)}", .out = "hexlify: Excessive padding", .ret = -1 },
		/* hex */
		{ .in = "%{three | hex | unhex}", .out = "3", .ret = 0 },
		{ .in = "%{uidvalidity | hex | unhex}", .out = "1727121943", .ret = 0 },
		{ .in = "%{three | hex(2)}", .out = "03", .ret = 0 },
		{ .in = "%{uidvalidity | hex(2)}",  .out = "17", .ret = 0 },
		{ .in = "%{uidvalidity | hex(-2)}",  .out = "66", .ret = 0 },
		{ .in = "%{uidvalidity | hex }", .out = "66f1ca17", .ret = 0 },
		{ .in = "%{uidvalidity | hex(257) }", .out = "hex: Excessive padding", .ret = -1 },
		{ .in = "%{uidvalidity | hex(-257) }", .out = "hex: Excessive padding", .ret = -1 },
		{ .in = "%{literal('3132') | unhexlify | hex}", .out = "c", .ret = 0 },
		{ .in = "%{literal('3132') | unhexlify | hex(4)}", .out = "000c", .ret = 0 },
		{ .in = "%{literal('3132') | unhexlify | hex(-4)}", .out = "c000", .ret = 0 },
		/* base64 */
		{ .in = "%{first | base64}", .out = "aGVsbG8=", .ret = 0 },
		{ .in = "%{first | base64 | unbase64 | text}", .out = "hello", .ret = 0 },
		{ .in = "%{base64(0)}", .out = "base64: Too many positional parameters", .ret = -1 },
		{ .in = "%{base64(fail=1)}", .out = "base64: Unsupported key 'fail'", .ret = -1 },
		{ .in = "%{unbase64(0)}", .out = "unbase64: Too many positional parameters", .ret = -1 },
		{ .in = "%{unbase64(fail=1)}", .out = "unbase64: Unsupported key 'fail'", .ret = -1 },
		{ .in = "%{first | base64(pad=0)}", .out = "aGVsbG8", .ret = 0 },
		/* test boolean parameters */
		{ .in = "%{first | base64(pad='yes')}", .out = "base64: 'yes' is not a number", .ret = -1 },
		{ .in = "%{first | base64(pad=-5)}", .out = "base64: '-5' is not 0 or 1", .ret = -1 },
		/* weird syntax to avoid trigraph ignored */
		{ .in = "%{literal('<<?""?""?>>') | base64(url=1)}", .out = "PDw_Pz8-Pg==", .ret = 0 },
		{ .in = "%{literal('<<?""?""?>>') | base64(pad=0,url=1)}", .out = "PDw_Pz8-Pg", .ret = 0 },
		{ .in = "%{unbase64(pad=2)}", .out = "unbase64: Supported values for pad are 0 or 1", .ret = -1 },
		{ .in = "%{unbase64(pad=-1)}", .out = "unbase64: Supported values for pad are 0 or 1", .ret = -1 },
		/* truncate */
		{ .in = "%{first | truncate(4)}", .out = "hell", .ret = 0 },
		{ .in = "%{first | truncate(5)}", .out = "hello", .ret = 0 },
		{ .in = "%{first | truncate(6)}", .out = "hello", .ret = 0 },
		{ .in = "%{first | truncate(three)}", .out = "hel", .ret = 0 },
		{ .in = "%{first | truncate(bits=7)}", .out = "4", .ret = 0 },
		{ .in = "%{truncate}", .out = "truncate: Missing parameter", .ret = -1 },
		{ .in = "%{truncate('hello')}", .out = "truncate: 'hello' is not a number", .ret = -1 },
		{ .in = "%{truncate(first)}", .out = "truncate: 'hello' (in first) is not a number", .ret = -1 },
		{ .in = "%{truncate(3)}", .out = "truncate: No value to truncate", .ret = -1 },
		/* ldap dn */
		{ .in = "cn=%{first},ou=%{domain | ldap_dn}", .out = "cn=hello,ou=test,dc=dovecot,dc=org", .ret = 0 },
		/* regexp */
		{ .in = "%{user | regexp(nonexistent, 'y')}", .out = "regexp: Unknown variable 'nonexistent'", .ret = -1 },
		{ .in = "%{user | regexp('x', nonexistent)}", .out = "regexp: Unknown variable 'nonexistent'", .ret = -1 },
#ifdef HAVE_LIBPCRE
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '$2 $1')}", .out = "world hello" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\2 \\\\1')}", .out = "world hello" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\')}", .out = "\\" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\z')}", .out = "\\z" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '')}", .out = "" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\\\\\2 \\\\\\\\1')}", .out = "\\2 \\1" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\\\\\\\\\2 \\\\\\\\\\\\1')}", .out = "\\world \\hello" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '[\\\\0]')}", .out = "[hello world]" },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\11')}", .out = "hello1" },
		{ .in = "%{literal('abcdefghijkl') | regexp('(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)', '\\\\10')}", .out = "a0" },
		{ .in = "%{literal('abcdefghijkl') | regexp('(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)', '\\\\9\\\\1')}", .out = "ia" },
		{ .in = "%{literal('a') | regexp('(a)|(b)', '\\\\1')}", .out = "a" },
		{ .in = "%{literal('a') | regexp('(a)|(b)', '\\\\2')}", .out = "regexp: requested value is not set", .ret = -1 },
		{ .in = "%{literal('hello world') | regexp('(.*) (.*)', '\\\\3')}", .out = "regexp: unknown substring", .ret = -1 },
#endif
		/* index */
		{ .in = "%{user | index('@',0)}", .out = "user", .ret = 0 },
		{ .in = "%{user | username}", .out = "user", .ret = 0 },
		{ .in = "%{user | domain}", .out = "test@domain", .ret = 0 },
		{ .in = "%{user | domain | domain}", .out = "domain", .ret = 0 },
		{ .in = "%{user | index('@',1)}", .out = "test", .ret = 0 },
		{ .in = "%{user | index('@',2)}", .out = "domain", .ret = 0 },
		{ .in = "%{user | index('@',3)}", .out = "index: Position out of bounds", .ret = -1 },
		{ .in = "%{user | index('@',-4)}", .out = "index: Position out of bounds", .ret = -1 },
		{ .in = "%{user | index('@',-5)}", .out = "index: Position out of bounds", .ret = -1 },
		{ .in = "%{user | index('@',-4) | default('hello')}", .out = "hello", .ret = 0 },
		{ .in = "%{user | index('@',-3)}", .out = "user", .ret = 0 },
		{ .in = "%{user | index('@',-2)}", .out = "test", .ret = 0 },
		{ .in = "%{user | index('@',-1)}", .out = "domain", .ret = 0 },
		{ .in = "%{user | username(0)}", .out = "username: Too many positional parameters", .ret = -1 },
		{ .in = "%{user | domain(0)}", .out = "domain: Too many positional parameters", .ret = -1 },
		{ .in = "%{user | index('',0)}", .out = "Empty separator", .ret = -1 },
		{ .in = "%{literal('hello@') | domain }", .out = "", .ret = 0 },
		{ .in = "%{literal('@hello') | username }", .out = "", .ret = 0 },
		{ .in = "%{literal('@') | domain }", .out = "", .ret = 0 },
		{ .in = "%{literal('@') | username }", .out = "", .ret = 0 },
		{ .in = "%{literal('') | username }", .out = "", .ret = 0 },
		{ .in = "%{literal('') | domain }", .out = "", .ret = 0 },
		{ .in = "%{literal('username') | username }", .out = "username", .ret = 0 },
		{ .in = "%{literal('username') | domain }", .out = "", .ret = 0 },
		/* list */
		{ .in = "%{multivalue | list(',')}", .out = "one,two,three", .ret = 0 },
		/* fill */
		{ .in = "%{literal('1') | rfill(3)}", .out = "100", .ret = 0 },
		{ .in = "%{literal('1') | lfill(3)}", .out = "001", .ret = 0 },
		{ .in = "%{literal('1') | lfill(3, ' ')}", .out = "  1", .ret = 0 },
		{ .in = "%{literal('1') | lfill(4, 'ab')}", .out = "abab1", .ret = 0 },
		{ .in = "%{literal('1') | rfill(4, 'ab')}", .out = "1abab", .ret = 0 },
		{ .in = "%{literal('12') | lfill(5, 'ab')}", .out = "abab12", .ret = 0 },
		{ .in = "%{literal('12') | rfill(5, 'ab')}", .out = "12abab", .ret = 0 },
		{ .in = "%{literal('1') | lfill(5, 'ab')}", .out = "abab1", .ret = 0 },
		{ .in = "%{literal('1') | lfill(2, 'abc')}", .out = "abc1", .ret = 0 },
		{ .in = "%{literal('123') | lfill(3, 'ab')}", .out = "123", .ret = 0 },
		{ .in = "%{literal('1234') | lfill(3)}", .out = "1234", .ret = 0 },
		{ .in = "%{literal('1234') | rfill(3)}", .out = "1234", .ret = 0 },
		{ .in = "%{literal('') | lfill(2)}", .out = "00", .ret = 0 },
		/* binary input stays binary */
		{ .in = "%{literal('ff00') | unhexlify | lfill(4)}", .out = "3030ff00", .ret = 0 },
		{ .in = "%{literal('ff00') | unhexlify | rfill(4)}", .out = "ff003030", .ret = 0 },
		{ .in = "%{literal('1') | lfill(3, '')}", .out = "lfill: Empty filler", .ret = -1 },
		{ .in = "%{literal('1') | rfill(3, '')}", .out = "rfill: Empty filler", .ret = -1 },
		{ .in = "%{literal('1') | lfill(3, empty)}", .out = "lfill: Empty filler", .ret = -1 },
		{ .in = "%{literal('123') | lfill(3, '')}", .out = "lfill: Empty filler", .ret = -1 },
		/* %8Mu */
		{ .in = "%{first | md5 | hexlify(8)}", .out = "5d41402a", .ret = 0 },
		/* %N */
		{ .in = "%{first | md5 | substr(4,4) }", .out = "bc4b2a76", .ret = 0 },
		/* %2.256N */
		{ .in = "%{first | md5 | substr(0,8) % 256 | hex}", .out = "76", .ret = 0 },
		{ .in = "%{first | md5 | substr(0,8) % 30 | hex }", .out = "c", .ret = 0 },
		/* Modulo special case */
		{ .in = "%{first | md5 % 256 | hex}", .out = "92", .ret = 0 },
		{ .in = "%{first | sha512 % 256 | hex }", .out = "43", .ret = 0 },
		/* %N30 */
		{ .in = "%{first | md5 % 30 | hex }", .out = "16", .ret = 0 },
		{ .in = "%{first | md5 % 30 | hex(2) }", .out = "16", .ret = 0 },
		{ .in = "%{first | md5 % 30 | hex(4) }", .out = "0016", .ret = 0 },
		{ .in = "%{first | md5 % 30 | hex(-4) }", .out = "1600", .ret = 0 },
		{ .in = "%{\xce\xb8}", .out = "is theta", .ret = 0 },
		{ .in = "%{\xff\xfe\xff}", .out = "Invalid UTF-8 string", .ret = -1 },
		/* escape filter without escape_func */
		{ .in = "%{first | escape}", .out = "No escape function available", .ret = -1 },
	};

	const struct var_expand_params params = {
		.table = table,
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static void test_var_expand_unbase64(void)
{
	static const char *const params_tests[] = {
		"", "(pad=0)", "(pad=1)",
		"(url=1)", "(pad=0,url=1)", "(pad=1,url=1)",
	};
	/* $ and # are replaced with the scheme's last two characters */
	static const struct {
		const char *in;
		/* NULL = invalid input */
		const char *out;
	} tests[] = {
		{ "", "" },
		{ " \r\n", "" },
		{ "aGVs", "hel" },
		{ "aGVsbG8=", "hello" },
		{ "aGVsbG8", "hello" },
		{ "aGVsbA==", "hell" },
		{ "aGVsbA", "hell" },
		{ "aGVsbA=", "hell" },
		{ "PDw#Pz8$Pg==", "<<?""?""?>>" },
		{ "PDw#Pz8$Pg", "<<?""?""?>>" },
		/* whitespace is ignored */
		{ "aGVs bG8=", "hello" },
		{ "aGVs bG8", "hello" },
		{ " aGVs\r\n\tbG8 = ", "hello" },
		/* invalid characters */
		{ "!!!", NULL },
		{ "aGVs!!!", NULL },
		{ "aGVsbG8!", NULL },
		{ "aGVsbG8=!", NULL },
		/* too much padding */
		{ "=", NULL },
		{ "aGVs=", NULL },
		{ "aGVsbG8==", NULL },
		{ "aGVsbA===", NULL },
		/* a single leftover character isn't enough for a byte */
		{ "a", NULL },
		{ "aGVsb", NULL },
		{ "aGVsb\r\n", NULL },
		{ "aGVsbG8gd29ybGQhI", NULL },
	};

	test_begin("var_expand(unbase64)");

	for (unsigned int i = 0; i < N_ELEMENTS(params_tests); i++) {
		bool url = strstr(params_tests[i], "url=1") != NULL;
		const char *prog = t_strdup_printf("%%{in | unbase64%s | text}",
						   params_tests[i]);

		for (unsigned int j = 0; j < N_ELEMENTS(tests); j++) {
			char *in = t_strdup_noconst(tests[j].in);
			for (char *p = in; *p != '\0'; p++) {
				if (*p == '$')
					*p = url ? '-' : '+';
				else if (*p == '#')
					*p = url ? '_' : '/';
			}

			const struct var_expand_table table[] = {
				{ .key = "in", .value = in },
				VAR_EXPAND_TABLE_END
			};
			const struct var_expand_params params = {
				.table = table,
			};
			string_t *dest = t_str_new(32);
			const char *error;
			int ret = var_expand(dest, prog, &params, &error);
			const char *result = ret < 0 ? error : str_c(dest);

			if (tests[j].out != NULL) {
				test_assert_idx(ret == 0, i * 100 + j);
				test_assert_strcmp_idx(result, tests[j].out,
						       i * 100 + j);
			} else {
				test_assert_idx(ret == -1, i * 100 + j);
				test_assert_strcmp_idx(result,
					"unbase64: Invalid base64 input",
					i * 100 + j);
			}
		}
	}

	/* the other scheme's characters are invalid */
	const struct var_expand_test scheme_tests[] = {
		{ .in = "%{literal('PDw_Pz8-Pg==') | unbase64}",
		  .out = "unbase64: Invalid base64 input", .ret = -1 },
		{ .in = "%{literal('PDw/Pz8+Pg==') | unbase64(url=1)}",
		  .out = "unbase64: Invalid base64 input", .ret = -1 },
	};
	const struct var_expand_params no_params = {
		.table = NULL,
	};
	run_var_expand_tests(&no_params, scheme_tests, N_ELEMENTS(scheme_tests));

	test_end();
}

static void test_var_expand_math(void) {
	test_begin("var_expand(math)");

	const struct var_expand_table table[] = {
		{ .key = "first", .value = "1", },
		{ .key = "second", .value = "2", },
		{ .key = "third", .value = "pointer" },
		{ .key = "pointer", .value = "4" },
		{ .key = "port", .value = "143", },
		{ .key = "nan", .value = "nanana" },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		{ .in = "%{literal('1') + 1}", .out = "2", .ret = 0 },
		{ .in = "%{first + 1}", .out = "2", .ret = 0 },
		{ .in = "%{first * 10}", .out = "10", .ret = 0 },
		{ .in = "%{lookup(third) / 2}", .out = "2", .ret = 0 },
		{ .in = "%{nan - 1}", .out = "Input is not a number", .ret = -1 },
		{ .in = "%{literal('31') | unhexlify | text * 5}", .out = "5", .ret = 0 },
		{ .in = "%{literal('31') | unhex * 5}", .out = "245", .ret = 0 },
		/* binary input, text result */
		{ .in = "%{literal('3132') | unhexlify + 1}", .out = "13", .ret = 0 },
		{ .in = "%{port % 5}", .out = "3", .ret = 0 },
		{ .in = "%{port / 0}",
		  .out = "calculate: Division must be by positive integer",
		  .ret = -1 },
		{ .in = "%{port % 0}",
		  .out = "calculate: Modulo must be by positive integer",
		  .ret = -1 },
		{ .in = "%{port / -1}",
		  .out = "calculate: Division must be by positive integer",
		  .ret = -1 },
		{ .in = "%{port % -1}",
		  .out = "calculate: Modulo must be by positive integer",
		  .ret = -1 },
		{ .in = "%{literal('-9223372036854775808') / -1}",
		  .out = "calculate: Division must be by positive integer",
		  .ret = -1 },
		{ .in = "%{literal('-9223372036854775808') % -1}",
		  .out = "calculate: Modulo must be by positive integer",
		  .ret = -1 },
		{ .in = "%{third | sha256 % 0}", .out = "calculate: Binary modulo must be positive integer", .ret = -1 },
		/* called by name */
		{ .in = "%{first | calculate(0, 1)}", .out = "2", .ret = 0 },
		{ .in = "%{port | calculate(4, 5)}", .out = "3", .ret = 0 },
		{ .in = "%{first | calculate(0)}",
		  .out = "calculate: Missing operand", .ret = -1 },
		{ .in = "%{first | sha256 | calculate(4)}",
		  .out = "calculate: Missing operand", .ret = -1 },
		{ .in = "%{first | calculate(5, 1)}",
		  .out = "calculate: Unknown operator 5", .ret = -1 },
		{ .in = "%{first | calculate(-1, 1)}",
		  .out = "calculate: Unknown operator -1", .ret = -1 },
		{ .in = "%{first | calculate(4294967296, 1)}",
		  .out = "calculate: Unknown operator 4294967296", .ret = -1 },
		/* overflows */
		{ .in = "%{literal('9223372036854775807') + 0}",
		  .out = "9223372036854775807", .ret = 0 },
		{ .in = "%{literal('9223372036854775806') + 1}",
		  .out = "9223372036854775807", .ret = 0 },
		{ .in = "%{literal('9223372036854775807') + 1}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('-9223372036854775807') + -1}",
		  .out = "-9223372036854775808", .ret = 0 },
		{ .in = "%{literal('-9223372036854775808') + -1}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('-9223372036854775808') + 9223372036854775807}",
		  .out = "-1", .ret = 0 },
		{ .in = "%{literal('-9223372036854775807') - 1}",
		  .out = "-9223372036854775808", .ret = 0 },
		{ .in = "%{literal('-9223372036854775808') - 1}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('9223372036854775806') - -1}",
		  .out = "9223372036854775807", .ret = 0 },
		{ .in = "%{literal('9223372036854775807') - -1}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('-1') - -9223372036854775808}",
		  .out = "9223372036854775807", .ret = 0 },
		{ .in = "%{literal('0') - -9223372036854775808}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('9223372036854775807') * 1}",
		  .out = "9223372036854775807", .ret = 0 },
		{ .in = "%{literal('9223372036854775807') * -1}",
		  .out = "-9223372036854775807", .ret = 0 },
		{ .in = "%{literal('-9223372036854775808') * 1}",
		  .out = "-9223372036854775808", .ret = 0 },
		{ .in = "%{literal('-9223372036854775808') * -1}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('-1') * -9223372036854775808}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('1') * -9223372036854775808}",
		  .out = "-9223372036854775808", .ret = 0 },
		{ .in = "%{literal('0') * -9223372036854775808}",
		  .out = "0", .ret = 0 },
		{ .in = "%{literal('-9223372036854775808') * 0}",
		  .out = "0", .ret = 0 },
		{ .in = "%{literal('3037000500') * 3037000499}",
		  .out = "9223372033963249500", .ret = 0 },
		{ .in = "%{literal('3037000500') * 3037000500}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('-3037000500') * 3037000500}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('3037000500') * -3037000500}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('-3037000500') * -3037000500}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		{ .in = "%{literal('4611686018427387904') * -2}",
		  .out = "-9223372036854775808", .ret = 0 },
		{ .in = "%{literal('-2') * 4611686018427387904}",
		  .out = "-9223372036854775808", .ret = 0 },
		{ .in = "%{literal('-4611686018427387904') * -2}",
		  .out = "calculate: Result is out of range", .ret = -1 },
		/* multiple programs, first fails */
		{ .in = "%{failure} %{port}", .out = "Unknown variable 'failure'", .ret = -1 },
		/* second fails */
		{ .in = "%{port} %{failure}", .out = "Unknown variable 'failure'", .ret = -1 },
	};

	const struct var_expand_params params = {
		.table = table,
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

/* The bytes 31 00 32, which must not be read as the number 1 */
#define NUL_NUMBER "literal('310032') | unhexlify"
static void test_var_expand_number_nul(void)
{
	const struct var_expand_test tests[] = {
		{ .in = "%{"NUL_NUMBER" + 1}",
		  .out = "calculate: Input is not a number", .ret = -1 },
		{ .in = "%{literal('3100') | unhexlify + 1}",
		  .out = "calculate: Input is not a number", .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | hex}",
		  .out = "hex: Input is not a number", .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | unhex}",
		  .out = "unhex: Input is not a hex number", .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | if('==', 1, 'yes', 'no')}",
		  .out = "if: Input is not a number", .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | switch('==', 1, 'yes', 'no')}",
		  .out = "switch: Input is not a number", .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | epoch}",
		  .out = "epoch: Invalid timestamp: Value contains binary data",
		  .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | from_epoch}",
		  .out = "from_epoch: Invalid timestamp: Value contains binary data",
		  .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | date('%Y')}",
		  .out = "date: Invalid timestamp: Value contains binary data",
		  .ret = -1 },
		{ .in = "%{"NUL_NUMBER" | iso8601}",
		  .out = "iso8601: Invalid timestamp: Value contains binary data",
		  .ret = -1 },
		/* binary modulo uses all of the bytes */
		{ .in = "%{"NUL_NUMBER" % 256}", .out = "50", .ret = 0 },
		/* binary input without NULs can still be a number */
		{ .in = "%{literal('3132') | unhexlify | unhex}",
		  .out = "18", .ret = 0 },
		{ .in = "%{literal('3132') | unhexlify | if('==', 12, 'yes', 'no')}",
		  .out = "yes", .ret = 0 },
		{ .in = "%{literal('3132') | unhexlify | epoch('ms')}",
		  .out = "12000", .ret = 0 },
	};
	const struct var_expand_params params = {
		.table = NULL,
	};

	test_begin("var_expand(number with NUL)");
	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));
	test_end();
}

static void test_var_expand_if(void)
{
	test_begin("var_expand(if)");

	const struct var_expand_table table[] = {
		{ .key = "alpha", .value = "alpha" },
		{ .key = "beta", .value = "beta" },
		{ .key = "one", .value = "1" },
		{ .key = "two", .value = "2" },
		{ .key = "evil1", .value = ";', ':" },
		{ .key = "evil2", .value = ";test;" },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		/* basic numeric operand test */
		{ .in = "%{if(1, '==', 1, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('1') | if('==', 2, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('1') | if('<', 1, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('1') | if('<', 2, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('1') | if('<=', 1, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('1') | if('<=', 2, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('1') | if('>', 1, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('1') | if('>', 2, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('1') | if('>=', 1, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('1') | if('>=', 2, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('1') | if('!=', 1, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('1') | if('!=', 2, 'yes', 'no')}", .out = "yes", .ret = 0 },
		/* basic string operand test */
		{ .in = "%{if('a', 'eq', 'a', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('eq', 'b', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('lt', 'a', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('lt', 'b', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('le', 'a', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('le', 'b', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('gt', 'a', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('gt', 'b', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('ge', 'a', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('ge', 'b', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('ne', 'a', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('ne', 'b', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('*', 'a', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('*', 'b', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('*', '*a*', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('*', '*b*', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('*', '*', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('!*', 'a', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('!*', 'b', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('!*', '*a*', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('!*', '*b*', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('!*', '*', 'yes', 'no')}", .out = "no", .ret = 0 },
#ifdef HAVE_LIBPCRE
		{ .in = "%{literal('a') | if('~', 'a', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('~', 'b', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('~', '.*a.*', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('~', '.*b.*', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('~', '.*', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('!~', 'a', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('!~', 'b', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('!~', '.*a.*', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('a') | if('!~', '.*b.*', 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{literal('a') | if('!~', '.*', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('this is test') | if('~', '^test', 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{literal('this is test') | if('~', '.*test', 'yes', 'no')}", .out = "yes", .ret = 0 },
#endif
		/* variable expansion */
		{ .in = "%{alpha | if('eq', alpha, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{alpha | if('eq', beta, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{one | if('eq', one, 'yes', 'no')}", .out = "yes", .ret = 0 },
		{ .in = "%{one | if('eq', two, 'yes', 'no')}", .out = "no", .ret = 0 },
		{ .in = "%{one | if('eq', one, one, two)}", .out = "1", .ret = 0 },
		{ .in = "%{one | if('gt', two, one, two)}", .out = "2", .ret = 0 },
		{ .in = "%{evil1 | if('eq', ';\\', \\':', evil2, 'no')}", .out = ";test;", .ret = 0 },
		/* Errors */
		{ .in = "%{if('gt', two, one, two)}", .out = "if: Missing parameters", .ret = -1 },
		{ .in = "%{if(1, '', 1, 'yes', 'no')}", .out = "if: Unsupported comparator ''", .ret = -1 },
		{ .in = "%{if(missing, '==', 1, 'yes', 'no')}", .out = "if: Left-hand side: Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{if(1, missing, 1, 'yes', 'no')}", .out = "if: Comparator: Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{if(1, '==', missing, 'yes', 'no')}", .out = "if: Right-hand side: Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{if(1, '==', 1, missing, 'no')}", .out = "if: True branch: Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{if(1, '==', 0, 'yes', missing)}", .out = "if: False branch: Unknown variable 'missing'", .ret = -1 },
		{ .in = "%{if(1, '==', 1, 'yes', 'no', 'maybe')}", .out = "if: Too many positional parameters", .ret = -1 },
		{ .in = "%{if(fail=1)}", .out = "if: Unsupported key 'fail'", .ret = -1 },
		{ .in = "%{alpha|if('==', two, one, two)}", .out = "if: Input is not a number", .ret = -1 },
	};

	const struct var_expand_params params = {
		.table = table,
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

/* This basically uses the same things if does, so we can do slightly relaxed
   testing */
static void test_var_expand_switch(void)
{
	test_begin("var_expand(switch)");

	const struct var_expand_table table[] = {
		{ .key = "alpha", .value = "alpha" },
		{ .key = "beta", .value = "beta" },
		{ .key = "one", .value = "1" },
		{ .key = "two", .value = "2" },
		{ .key = "evil1", .value = ";', ':" },
		{ .key = "evil2", .value = ";test;" },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		{
			.in = "%{switch(alpha, \"eq\", alpha, \"yes\", beta, \"no\", one, \"other\", two)}",
			.out = "yes",
			.ret = 0,
		},
		{
			.in = "%{beta | switch(\"eq\", alpha, \"yes\", beta, \"no\", one, \"other\", two)}",
			.out = "no",
			.ret = 0,
		},
		{
			.in = "%{one | switch(\"eq\", alpha, \"yes\", beta, \"no\", one, \"other\", two)}",
			.out = "other",
			.ret = 0,
		},
		{
			.in = "%{evil2 | switch(\"eq\", alpha, \"yes\", beta, \"no\", one, \"other\", two)}",
			.out = "2",
			.ret = 0,
		},
		{
			.in = "%{one | switch(\"==\", 1, 2, 2, 3, 3, 4, -1)}",
			.out = "2",
			.ret = 0,
		},
		/* No match, no default */
		{
			.in = "%{literal('0') | switch(\"==\", 1, 2, 2, 3, 3, 4)}",
			.out = "switch: No default value provided",
			.ret = -1,
		},
		/* No match, missing variable */
		{
			.in = "%{literal('0') | switch(\"==\", 1, 2, 2, 3, 3, 4, four)}",
			.out = "switch: in condition #3: Unknown variable 'four'",
			.ret = -1,
		},
		/* No match, no default, but fix with default filter */
		{
			.in = "%{literal('0') | switch(\"==\", 1, 2, 2, 3, 3, 4) | default}",
			.out = "",
			.ret = 0,
		},
		/* Errors */
		{
			.in = "%{one | switch(\"==\", 1)}",
			.out = "switch: At least one condition-value pair is required",
			.ret = -1,
		},
		{
			.in = "%{switch}",
			.out = "switch: Missing parameters",
			.ret = -1,
		},
		{
			.in = "%{switch(\"==\")}",
			.out = "switch: Missing parameters",
			.ret = -1,
		},
		{
			.in = "%{switch(alpha, \"==\")}",
			.out = "switch: At least one condition-value pair is required",
			.ret = -1,
		},
		{
			.in = "%{alpha | switch(\"==\")}",
			.out = "switch: At least one condition-value pair is required",
			.ret = -1,
		},
		{
			.in = "%{switch(alpha, \"eq\", \"default\")}",
			.out = "switch: At least one condition-value pair is required",
			.ret = -1,
		},
	};

	const struct var_expand_params params = {
		.table = table,
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static int test_custom_provider(const char *key, const char **value_r, void *context,
			        const char **error_r)
{
	if (strcmp(key, "value") == 0)
		*value_r = context;
	else {
		test_assert_strcmp(key, "null");
		ERROR_UNSUPPORTED_KEY(key);
	}
	return 0;
}

static void test_var_expand_providers(void) {
	test_begin("var_expand(providers)");
	int ncpus;
	const char *error ATTR_UNUSED;
	const char *user = getenv("USER");
	struct timeval tv;
	struct tm tm;
	i_gettimeofday(&tv);
	if (localtime_r(&tv.tv_sec, &tm) == NULL)
		i_panic("localtime_r() failed: %m");

	int ret = cpu_count_get(&ncpus, &error);
	if (user == NULL)
		user = "";
	const struct var_expand_test tests[] = {
		{ .in = "%{process:pid}", .out = my_pid, },
		{ .in = "%{system:cpu_count}", .out = dec2str(ncpus), .ret = ret },
		{ .in = "%{dovecot:name}", .out = PACKAGE_NAME, .ret = 0 },
		{ .in = "%{dovecot:version}", .out = PACKAGE_VERSION, .ret = 0 },
		{ .in = "%{dovecot:support-url}", .out = PACKAGE_WEBPAGE, .ret = 0 },
		{ .in = "%{dovecot:support-email}", .out = PACKAGE_BUGREPORT, .ret = 0 },
		{ .in = "%{dovecot:revision}", .out = DOVECOT_REVISION, .ret = 0 },
		{ .in = "%{env:USER}", .out = user, .ret = 0 },
		{ .in = "%{env:missing}", .out = "", .ret = 0 },
		{ .in = "%{dovecot:invalid}", .out = "dovecot: Unsupported field 'invalid'", .ret = -1 },
		{ .in = "%{invalid:whatever}", .out = "Unsupported prefix 'invalid'", .ret = -1 },
		{ .in = "%{custom:value}", .out = "test", .ret = 0 },
		{ .in = "%{custom:null}", .out = "custom: Unsupported key 'null'", .ret = -1 },
		{ .in = "%{event:string}", .out = "event", .ret = 0 },
		{ .in = "%{event:missing}", .out = "event: No such field 'missing' in event", .ret = -1 },
		{ .in = "%{event:missing|default}", .out = "", .ret = 0 },
		{ .in = "%{event:missing|default(event:string)}", .out = "event", .ret = 0 },
		{ .in = "%{event:string|default(event:missing)}", .out = "event", .ret = 0 },
		{ .in = "%{event:missing|default(event:missing2)}",
		  .out = "event: No such field 'missing' in event", .ret = -1 },
		{ .in = "%{event:missing|default(event:missing2)|default('none')}",
		  .out = "none", .ret = 0 },
		{ .in = "%{event:magic}", .out = "42", .ret = 0 },
	};

	struct event *event = event_create(NULL);
	event_add_str(event, "string", "event");
	event_add_int(event, "magic", 42);

	const struct var_expand_params params = {
		.event = event,
		.providers = (const struct var_expand_provider[]) {
			{ .key = "custom", .func = test_custom_provider, },
			VAR_EXPAND_TABLE_END
		},
		.context = "test",
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	/* Test time expansion separately */
	const char *datetimetpl = "%{date:year}%{date:month}%{date:day}T"
				  "%{time:hour}%{time:min}%{time:sec}";
	const char *datetime;
	time_t t0 = time(NULL);
	ret = t_var_expand(datetimetpl, &params, &datetime, &error);
	test_out_reason_quiet("t_var_expand()", ret == 0, error);

	if (ret == 0) {
		/* try to parse result */
		struct tm tm;
		i_zero(&tm);
		/* get localtime to ensure we are in same timezone */
		time_t t = time(NULL);
		if (localtime_r(&t, &tm) == NULL)
			i_panic("localtime_r() failed: %m");
		if (strptime(datetime, "%Y%m%dT%H%M%S", &tm) == NULL) {
			test_failed(t_strdup_printf("strptime() failed: %m"));
		} else {
			/* Ensure the time is within 10 seconds */
			time_t t1 = mktime(&tm);
			test_assert_cmp(labs(t0 - t1), <, 10);
		}
	}

	/* Check the expansion of os/os-version depending on whether uname()
	    succeeds. */

	struct utsname utsname_result;
	if (uname(&utsname_result) == 0) {
		string_t *dest = t_str_new(32);
		str_truncate(dest, 0);
		test_assert(var_expand(dest, "%{system:os}", &params, &error) == 0);
		test_assert_strcmp(utsname_result.sysname, str_c(dest));

		str_truncate(dest, 0);
		test_assert(var_expand(dest, "%{system:os-version}", &params, &error) == 0);
		test_assert_strcmp(utsname_result.release, str_c(dest));
	}

	event_push_global(event);

	/* test with global event */
	const struct var_expand_test tests_global_event[] = {
		{ .in = "%{event:string}", .out = "event", .ret = 0 },
		{ .in = "%{event:missing}", .out = "No such field 'missing' in event", .ret = -1 },
		{ .in = "%{event:missing|default}", .out = "", .ret = 0 },
		{ .in = "%{event:magic}", .out = "42", .ret = 0 },
	};

	run_var_expand_tests(NULL, tests_global_event,
			     N_ELEMENTS(tests_global_event));

	event_pop_global(event);

	event_unref(&event);

	/* test without event */
	const struct var_expand_test tests_no_event[] = {
		{ .in = "%{event:anything}", .out = "No event available", .ret = -1 },
		{ .in = "%{event:anything|default}", .out = "", .ret = 0 },
	};

	run_var_expand_tests(NULL, tests_no_event, N_ELEMENTS(tests_no_event));

	test_end();
}

static void test_var_expand_provider_arr(void)
{
	test_begin("var_expand(provider arr)");
	const struct var_expand_test tests[] = {
		{ .in = "%{custom:value}", .out = "context1", .ret = 0 },
		{ .in = "%{custom2:value}", .out = "context2", .ret = 0 },
	};

	const struct var_expand_provider prov1[] = {
		{ .key = "custom", .func = test_custom_provider, },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_provider prov2[] = {
		{ .key = "custom2", .func = test_custom_provider, },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_params params = {
		.providers_arr = (const struct var_expand_provider*[]) {
			prov1,
			prov2,
			NULL,
		},
		.contexts = (void *const[]) {
			"context1",
			"context2",
			VAR_EXPAND_CONTEXTS_END
		},
		.event = NULL,
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));
	test_end();
}

static void test_var_expand_tables_arr(void)
{
	test_begin("var_expand(tables_arr)");

	const struct var_expand_table table1[] = {
		{ .key = "name", .value = "first" },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_table table2[] = {
		{ .key = "age", .value = "20" },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_table *const tables[] = {
		table1,
		table2,
		NULL
	};

	const struct var_expand_params params = {
		.tables_arr = tables,
	};

	string_t *dest = t_str_new(32);
	const char *error;
	int ret = var_expand(dest, "I am %{name} and %{age} years old",
				 &params, &error);

	test_assert(ret == 0);
	test_assert_strcmp(str_c(dest), "I am first and 20 years old");

	test_end();
}

static int test_escape(const char *str, const char **output_r,
		       void *context, const char **error_r ATTR_UNUSED)
{
	const char *escape_chars = context;
	string_t *dest = t_str_new(strlen(str) + 2);
	str_append_c(dest, '\'');
	if (strpbrk(str, escape_chars) == NULL) {
		str_append(dest, str);
	} else {
		for (const char *ptr = str; *ptr != '\0'; ptr++) {
			if (strchr(escape_chars, *ptr) != NULL)
				str_append_c(dest, '\\');
			str_append_c(dest, *ptr);
		}
	}
	str_append_c(dest, '\'');
	*output_r = str_c(dest);
	return 0;
}

static void test_var_expand_escape(void)
{
	const struct var_expand_table table[] = {
		{ .key = "clean", .value = "hello world", },
		{ .key = "escape", .value = "'hello' \"world\"", },
		{ .key = "first", .value = "bobby" },
		{ .key = "nasty", .value = "\';-- SELECT * FROM bobby.tables" },
		{ .key = "feisty", .value = "' OR '1'='1" },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		{ .in = "%{clean}", .out = "'hello world'", .ret = 0, },
		{ .in = "%{escape}", .out = "'\\'hello\\' \"world\"'", .ret = 0 },
		{
			.in = "SELECT * FROM bobby.tables WHERE name = %{first}",
			.out = "SELECT * FROM bobby.tables WHERE name = 'bobby'",
			.ret = 0,
		},
		{
			.in = "SELECT * FROM bobby.tables WHERE name = %{nasty}",
			.out = "SELECT * FROM bobby.tables WHERE name = "
			       "'\\';-- SELECT * FROM bobby.tables'",
			.ret = 0,
		},
		{ .in = "no variables", .out = "no variables", .ret = 0 },
		{ .in = "%{literal('hello')}", .out = "'hello'", .ret = 0 },
		{ .in = "hello\\tworld", .out = "hello\\tworld", .ret = 0 },
		{ .in = "%%%%%%%%%%%%%%%%%%", .out = "%%%%%%%%%%%%%%%%%%", .ret = 0 },
		{ .in = "%{literal('hello\r\n\tworld')}", .out = "'hello\r\n\tworld'", .ret = 0 },
		/* Hello */
		{ .in = "\\110\\145\\154\\154\\157", .out = "\\110\\145\\154\\154\\157", .ret = 0},
		{ .in = "%{literal('\\110\\145\\154\\154\\157')}", .out = "'\110\145\154\154\157'", .ret = 0 },
		/* Hex / oct escapes */
		{ .in = "\\x20\\x21", .out = "\\x20\\x21", .ret = 0 },
		{ .in = "%{literal('\\x20\\x21')}", .out = "' !'", .ret = 0 },
		{ .in = "\\\\x20", .out = "\\\\x20", .ret = 0 },
		{ .in = "%{literal('\\\\x20')}", .out = "'\\x20'", .ret = 0 },
		/* Bad hex / oct */
		{ .in = "\\xgg", .out = "\\xgg", .ret = 0 },
		{ .in = "%{literal('\\xgg')}", .out = "Invalid character escape", .ret = -1 },
		{ .in = "\\999", .out = "\\999", .ret = 0 },
		{ .in = "%{literal('\\999')}", .out = "Invalid character escape", .ret = -1 },
		/* List test */
		{ .in = "%{literal('one\ttwo\tthree') | list}", .out="'one,two,three'", .ret = 0 },
		/* Escape escape */
		{ .in = "\\hello\\world", .out = "\\hello\\world", .ret = 0 },
		{ .in = "%{literal('\\'\\\\hello\\\\world\\'')}", .out = "'\\'\\hello\\world\\''", .ret = 0 },
		{ .in = "%{literal(\"\\\"\\\\hello\\\\world\\\"\")}", .out = "'\"\\hello\\world\"'", .ret = 0 },
		/* Unsupported escape sequence */
		{ .in = "%{literal('\\z')}", .out = "Invalid character escape", .ret = -1 },
#define STR10(x) x x x x x x x x x x
#define STR100(x) STR10(x) STR10(x) STR10(x) STR10(x) STR10(x) STR10(x) STR10(x) STR10(x) STR10(x) STR10(x)
		/* Too long content */
		{
			.in = STR100("0123456789012345678901234567890123456789"
				     "0123456789012345678901234567890123456789"
				     "01234567890123456789"),
			.out = "Program size exceeds maximum of 8192 bytes",
			.ret = -1,
		},
		/* safe filter */
		{ .in = "%{feisty}", "'\\' OR \\'1\\'=\\'1'", .ret = 0 },
		{ .in = "%{clean|safe} and %{feisty}", "hello world and '\\' OR \\'1\\'=\\'1'", .ret = 0 },
		{ .in = "%{clean|safe|upper}", .out = "safe filter must be last in the filter chain", .ret = -1 },
		{ .in = "%{nonexistent | safe}", .out = "Unknown variable 'nonexistent'", .ret = -1 },
		{ .in = "%{literal('x') | substr(10) | safe}", .out = "substr: Offset out of bounds", .ret = -1 },
		{ .in = "%{literal('3132') | unhexlify | substr(10) | safe}", .out = "substr: Offset out of bounds", .ret = -1 },
		{ .in = "%{safe}", .out = "safe: No value to mark as safe", .ret = -1 },
		{ .in = "%{nonexistent | default('x') | safe}", .out = "x", .ret = 0 },
		{ .in = "%{literal('') | safe}", .out = "", .ret = 0 },
		{ .in = "%{first | safe(1)}", .out = "safe: Too many positional parameters", .ret = -1 },
		{ .in = "%{first | safe(foo=1)}", .out = "safe: Unsupported key 'foo'", .ret = -1 },
		/* escape filter */
		{ .in = "%{clean | escape}", .out = "'\\'hello world\\''", .ret = 0 },
		{ .in = "%{clean | escape | safe}", .out = "'hello world'", .ret = 0 },
		{ .in = "%{clean | escape | concat(' world') | safe}", .out = "'hello world' world", .ret = 0 },
	};

	const struct var_expand_params params = {
		.table = table,
		.escape_func = test_escape,
		.escape_context = "'",
	};

	test_begin("var_expand(escape)");

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static int test_value(const char *key, const char **value_r, void *context,
		      const char **error_r)
{
	const char *ctx = context;
	test_assert_strcmp(ctx, "test");

	if (strcmp(key, "third") == 0) {
		*error_r = "expected failure";
		return -1;
	}
	if (strcmp(key, "fourth") == 0) {
		*value_r = context;
		return 0;
	}
	test_assert_strcmp(key, "second");
	*value_r = "world";
	return 0;
}

static int test_value2(const char *key, const char **value_r, void *context,
		       const char **error_r)
{
	const char *ctx = context;
	test_assert_strcmp(ctx, "test2");

	if (strcmp(key, "third") == 0) {
		*error_r = "expected failure";
		return -1;
	}
	if (strcmp(key, "fourth") == 0) {
		*value_r = context;
		return 0;
	}
	test_assert_strcmp(key, "second");
	*value_r = "world";
	return 0;
}

static void test_var_expand_value_func(void)
{
	const struct var_expand_table table[] = {
		{ .key = "first", .value = "hello", },
		{ .key = "second", .func = test_value, },
		{ .key = "third", .func = test_value, },
		{ .key = "fourth", .func = test_value, },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		{ .in = "%{first} %{second}", .out = "hello world", .ret = 0, },
		{ .in = "%{first} %{third}", .out = "expected failure", .ret = -1 },
		{ .in = "%{first} %{fourth}", .out = "hello test", .ret = 0, },
	};

	const struct var_expand_params params = {
		.table = table,
		.context = "test",
	};

	test_begin("var_expand(value func)");

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static void test_var_expand_value_func_arr(void)
{
	const struct var_expand_table table[] = {
		{ .key = "first", .value = "hello", },
		{ .key = "second", .func = test_value, },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_table table2[] = {
		{ .key = "third", .func = test_value2, },
		{ .key = "fourth", .func = test_value2, },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		{ .in = "%{first} %{second}", .out = "hello world", .ret = 0, },
		{ .in = "%{first} %{third}", .out = "expected failure", .ret = -1 },
		{ .in = "%{first} %{fourth}", .out = "hello test2", .ret = 0, },
	};

	const struct var_expand_params params = {
		.table = NULL,
		.tables_arr = (const struct var_expand_table*[]) {
			table,
			table2,
			NULL
		},
		.contexts = (void *const[]) {
			"test",
			"test2",
			VAR_EXPAND_CONTEXTS_END
		},
		.event = NULL,
	};

	test_begin("var_expand(value func_arr)");

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static void test_var_expand_merge_tables(void)
{
	const struct var_expand_table one[] = {
		{ .key = "alpha", .value = "1" },
		{ .key = "beta", .value = "2" },
		VAR_EXPAND_TABLE_END
	},
	two[] = {
		{ .key = "theta", .value = "3" },
		{ .key = "phi", .value = "4" },
		VAR_EXPAND_TABLE_END
	},
	*merged = NULL;

	test_begin("var_expand_merge_tables");

	merged = var_expand_merge_tables(pool_datastack_create(), one, two);

	test_assert(var_expand_table_size(merged) == 4);
	for (unsigned int i = 0; i < var_expand_table_size(merged); i++) {
		if (i < 2) {
			test_assert_idx(merged[i].value == one[i].value || strcmp(merged[i].value, one[i].value) == 0, i);
			test_assert_idx(merged[i].key == one[i].key || strcmp(merged[i].key, one[i].key) == 0, i);
		} else if (i < 4) {
			test_assert_idx(merged[i].value == two[i-2].value || strcmp(merged[i].value, two[i-2].value) == 0, i);
			test_assert_idx(merged[i].key == two[i-2].key || strcmp(merged[i].key, two[i-2].key) == 0, i);
		} else {
			break;
		}
	}

	/* key collision: b's value must override a's value, and it must
	   be taken from the colliding entry (b[i]) - not always b[0]. */
	const struct var_expand_table coll_a[] = {
		{ .key = "alpha", .value = "1" },
		{ .key = "beta", .value = "2" },
		VAR_EXPAND_TABLE_END
	},
	coll_b[] = {
		{ .key = "gamma", .value = "3" },
		{ .key = "beta", .value = "99" },
		VAR_EXPAND_TABLE_END
	};
	struct var_expand_table *coll_merged =
		var_expand_merge_tables(pool_datastack_create(),
					coll_a, coll_b);
	test_assert(var_expand_table_size(coll_merged) == 3);
	for (unsigned int i = 0; i < var_expand_table_size(coll_merged); i++) {
		if (strcmp(coll_merged[i].key, "alpha") == 0)
			test_assert_strcmp(coll_merged[i].value, "1");
		else if (strcmp(coll_merged[i].key, "beta") == 0)
			test_assert_strcmp(coll_merged[i].value, "99");
		else if (strcmp(coll_merged[i].key, "gamma") == 0)
			test_assert_strcmp(coll_merged[i].value, "3");
		else
			test_assert(FALSE);
	}

	test_end();
}

static void test_var_expand_copy_func(void)
{
	const struct var_expand_table a[] = {
		{ .key = "second", .func = test_value },
		{ .key = "func-to-value", .func = test_value },
		{ .key = "value-to-func", .value = "a" },
		{ .key = "func-to-func", .func = test_value },
		VAR_EXPAND_TABLE_END
	};
	const struct var_expand_table b[] = {
		{ .key = "func-to-value", .value = "b" },
		{ .key = "value-to-func", .func = test_value2 },
		{ .key = "func-to-func", .func = test_value2 },
		{ .key = "fourth", .func = test_value2 },
		VAR_EXPAND_TABLE_END
	};
	static const struct {
		const char *key;
		const char *value;
		value_provider_func_t *func;
	} merged_tests[] = {
		{ "second", NULL, test_value },
		{ "func-to-value", "b", NULL },
		{ "value-to-func", NULL, test_value2 },
		{ "func-to-func", NULL, test_value2 },
		{ "fourth", NULL, test_value2 },
	};
	const struct var_expand_provider providers[] = {
		VAR_EXPAND_TABLE_END
	};
	const struct var_expand_test clone_tests[] = {
		{ .in = "%{second}", .out = "world", .ret = 0 },
		{ .in = "%{value-to-func}", .out = "a", .ret = 0 },
	};

	test_begin("var_expand(copied table functions)");

	struct var_expand_table *merged =
		var_expand_merge_tables(pool_datastack_create(), a, b);
	test_assert(var_expand_table_size(merged) == N_ELEMENTS(merged_tests));
	for (unsigned int i = 0; i < N_ELEMENTS(merged_tests); i++) {
		const struct var_expand_table *entry =
			var_expand_table_get(merged, merged_tests[i].key);
		if (entry == NULL) {
			test_assert_idx(entry != NULL, i);
			continue;
		}
		test_assert_strcmp_idx(entry->value, merged_tests[i].value, i);
		test_assert_idx(entry->func == merged_tests[i].func, i);
	}

	const struct var_expand_params params = {
		.table = a,
		.providers = providers,
		.context = "test",
	};
	run_var_expand_tests(var_expand_clone_params(pool_datastack_create(),
						     &params),
			     clone_tests, N_ELEMENTS(clone_tests));

	test_end();
}

static void test_var_expand_clone_params_null(void)
{
	const struct var_expand_table table[] = {
		{ .key = "first", .value = "hello" },
		VAR_EXPAND_TABLE_END
	};
	const struct var_expand_provider providers[] = {
		{ .key = "test", .func = test_value },
		VAR_EXPAND_TABLE_END
	};
	const struct {
		struct var_expand_params params;
		const char *in;
		const char *out;
	} tests[] = {
		{ { .table = NULL, .providers = NULL },
		  "%{literal('x')}", "x" },
		{ { .table = NULL, .providers = providers, .context = "test" },
		  "%{test:second}", "world" },
		{ { .table = table, .providers = NULL },
		  "%{first}", "hello" },
	};

	test_begin("var_expand_clone_params(NULL table or providers)");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		const struct var_expand_params *params =
			var_expand_clone_params(pool_datastack_create(),
						&tests[i].params);
		const char *result = NULL, *error = NULL;

		test_assert_idx((params->table == NULL) ==
				(tests[i].params.table == NULL), i);
		test_assert_idx((params->providers == NULL) ==
				(tests[i].params.providers == NULL), i);
		test_assert_idx(t_var_expand(tests[i].in, params,
					     &result, &error) == 0, i);
		test_assert_strcmp_idx(result, tests[i].out, i);
	}
	test_end();
}

static void test_var_expand_variables(void)
{
	test_begin("var_expand(variables)");

	/* build a program */
	struct var_expand_program *prog;
	const char *error;
	int ret = var_expand_program_create("%{foo} %{bar} %{baz} %{first} "
					    "%{env:foo} %{provider:value}",
					    &prog, &error);
	test_assert(ret == 0);
	if (ret != 0)
		i_error("%s", error);

	const char *const *variables = var_expand_program_variables(prog);
	test_assert_strcmp_idx(variables[0], "bar", 0);
	test_assert_strcmp_idx(variables[1], "baz", 1);
	test_assert_strcmp_idx(variables[2], "env:foo", 2);
	test_assert_strcmp_idx(variables[3], "first", 3);
	test_assert_strcmp_idx(variables[4], "foo", 4);
	test_assert_strcmp_idx(variables[5], "provider:value", 5);
	test_assert_idx(variables[6] == NULL, 6);

	var_expand_program_free(&prog);

	test_end();
}

/* test that keys are in correct order */
static int test_filter(const struct var_expand_statement *stmt,
		       struct var_expand_state *state,
		       const char **error_r ATTR_UNUSED)
{
	const struct var_expand_parameter *par = stmt->params;
	int previdx = -1;
	const char *prevkey = NULL;
	bool allow_idx = TRUE;

	for (; par != NULL; par = par->next) {
		test_assert(par->idx == -1 || (allow_idx && par->idx > previdx));
		test_assert(par->idx != -1 || prevkey == NULL ||
			    strcmp(par->key, prevkey) > 0);
		if (par->idx == -1) {
			allow_idx = FALSE;
			prevkey = par->key;
		} else
			previdx = par->idx;
	}

	var_expand_state_set_transfer(state, "done");

	return 0;
}


static void test_var_expand_has_filter(void)
{
	static const struct {
		const char *input;
		bool safe;
		bool upper;
	} tests[] = {
		{ "%{a}", FALSE, FALSE },
		{ "%{a|safe}", TRUE, FALSE },
		{ "%{env:a|safe}", TRUE, FALSE },
		{ "%{a|upper|safe}", TRUE, TRUE },
		{ "%{a|upper}", FALSE, TRUE },
		{ "%{safe}", FALSE, FALSE },
		{ "%{a|default(safe)}", FALSE, FALSE },
	};

	test_begin("var_expand_program_has_filter");

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		struct var_expand_program *prog;
		const char *error;

		test_assert_idx(var_expand_program_create(tests[i].input, &prog,
							  &error) == 0, i);
		test_assert_idx(var_expand_program_has_filter(prog, "safe") ==
				tests[i].safe, i);
		test_assert_idx(var_expand_program_has_filter(prog, "upper") ==
				tests[i].upper, i);
		var_expand_program_free(&prog);
	}

	test_end();
}

static void test_var_expand_parameter_sorted(void)
{
	const struct var_expand_test tests[] = {
		{ .in = "%{test_filter}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter(1, 2, 3)}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter('1', '2', '3')}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter(a='1', b='2', c='3')}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter(c='3', b='2', a='1')}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter('1', '2', '3', a='1', b='2', c='3')}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter(c='3', b='2', a='1', '1', '2', '3')}", .out ="done", .ret = 0 },
		{ .in = "%{test_filter(C='3', B='2', a='1', '1', '2', '3')}", .out ="done", .ret = 0 },
	};

	test_begin("var_expand(sorted parameters)");

	var_expand_register_filter("test_filter",test_filter);

	const struct var_expand_params params = {
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static void test_var_expand_perc(void)
{
	test_begin("var_expand(percentage handling)");

	const struct var_expand_test tests[] = {
		{ .in = "%%{test}", .out = "%{test}", .ret = 0 },
		{ .in = "%Lu", .out = "%Lu", .ret = 0 },
		{ .in = "%%Lu", .out = "%%Lu", .ret = 0 },
		{ .in = "%{test}", .out = "value", .ret = 0 },
		{ .in = "%%Lu", .out = "%%Lu", .ret = 0 },
		{ .in = "%%", .out = "%%", .ret = 0 },
		{ .in = "%", .out = "%", .ret = 0 },
		{ .in = "%%-%%{test}-%%{test}", .out = "%%-%{test}-%{test}", .ret = 0 },
	};

	const struct var_expand_params params = {
		.table = (const struct var_expand_table[]){
			{ .key = "test", .value = "value" },
			VAR_EXPAND_TABLE_END
		},
		.event = NULL,

	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	test_end();
}

static void test_var_expand_set_copy(void)
{
	test_begin("var_expand(set, copy)");
	struct var_expand_table tab[] = {
		{ .key = "one", .value = NULL },
		{ .key = "two", .value = NULL },
		{ .key = "three", .value = NULL },
		{ .key = "four", .value = NULL },
		VAR_EXPAND_TABLE_END
	};

	var_expand_table_set_value(tab, "one", "value");
	var_expand_table_copy(tab, "two", "one");

	var_expand_table_set_func(tab, "three", test_value);
	var_expand_table_copy(tab, "four", "three");

	test_assert(tab[0].value == tab[1].value);
	test_assert(tab[2].func == tab[3].func);

	test_end();
}

static void test_var_expand_generate(void)
{
	const char *error;
	string_t *str = t_str_new(64);

	test_begin("var_expand(generate)");

	test_assert(var_expand(str, "%{generate:guid}", NULL, &error) == 0);
	test_assert(strstr(str_c(str), my_hostname) != NULL);

	str_truncate(str, 0);
	test_assert(var_expand(str, "%{generate:guid128}", NULL, &error) == 0);
	test_assert(str_len(str) == 32 && strspn(str_c(str), "0123456789abcdef") == 32);

	str_truncate(str, 0);
	test_assert(var_expand(str, "%{generate:uuid}", NULL, &error) == 0);
	test_assert(str_len(str) == 36 && strspn(str_c(str), "0123456789abcdef-") == 36);

	str_truncate(str, 0);
	test_assert(var_expand(str, "%{generate:uuid:record}", NULL, &error) == 0);
	test_assert(str_len(str) == 36 && strspn(str_c(str), "0123456789abcdef-") == 36);

	str_truncate(str, 0);
	test_assert(var_expand(str, "%{generate:uuid:compact}", NULL, &error) == 0);
	test_assert(str_len(str) == 32 && strspn(str_c(str), "0123456789abcdef") == 32);

	str_truncate(str, 0);
	test_assert(var_expand(str, "%{generate:uuid:microsoft}", NULL, &error) == 0);
	test_assert(str_len(str) == 38 && str_c(str)[0] == '{' &&
		    strspn(str_c(str)+1, "0123456789abcdef-") == 36 &&
		    str_c(str)[37] == '}');

	test_end();
}

static const char *
t_program_variables(const struct var_expand_program *prog)
{
	return t_strarray_join(var_expand_program_variables(prog), " ");
}

static void test_var_expand_export_import(void)
{
	test_begin("var_expand(export/import)");

	const struct var_expand_params params = {
		.table = (const struct var_expand_table[]) {
			{ .key = "variable", .value = "1234567890" },
			{ .key = "this", .value = "isht" },
			{ .key = "a", .value = "b" },
			{ .key = "test", .value = "tset" },
			VAR_EXPAND_TABLE_END
		},
		.event = NULL,
	};

	const struct test_case {
		const char *prog_in;
		const char *export;
	} test_cases[] = {
		{ "", "\x02\t" },
		{ "literal", "\x01literal\r" },
		{ "\x01\x02\r\t", "\x01\x01""1\x02\x01r\x01t\r" },
		{ "%{variable}", "\x02variable\x01\t\tvariable\x01\t" },
		{ "%{lookup('variable')}", "\x02lookup\x01\x01svariable\r\t\t\t" },
		{
			"%{this} is %{a} simple %{test}",
			"\x02this\x01\t\ta\x01test\x01this"
			"\x01\t\x01 is \r\x02"
			"a\x01\t\t\t\x01 simple \r\x02"
			"test\x01\t\t\t"
		},
		{
			"%{variable | substr(0,1) % 32}",
			"\x02variable\x01\t\x01substr\x01\x01i\x01\x01\x01i\x02"
			"\t\x01""calculate\x01\x01i\x05\x01\x01i!\t\tvariable"
			"\x01\t"
		},
		{
			"%{variable | substr(0,1) % 32} / %{variable | substr(1,1) % 32}",
			"\x02variable\x01\t\x01substr\x01\x01i\x01\x01\x01i\x02"
			"\t\x01""calculate\x01\x01i\x05\x01\x01i!\t\tvariable"
			"\x01\t\x01 / \r\x02variable\x01\t\x01substr\x01\x01i"
			"\x02\x01\x01i\x02\t\x01""calculate\x01\x01i\x05\x01"
			"\x01i!\t\t\t"
		},
#if UINT32_MAX < INTMAX_MAX
		{
			"%{variable + 4294967296}",
			"\x02variable\x01\t\x01""calculate\x01\x01i\x01\x01\x01"
			"i\xab\x80\x80\x80\x80\x10\t\tvariable\x01\t"
		},
#endif
		{
			"%{variable + -100}",
			"\x02variable\x01\t\x01""calculate\x01\x01i\x01\x01\x01"
			"i\xad""d\t\tvariable\x01\t"
		},
		{
			"%{variable + 126}",
			"\x02variable\x01\t\x01""calculate\x01\x01i\x01\x01\x01i"
			"\x7f\t\tvariable\x01\t"
		},
		{
			"%{variable + 127}",
			"\x02variable\x01\t\x01""calculate\x01\x01i\x01\x01\x01i"
			"\xab\x7f\t\tvariable\x01\t"
		},
		{
			"%{literal(9223372036854775807)}",
			"\x02literal\x01\x01i\xab\xff\xff\xff\xff\xff\xff\xff\xff\x7f\t\t\t"
		},
		{
			"%{literal(-9223372036854775807)}",
			"\x02literal\x01\x01i\xad\xff\xff\xff\xff\xff\xff\xff\xff\x7f\t\t\t"
		},
		{
			"%{literal(-9223372036854775808)}",
			"\x02literal\x01\x01i\xad\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01\t\t\t"
		},
		{
			"%{variable | truncate(bits=12)}",
			"\x02variable\x01\t\x01truncate\x01""bits\x01i\x0d"
			"\t\tvariable\x01\t"
		},
		{
			"%{variable | hash('md5', salt='x', rounds=2)}",
			"\x02variable\x01\t\x01hash\x01\x01smd5\r\x01"
			"rounds\x01i\x03\x01salt\x01sx\r\t\tvariable\x01\t"
		},
		/* empty expressions */
		{ "%{}", "\x02\t" },
		{ "%{}%{}", "\x02\t" },
		{ "%{}%{variable}", "\x02variable\x01\t\tvariable\x01\t" },
		{ "%{}%{}%{variable}", "\x02variable\x01\t\tvariable\x01\t" },
		{ "%{|}%{variable}", "\x02variable\x01\t\tvariable\x01\t" },
		{ "%{variable}%{}", "\x02variable\x01\t\tvariable\x01\t" },
		{
			"%{}%{variable}%{a}",
			"\x02variable\x01\t\ta\x01variable\x01\t\x02""a\x01\t\t\t"
		},
		{
			"%{variable}%{}%{a}",
			"\x02variable\x01\t\ta\x01variable\x01\t\x02""a\x01\t\t\t"
		},
		{ "%{}literal", "\x01literal\r" },
		{ "%{}one%{}two", "\x01onetwo\r" },
		{ "%{}%%{variable}", "\x01%{variable}\r" },
		{ "%{}literal%{variable}", "\x01literal\r\x02variable\x01\t\t\t" },
		{ "literal%{}%{variable}", "\x01literal\r\x02variable\x01\t\t\t" },
	};

	string_t *dest = t_str_new(64);

	string_t *result_a = t_str_new(64);
	string_t *result_b = t_str_new(64);

	for(size_t i = 0; i < N_ELEMENTS(test_cases); i++) {
		const char *error;
		const struct test_case *t = &test_cases[i];
		struct var_expand_program *prog;
		str_truncate(dest, 0);
		str_truncate(result_a, 0);
		str_truncate(result_b, 0);

		/* We test that we can export & import the program, that the
		   result, the variables and the dump of the imported program
		   match the original program, and that exporting it again
		   gives the same output. */
		if (var_expand_program_create(t->prog_in, &prog, &error) <0)
			i_error("var_expand_program_create(): %s", error);
		if (var_expand_program_execute(result_a, prog, &params, &error) < 0)
			i_error("var_expand_program_execute(a): %s", error);
		var_expand_program_dump(prog, dest);
		const char *dump = t_strdup(str_c(dest));
		str_truncate(dest, 0);
		var_expand_program_export_append(dest, prog);
		const char *variables = t_program_variables(prog);
		var_expand_program_free(&prog);
		test_assert_strcmp_idx(str_c(dest), t->export, i);
		if (var_expand_program_import(str_c(dest), &prog, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
			continue;
		}
		if (var_expand_program_execute(result_b, prog, &params, &error) < 0)
			i_error("var_expand_program_execute(b): %s", error);
		test_assert_strcmp_idx(str_c(result_a), str_c(result_b), i);
		/* the variables aren't exported if the program begins with a
		   literal */
		if (t->export[0] != '\x01' || *variables == '\0')
			test_assert_strcmp_idx(t_program_variables(prog), variables, i);
		test_assert_strcmp_idx(var_expand_program_export(prog),
				       t->export, i);
		str_truncate(dest, 0);
		var_expand_program_dump(prog, dest);
		test_assert_strcmp_idx(str_c(dest), dump, i);
		var_expand_program_free(&prog);
	}

	/* the imported program must fail the same way as the original */
	static const struct {
		const char *prog_in;
		const char *error;
	} exec_err_tests[] = {
		{
			"%{variable | truncate(foo=1)}",
			"truncate: Unsupported key 'foo'"
		},
		{
			"%{variable | truncate(3, foo=1)}",
			"truncate: Unsupported key 'foo'"
		},
		{
			"%{variable | hash(salt='md5')}",
			"hash: No algorithm as first parameter"
		},
	};
	for (size_t i = 0; i < N_ELEMENTS(exec_err_tests); i++) {
		struct var_expand_program *prog, *imported;
		const char *error;

		if (var_expand_program_create(exec_err_tests[i].prog_in,
					      &prog, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
			continue;
		}
		test_assert_idx(var_expand_program_execute(dest, prog, &params,
							   &error) == -1, i);
		test_assert_strcmp_idx(error, exec_err_tests[i].error, i);

		if (var_expand_program_import(var_expand_program_export(prog),
					      &imported, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
		} else {
			test_assert_idx(var_expand_program_execute(dest,
					imported, &params, &error) == -1, i);
			test_assert_strcmp_idx(error, exec_err_tests[i].error, i);
			var_expand_program_free(&imported);
		}
		var_expand_program_free(&prog);
	}

	/* the separator after the last variable is optional */
	static const struct {
		const char *input;
		const char *variables;
		const char *export;
	} variable_tests[] = {
		{ "\x02""a\x01\t\ta\t", "a", "\x02""a\x01\t\ta\x01\t" },
		{ "\x02""a\x01\t\ta\x01\t", "a", "\x02""a\x01\t\ta\x01\t" },
		{ "\x02""a\x01\t\ta\x01""b\t", "a b", "\x02""a\x01\t\ta\x01""b\x01\t" },
		{ "\x02""a\x01\t\t\t", "", "\x02""a\x01\t\t\t" },
	};
	for (size_t i = 0; i < N_ELEMENTS(variable_tests); i++) {
		struct var_expand_program *prog;
		const char *error;

		if (var_expand_program_import(variable_tests[i].input,
					      &prog, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
			continue;
		}
		test_assert_strcmp_idx(t_program_variables(prog),
				       variable_tests[i].variables, i);
		test_assert_strcmp_idx(var_expand_program_export(prog),
				       variable_tests[i].export, i);
		var_expand_program_free(&prog);
	}

	/* looking up a variable from a program without any variables */
	static const char *const no_variables_tests[] = {
		"\x01""abc\r",
		"\x02literal\x01\x01sabc\r\t\t\t",
	};
	for (size_t i = 0; i < N_ELEMENTS(no_variables_tests); i++) {
		struct var_expand_program *prog;
		const char *error;

		if (var_expand_program_import(no_variables_tests[i],
					      &prog, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
			continue;
		}
		test_assert_idx(var_expand_program_variables(prog) != NULL, i);
		test_assert_idx(!var_expand_program_has_variable(prog, "abc",
								 FALSE), i);
		var_expand_program_free(&prog);
	}

	const struct test_case_err {
		const char *input;
		const char *error;
	} test_cases_err[] = {
		{ "", "Too short" },
		{ "\x01literal", "Missing end of string" },
		{ "\x03literal", "Unknown input" },
		{ "\x02literal\x01", "Premature end of data" },
		{ "\x02literal\x01text\x01", "Premature end of data" },
		{ "\x02literal\x01\x01stext\t", "Missing end of string" },
		{ "\x02literal\x01\x01i\xa1", "Too short number" },
		{ "\x02literal\x01\x01i\xab\xf0\t", "Missing parameter end" },
		{
			"\x02literal\x01\x01i\xab\xf0\xf0\xf0\xf0\xf0\xf0\xf0\xf0\xf0\xf0",
			"Unfinished number"
		},
		/* only INTMAX_MIN can have more than 9 bytes */
		{
			"\x02literal\x01\x01i\xab\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01\t\t\t",
			"Unfinished number"
		},
		{
			"\x02literal\x01\x01i\xad\x81\x80\x80\x80\x80\x80\x80\x80\x80\x01\t\t\t",
			"Unfinished number"
		},
		{
			"\x02literal\x01\x01i\xad\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02\t\t\t",
			"Unfinished number"
		},
		{
			"\x02literal\x01\x01i\xad\x80\x80\x80\x80\x80\x80\x80\x80\x80\x81\x01\t\t\t",
			"Unfinished number"
		},
		{
			"\x02literal\x01\x01i\xab\x80\x80\x80\x80\x80\x80\x80\x80\x80\t\t\t",
			"Unfinished number"
		},
		{
			"\x02literal\x01\x01i\xad\x80\x80\x80\x80\x80\x80\x80\x80\x80",
			"Unfinished number"
		},
		{ "\x02literal\x01\x01stext\r", "Missing parameter end" },
		{ "\x02literal\x01\x01stext\r\t", "Missing statement end" },
		{ "\x02literal\x01\x01stext\r\t\t", "Premature end of data" },
		{ "\x02""a\x01\t\x01", "Premature end of data" },
		{ "\x02""a\x01\t\x01\t", "Premature end of data" },
		{ "\x02""a\x01\t\x01\t\t", "Premature end of data" },
	};

	for(size_t i = 0; i < N_ELEMENTS(test_cases_err); i++) {
		struct var_expand_program *prog;
		const char *error;
		const struct test_case_err *t = &test_cases_err[i];
		int ret = var_expand_program_import(t->input, &prog, &error);
		test_assert_cmp(ret, ==, -1);
		if (ret == 0) {
			var_expand_program_free(&prog);
			continue;
		}

		test_assert_strcmp_idx(error, t->error, i);
	}

	/* the variables are attached only to the first created program */
	struct var_expand_program *prog;
	const char *error;

	if (var_expand_program_create("%{this}%{a}", &prog, &error) < 0)
		i_fatal("var_expand_program_create(): %s", error);
	test_assert(var_expand_program_has_variable(prog, "a", FALSE));
	test_assert(!var_expand_program_has_variable(prog->next, "a", FALSE));
	var_expand_program_free(&prog);

	/* small numbers are exported as number + 1, so never as NUL */
	static const char nul_number[] = "\x02literal\x01\x01i\x00\t\t\t";
	int ret = var_expand_program_import_sized(nul_number,
						  sizeof(nul_number) - 1,
						  &prog, &error);
	test_assert_cmp(ret, ==, -1);
	if (ret == 0)
		var_expand_program_free(&prog);
	else
		test_assert_strcmp(error, "Unknown number");

	test_end();
}

#define BENCH_ROUNDS 200000
static void test_var_expand_bench(void)
{
	if (!do_bench)
		return;
	struct test_cases {
		const char *program;
		const char *exported;
	} test_cases[] = {
		{ "literal", NULL },
		{ "%{variable}", NULL },
		{ "%{lookup('variable')}", NULL },
		{ "%{this} is %{a} simple %{test}", NULL },
		{ "%{variable | substr(0,1) % 32}", NULL },
		{ "%{variable | substr(0,1) % 32} / %{variable | substr(1,1) % 32}", NULL },
		{ "%{variable + 4294967296}", NULL },
	};
	test_begin("var_expand(export benchmark)");

	/* prepare exports */
	for (size_t i = 0; i < N_ELEMENTS(test_cases); i++) {
		const char *error ATTR_UNUSED;
		struct var_expand_program *prog;
		if (var_expand_program_create(test_cases[i].program, &prog,
					      &error) < 0)
			i_error("%s", error);
		test_cases[i].exported = var_expand_program_export(prog);
		var_expand_program_free(&prog);
	}

	struct timespec ts0, ts1;
	int ret;
	for (size_t i = 0; i < N_ELEMENTS(test_cases); i++) {
		i_debug("%s", test_cases[i].program);
		/* do speedtest */
		ret = clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts0);
		i_assert(ret == 0);

		for (int rounds = 0; rounds < BENCH_ROUNDS; rounds++) {
			const char *error ATTR_UNUSED;
			struct var_expand_program *prog;
			if (var_expand_program_create(test_cases[i].program,
						      &prog, &error) < 0)
				i_error("%s", error);
			var_expand_program_free(&prog);
		}
		ret = clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts1);
		i_assert(ret == 0);
		unsigned long long diff = (ts1.tv_sec - ts0.tv_sec) * 1000000000 + (ts1.tv_nsec - ts0.tv_nsec);
		i_debug("var_expand_program_create: %llu ns total, %llu ns / program",
			diff, diff / BENCH_ROUNDS);

		ret = clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts0);
		i_assert(ret == 0);
		for (int rounds = 0; rounds < BENCH_ROUNDS; rounds++) {
			const char *error ATTR_UNUSED;
			struct var_expand_program *prog;
			if (var_expand_program_import(test_cases[i].exported,
						      &prog, &error) < 0)
				i_error("%s", error);
			var_expand_program_free(&prog);
		}
		ret = clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts1);
		i_assert(ret == 0);
		diff = (ts1.tv_sec - ts0.tv_sec) * 1000000000 + (ts1.tv_nsec - ts0.tv_nsec);
		i_debug("var_expand_program_import: %llu ns total, %llu ns / program",
			diff, diff / BENCH_ROUNDS);
	}
	test_end();
}

static void test_var_expand_split(void)
{
	test_begin("var_expand_split");
	pool_t pool = pool_datastack_create();
	const struct var_expand_params params = {
		.table = (const struct var_expand_table[]) {
			{ .key = "login", .value = "user" },
			{ .key = "host", .value = "localhost" },
			{ .key = "user", .value = "remote user" },
			VAR_EXPAND_TABLE_END
		},
		.providers = NULL,
	};

	const char *prog =
		"ssh -l%{login} -- %{host} doveadm dsync-server "
		"-u%{user | upper | lower}";
	ARRAY_TYPE(const_expansion_program) parts = ARRAY_INIT;
	const char *const *template;
	const char *const *ptr;
	const char *template2;
	struct var_expand_program *program;
	const char *error;

	test_assert(var_expand_program_create(prog, &program, &error) == 0);

	const char *placeholder = ";";
	t_array_init(&parts, 8);
	var_expand_program_split(pool, program, placeholder, " ", &template, &parts);

	/* expand the split program */
	unsigned int i = 0;
	string_t *result = t_str_new(32);

	for (ptr = template; *ptr != NULL; ptr++) {
		if (*ptr == placeholder) {
			const struct var_expand_program *p =
				array_idx_elem(&parts, i++);
			var_expand_program_execute_one(result, p, &params, &error);
		} else {
			str_append(result, *ptr);
		}
		if (ptr[1] != NULL)
			str_append_c(result, ':');
	}

	test_assert_strcmp("ssh:-l:user:--:localhost:doveadm:dsync-server:"
			   "-u:remote user", str_c(result));

	array_free(&parts);
	t_array_init(&parts, 8);
	var_expand_program_template(pool, program, placeholder, &template2, &parts);

	test_assert_strcmp("ssh -l; -- ; doveadm dsync-server -u;", template2);

	var_expand_program_free(&program);

	test_end();
}

static void test_var_expand_pieces_case(const char *prog,
					const char *const *expected_literals,
					unsigned int expected_parts)
{
	pool_t pool = pool_datastack_create();
	struct var_expand_program *program;
	const char *error;

	test_assert(var_expand_program_create(prog, &program, &error) == 0);

	ARRAY_TYPE(const_string) literals;
	ARRAY_TYPE(const_expansion_program) parts;
	t_array_init(&literals, 4);
	t_array_init(&parts, 4);
	var_expand_program_pieces(pool, program, &literals, &parts);

	test_assert_ucmp(array_count(&parts), ==, expected_parts);
	test_assert_ucmp(array_count(&literals), ==, expected_parts + 1);
	for (unsigned int i = 0; i < expected_parts + 1 &&
	     i < array_count(&literals); i++) {
		const char *const *lit = array_idx(&literals, i);
		test_assert_strcmp(*lit, expected_literals[i]);
	}

	var_expand_program_free(&program);
}

static void test_var_expand_pieces(void)
{
	test_begin("var_expand_split_pieces");

	test_var_expand_pieces_case(
		"ssh -l %{user} -- %{host} doveadm dsync-server -u%{user}",
		(const char *const []) {
			"ssh -l ", " -- ", " doveadm dsync-server -u", ""
		}, 3);
	test_var_expand_pieces_case("%{a}",
		(const char *const []) { "", "" }, 1);
	test_var_expand_pieces_case("lit",
		(const char *const []) { "lit" }, 0);
	/* "%%{" escapes a literal "%{" so it cannot be mistaken for the
	   start of a variable; the escaped "%{" and the following literal
	   text are merged into a single literal piece */
	test_var_expand_pieces_case("%{a}%%{b}",
		(const char *const []) { "", "%{b}" }, 1);

	test_end();
}

static void test_var_expand_timestamp(void)
{
	test_begin("var_expand(timestamp)");

	/* expands to 72000 characters */
	string_t *longfmt = t_str_new(6000);
	for (unsigned int i = 0; i < 3000; i++)
		str_append(longfmt, "%c");

	const struct var_expand_table table[] = {
		{ .key = "ts", .value = "1749379200" },
		{ .key = "tsfrac", .value = "1749379200.123456789" },
		{ .key = "tsms", .value = "1700000000.5" },
		{ .key = "epoch", .value = "0" },
		{ .key = "bigsec", .value = "10000000000" },
		{ .key = "tslong", .value = "1749379200.1234567891" },
		{ .key = "ms", .value = "1700000000500" },
		{ .key = "ns", .value = "1749379200123456789" },
		{ .key = "word", .value = "hello" },
		{ .key = "huge", .value = "99999999999999999" },
		{ .key = "neghuge", .value = "-99999999999999999" },
		{ .key = "longfmt", .value = str_c(longfmt) },
		VAR_EXPAND_TABLE_END
	};

	const struct var_expand_test tests[] = {
		/* epoch unit conversion */
		{ .in = "%{ts | epoch}", .out = "1749379200", .ret = 0 },
		{ .in = "%{ts | epoch('s')}", .out = "1749379200", .ret = 0 },
		{ .in = "%{tsfrac | epoch}", .out = "1749379200", .ret = 0 },
		{ .in = "%{tsfrac | epoch('s')}", .out = "1749379200", .ret = 0 },
		{ .in = "%{tsfrac | epoch('ms')}", .out = "1749379200123", .ret = 0 },
		{ .in = "%{tsfrac | epoch('us')}", .out = "1749379200123456", .ret = 0 },
		{ .in = "%{tsfrac | epoch('ns')}", .out = "1749379200123456789", .ret = 0 },
		/* fraction longer than ns precision is truncated */
		{ .in = "%{tslong | epoch('ns')}", .out = "1749379200123456789", .ret = 0 },
		/* fraction shorter than ns precision is zero-padded */
		{ .in = "%{tsms | epoch('ms')}", .out = "1700000000500", .ret = 0 },
		{ .in = "%{tsms | epoch('ns')}", .out = "1700000000500000000", .ret = 0 },
		/* named unit parameter */
		{ .in = "%{tsfrac | epoch(unit='ms')}", .out = "1749379200123", .ret = 0 },
		/* epoch zero */
		{ .in = "%{epoch | epoch('ns')}", .out = "0", .ret = 0 },
		/* large seconds value: 's' is fine, but scaling overflows */
		{ .in = "%{bigsec | epoch('s')}", .out = "10000000000", .ret = 0 },
		{ .in = "%{bigsec | epoch('ns')}",
		  .out = "out of range for unit 'ns'", .ret = -1 },
		/* epoch errors */
		{ .in = "%{ts | epoch('bogus')}",
		  .out = "Unsupported unit 'bogus' for 'epoch'", .ret = -1 },
		{ .in = "%{word | epoch('s')}",
		  .out = "Invalid timestamp 'hello'", .ret = -1 },
		{ .in = "%{ts2 | epoch('s')}", .out = "Unknown variable 'ts2'",
		  .ret = -1 },
		/* from_epoch: integer in a unit -> canonical sec.frac */
		{ .in = "%{ts | from_epoch}", .out = "1749379200.000000000",
		  .ret = 0 },
		{ .in = "%{ts | from_epoch('s')}", .out = "1749379200.000000000",
		  .ret = 0 },
		{ .in = "%{ms | from_epoch('ms')}", .out = "1700000000.500000000",
		  .ret = 0 },
		{ .in = "%{ns | from_epoch('ns')}", .out = "1749379200.123456789",
		  .ret = 0 },
		{ .in = "%{ms | from_epoch(unit='ms')}",
		  .out = "1700000000.500000000", .ret = 0 },
		/* from_epoch round-trips with epoch */
		{ .in = "%{ns | from_epoch('ns') | epoch('ns')}",
		  .out = "1749379200123456789", .ret = 0 },
		/* from_epoch errors */
		{ .in = "%{ms | from_epoch('bogus')}",
		  .out = "Unsupported unit 'bogus' for 'from_epoch'", .ret = -1 },
		{ .in = "%{word | from_epoch('ms')}",
		  .out = "Invalid timestamp 'hello'", .ret = -1 },
		{ .in = "%{from_epoch('ms')}",
		  .out = "from_epoch: No value to convert from epoch", .ret = -1 },
		/* date formatting, default timezone is UTC */
		{ .in = "%{ts | date('%Y-%m-%d %H:%M:%S')}",
		  .out = "2025-06-08 10:40:00", .ret = 0 },
		{ .in = "%{ts | date('%Y-%m-%d %H:%M:%S', 'utc')}",
		  .out = "2025-06-08 10:40:00", .ret = 0 },
		{ .in = "%{ts | date('%Y-%m-%d %H:%M:%S', 'gmt')}",
		  .out = "2025-06-08 10:40:00", .ret = 0 },
		{ .in = "%{ts | date(format='%H:%M', tz='utc')}",
		  .out = "10:40", .ret = 0 },
		{ .in = "%{epoch | date('%Y-%m-%d %H:%M:%S')}",
		  .out = "1970-01-01 00:00:00", .ret = 0 },
		/* fractional seconds are ignored by date */
		{ .in = "%{tsms | date('%Y-%m-%d %H:%M:%S')}",
		  .out = "2023-11-14 22:13:20", .ret = 0 },
		/* from_epoch feeds date */
		{ .in = "%{ms | from_epoch('ms') | date('%Y-%m-%d %H:%M:%S')}",
		  .out = "2023-11-14 22:13:20", .ret = 0 },
		/* empty result */
		{ .in = "%{ts | date('')}", .out = "", .ret = 0 },
		/* date errors */
		{ .in = "%{ts | date(longfmt)}",
		  .out = "date: Formatted date is too long", .ret = -1 },
		{ .in = "%{ts | date}", .out = "date: Missing date format",
		  .ret = -1 },
		{ .in = "%{ts | date('%H', 'mars')}",
		  .out = "Unsupported timezone 'mars' for 'date'", .ret = -1 },
		{ .in = "%{date('%H')}", .out = "date: No value to format as date",
		  .ret = -1 },
		{ .in = "%{huge | date('%Y')}",
		  .out = "date: Timestamp '99999999999999999' out of range",
		  .ret = -1 },
		{ .in = "%{huge | date('%Y', 'local')}",
		  .out = "date: Timestamp '99999999999999999' out of range",
		  .ret = -1 },
		{ .in = "%{neghuge | date('%Y')}",
		  .out = "date: Timestamp '-99999999999999999' out of range",
		  .ret = -1 },
		{ .in = "%{neghuge | date('%Y', 'local')}",
		  .out = "date: Timestamp '-99999999999999999' out of range",
		  .ret = -1 },
		/* chaining with other filters */
		{ .in = "%{ts | date('%Y') | upper}", .out = "2025", .ret = 0 },
		/* ISO 8601 / RFC 3339 formatting (UTC -> 'Z') */
		{ .in = "%{ts | iso8601}", .out = "2025-06-08T10:40:00Z", .ret = 0 },
		{ .in = "%{ts | iso8601('utc')}", .out = "2025-06-08T10:40:00Z",
		  .ret = 0 },
		{ .in = "%{ts | iso8601(tz='gmt')}", .out = "2025-06-08T10:40:00Z",
		  .ret = 0 },
		{ .in = "%{epoch | iso8601}", .out = "1970-01-01T00:00:00Z",
		  .ret = 0 },
		{ .in = "%{literal('-1') | iso8601}",
		  .out = "1969-12-31T23:59:59Z", .ret = 0 },
		/* fractional seconds are ignored */
		{ .in = "%{tsms | iso8601}", .out = "2023-11-14T22:13:20Z",
		  .ret = 0 },
		/* iso8601 errors */
		{ .in = "%{ts | iso8601('mars')}",
		  .out = "Unsupported timezone 'mars' for 'iso8601'", .ret = -1 },
		{ .in = "%{iso8601}",
		  .out = "iso8601: No value to format as ISO 8601", .ret = -1 },
		{ .in = "%{huge | iso8601}",
		  .out = "iso8601: Timestamp '99999999999999999' out of range",
		  .ret = -1 },
		{ .in = "%{huge | iso8601('local')}",
		  .out = "iso8601: Timestamp '99999999999999999' out of range",
		  .ret = -1 },
		{ .in = "%{neghuge | iso8601}",
		  .out = "iso8601: Timestamp '-99999999999999999' out of range",
		  .ret = -1 },
		{ .in = "%{neghuge | iso8601('local')}",
		  .out = "iso8601: Timestamp '-99999999999999999' out of range",
		  .ret = -1 },
#if TIME_T_MAX_BITS > 32
		/* the last second of the year INT_MAX */
		{ .in = "%{literal('67767976233532799') | iso8601}",
		  .out = "2147483647-12-31T23:59:59Z", .ret = 0 },
#endif
		/* the first second of the year INT_MAX + 1 */
		{ .in = "%{literal('67767976233532800') | iso8601}",
		  .out = "iso8601: Timestamp '67767976233532800' out of range",
		  .ret = -1 },
	};

	const struct var_expand_params params = {
		.table = table,
	};

	run_var_expand_tests(&params, tests, N_ELEMENTS(tests));

	/* %{time:unix} returns the current time as <seconds>.<nanoseconds>;
	   only the format can be checked deterministically. */
	string_t *dest = t_str_new(64);
	const char *error;
	test_assert(var_expand(dest, "%{time:unix}", &params, &error) == 0);

	const char *str = str_c(dest);
	const char *dot = strchr(str, '.');
	test_assert(dot != NULL);
	if (dot != NULL) {
		/* 9-digit nanosecond part */
		test_assert(strlen(dot + 1) == 9);
		intmax_t sec;
		test_assert(str_to_intmax(t_strdup_until(str, dot), &sec) == 0);
		/* sanity: after 2020-01-01 */
		test_assert(sec > 1577836800);
	}

	/* %{time:unix} must round-trip through the epoch filter */
	str_truncate(dest, 0);
	test_assert(var_expand(dest, "%{time:unix | epoch('ms')}", &params,
			       &error) == 0);
	intmax_t msec;
	test_assert(str_to_intmax(str_c(dest), &msec) == 0);

	str_free(&dest);

	test_end();
}

static void test_var_expand_calculate_to_string(void)
{
	static const struct {
		const char *prog;
		const char *str;
	} tests[] = {
		{ "%{a + 1}", "%{a + 1}" },
		{ "%{a - -1}", "%{a - -1}" },
		{ "%{a * -9223372036854775808}", "%{a * -9223372036854775808}" },
		{ "%{a + b}", "%{a + b}" },
		{ "%{a % env:b | upper}", "%{a % env:b | upper}" },
		{ "%{a | upper / 2 | hex(4)}", "%{a | upper / 2 | hex(4)}" },
		{ "%{a | calculate(0, 1)}", "%{a + 1}" },
		{ "%{a | calculate(4, b)}", "%{a % b}" },
		/* only one infix calculation is allowed after a function */
		{ "%{a + 1 | calculate(1, 2)}", "%{a + 1 | calculate(1, 2)}" },
		{ "%{a + 1 | calculate(1, 2) * 3}", "%{a + 1 | calculate(1, 2) * 3}" },
		{ "%{a | calculate(9, 1) * 3}", "%{a | calculate(9, 1) * 3}" },
		/* there must be something before the infix operator */
		{ "%{calculate(0, 1)}", "%{calculate(0, 1)}" },
		{ "%{calculate(0, 1) + 2}", "%{calculate(0, 1) + 2}" },
		{ "%{calculate(0, 1) | upper}", "%{calculate(0, 1) | upper}" },
		{ "%{calculate}", "%{calculate}" },
		/* invalid parameters */
		{ "%{a | calculate}", "%{a | calculate}" },
		{ "%{a | calculate | upper}", "%{a | calculate | upper}" },
		{ "%{a | calculate(0)}", "%{a | calculate(0)}" },
		{ "%{a | calculate(5, 1)}", "%{a | calculate(5, 1)}" },
		{ "%{a | calculate(-1, 1)}", "%{a | calculate(-1, 1)}" },
		{ "%{a | calculate(4294967296, 1)}", "%{a | calculate(4294967296, 1)}" },
		{ "%{a | calculate(b, 1)}", "%{a | calculate(b, 1)}" },
		{ "%{a | calculate('0', 1)}", "%{a | calculate('0', 1)}" },
		{ "%{a | calculate(0, '1')}", "%{a | calculate(0, '1')}" },
		{ "%{a | calculate(0, 1, 2)}", "%{a | calculate(0, 1, 2)}" },
		{ "%{a | calculate(0, x=1)}", "%{a | calculate(0, x=1)}" },
		{ "%{a | calculate(x=0, y=1)}", "%{a | calculate(x=0, y=1)}" },
	};

	test_begin("var_expand(calculate to string)");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		struct var_expand_program *prog, *prog2;
		const char *error;

		if (var_expand_program_create(tests[i].prog, &prog, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
			continue;
		}
		const char *str = var_expand_program_to_string(prog);
		test_assert_strcmp_idx(str, tests[i].str, i);

		/* the string has to give an identical program */
		if (var_expand_program_create(str, &prog2, &error) < 0)
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
		else {
			test_assert_strcmp_idx(var_expand_program_export(prog2),
					       var_expand_program_export(prog), i);
			test_assert_strcmp_idx(var_expand_program_to_string(prog2),
					       str, i);
			var_expand_program_free(&prog2);
		}
		var_expand_program_free(&prog);
	}
	test_end();
}

static void test_var_expand_to_string(void)
{
	const char *const test_cases[] = {
		"%{hello}",
		"%{literal('hello')}'",
		"%{literal('\\'hello\\'')}",
		"simple",
		"simple %{test} case",
		"%{complex | upper | lower | truncate(5)}",
		"%{test | func(a=1, b='2', c=t)}",
		"%{hello | sha256 % 4}",
		"%{hello % 4}",
	};
	for (size_t i = 0; i < N_ELEMENTS(test_cases); i++)
		test_assert_program_equal_idx(test_cases[i], i);

	const char *template_2 = "%{only} %{first} %{program}";
	struct var_expand_program *program;
	const char *error;
	test_assert_program_equal_idx(template_2, 0);

	if (var_expand_program_create(template_2, &program, &error) < 0) {
		test_assert_failed(error, __FILE__, __LINE__);
		return;
	}

	const char *first = var_expand_program_to_string_one(program);
	test_assert_strcmp(first, "%{only}");

	var_expand_program_free(&program);
}

int main(int argc, char *const argv[])
{
	void (*const tests[])(void) = {
		test_var_expand_merge_tables,
		test_var_expand_builtin_filters,
		test_var_expand_unbase64,
		test_var_expand_math,
		test_var_expand_number_nul,
		test_var_expand_if,
		test_var_expand_switch,
		test_var_expand_providers,
		test_var_expand_provider_arr,
		test_var_expand_tables_arr,
		test_var_expand_escape,
		test_var_expand_value_func,
		test_var_expand_value_func_arr,
		test_var_expand_copy_func,
		test_var_expand_clone_params_null,
		test_var_expand_variables,
		test_var_expand_has_filter,
		test_var_expand_parameter_sorted,
		test_var_expand_perc,
		test_var_expand_set_copy,
		test_var_expand_generate,
		test_var_expand_timestamp,
		test_var_expand_export_import,
		test_var_expand_split,
		test_var_expand_pieces,
		test_var_expand_to_string,
		test_var_expand_calculate_to_string,
		test_var_expand_bench,
		NULL
	};

	int opt;
	while ((opt = getopt(argc, argv, "b")) != -1) {
		if (opt == 'b')
			do_bench = TRUE;
		else
			i_fatal("Usage: %s [-b]", argv[0]);
	}

	return test_run(tests);
}
