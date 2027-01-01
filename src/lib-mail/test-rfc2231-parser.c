/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "rfc822-parser.h"
#include "rfc2231-parser.h"
#include "test-common.h"

static void run_test(const char *title,
		     const unsigned char *input, size_t size,
		     const char *output[])
{
	struct rfc822_parser_context parser;
	const char *const *result;
	unsigned int i;

	test_begin(title);
	rfc822_parser_init(&parser, input, size, NULL);
	test_assert(rfc2231_parse(&parser, &result) == 0);
	for (i = 0; output[i] != NULL && result[i] != NULL; i++)
		test_assert_strcmp_idx(output[i], result[i], i);
	rfc822_parser_deinit(&parser);
	test_assert(output[i] == NULL && result[i] == NULL);
	test_end();
}

static void test_rfc2231_parser_rfc_tests_1(void)
{
	const unsigned char input[] =
		"; title*=us-ascii'en-us'This%20is%20%2A%2A%2Afun%2A%2A%2A";
	const char *output[] = {
		"title",
		"This is ***fun***",
		NULL
	};
	run_test("rfc2231 RFC document tests 1", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_rfc_tests_2(void)
{
	const unsigned char input[] =
		"; title*0*=us-ascii'en'This%20is%20even%20more%20"
		"; title*1*=%2A%2A%2Afun%2A%2A%2A%20"
		"; title*2=\"isn't it!\"";
	const char *output[] = {
		"title",
		"This is even more ***fun*** isn't it!",
		NULL
	};
	run_test("rfc2231 RFC document tests 2", input, sizeof(input)-1, output);
}

static void test_rfc2231_spaces(void)
{
	const unsigned char input[] =
		"; title*=us-ascii'en-us'%20%20%20";
	const char *output[] = {
		"title",
		"   ",
		NULL
	};
	run_test("rfc2231 RFC document tests 1", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser(void)
{
	const unsigned char input[] =
		"; key4*=us-ascii''foo"
		"; key*2=ba%"
		"; key2*0*=us-ascii''a"
		"; key3*0*=us-ascii'en'xyz"
		"; key*0=\"f\0oo\""
		"; key2*1*=b%25"
		"; key3*1=plop%"
		"; key*1=baz";
	const char *output[] = {
		"key4",
		"foo",
		"key",
		"f\xEF\xBF\xBDoobazba%",
		"key2",
		"ab%",
		"key3",
		"xyzplop%",
		NULL
	};
	run_test("rfc2231 parser", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_redundant_keys(void)
{
	const unsigned char input[] =
		"; key3=foobar"
		"; key3*=us-ascii''foo";
	const char *output[] = {
		"key3",
		"foobar",
		NULL
	};
	run_test("rfc2231 parser redundant keys", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_redundant_single_and_multisegment_keys(void)
{
	const unsigned char input[] =
		"; key2*0*=us-ascii''foo"
		"; key2*1*=baz"
		"; key2=foobar";
	const char *output[] = {
		"key2",
		"foobar",
		NULL
	};
	run_test(
		"rfc2231 parser redundant single and multisegment keys",
		input, sizeof(input) - 1, output);
}

static void test_rfc2231_parser_redundant_extended_and_multisegment_keys(void)
{
	const unsigned char input[] =
		"; key1*0*=us-ascii''foo"
		"; key1*1*=baz"
		"; key1*=foobar";
	const char *output[] = {
		"key1",
		"foobar",
		NULL
	};
	run_test(
		"rfc2231 parser redundant extended and multisegment keys",
		input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_redundant_multisegment_keys(void)
{
	const unsigned char input[] =
		"; key1*0*=us-ascii''foo"
		"; key1*1*=baz1"
		"; key1*0*=foobar"
		"; key1*1*=baz2"
		"; key1*=foobaz3";
	const char *output[] = {
		"key1",
		"foobaz3",
		"key1*0",
		"foo",
		"key1*1",
		"baz1",
		NULL
	};
	run_test("rfc2231 parser redundant multisegment keys",
		 input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_invalid_sequence(void)
{
	const unsigned char input[] =
		"; key1*0*=us-ascii''foo"
		"; key1*2*=baz";
	const char *output[] = {
		"key1*0",
		"foo",
		"key1*2",
		"baz",
		NULL
	};
	run_test("rfc2231 parser invalid sequence", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_out_of_range_index(void)
{
	const unsigned char input[] =
		"; key1*4294967296=foo"
		"; key1=bar"
		"; key2*99999999999999999999=foo"
		"; key2=bar";
	const char *output[] = {
		"key1*4294967296",
		"foo",
		"key1",
		"bar",
		"key2*99999999999999999999",
		"foo",
		"key2",
		"bar",
		NULL
	};
	run_test("rfc2231 parser out of range index",
		 input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_encodings(void)
{
	const unsigned char input[] =
		"; key1*=iso-8859-1''foo%E5%E4"
		"; key2*=us-ascii''foo%E5%E4"
		"; key3*=us-ascii''foo%00"
		"; key4*=us-ascii''foo%ff%ff"
		"; key5*=''foo%C3%A5%C3%A4"
		"; key6*=us-ascii''foo%C3%A5%C3%A4"
		"; key7*=us-ascii''foo%80";
	const char *output[] = {
		"key1",
		"fooåä",
		"key2",
		"foo%E5%E4",
		"key3",
		"foo\0",
		"key4",
		"foo%ff%ff",
		"key5",
		"foo%C3%A5%C3%A4",
		"key6",
		"fooåä",
		"key7",
		"foo%80",
		NULL
	};
	run_test("rfc2231 parser invalid encoding", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_utf8_encoding(void)
{
	const unsigned char input[] =
		"; key1*=utf-8''foo%E5%E4"
		"; key2*=utf-8''foo%00"
		"; key3*=utf-8''foo%ff%ff"
		"; key4*=utf-8''foo%C3%A5%C3%A4"
		"; key5*=utf-8''foo%80";
	const char *output[] = {
		"key1",
		"foo%E5%E4",
		"key2",
		"foo\0",
		"key3",
		"foo%ff%ff",
		"key4",
		"fooåä",
		"key5",
		"foo%80",
		NULL
	};
	run_test("rfc2231 parser invalid encoding", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_multi_encodings(void)
{
	const unsigned char input[] =
		"; key1*0*=iso-8859-1''foo%E5%E4-"
		"; key1*1*=utf-8''foo%E5%E4"
		"; key2*0*=utf-8''foo%C3%A5%C3%A4-"
		"; key2*1*=iso-8859-1''foo%E5%E4";
	const char *output[] = {
		"key1",
		"fooåä-utf-8''fooåä",
		"key2",
		"fooåä-iso-8859-1''foo%E5%E4",
		NULL
	};
	run_test("rfc2231 parser invalid encoding", input, sizeof(input)-1, output);
}

static void test_rfc2231_parser_limits(void)
{
	string_t *input = t_str_new(1024);

	test_begin("rfc2231 parser limits");
	str_append(input, "; ");
	for (unsigned int i = 0; i < 1100; i++)
		str_printfa(input, "a%u=b%u; ", i, i);
	struct rfc822_parser_context parser;
	const char *const *result;
	rfc822_parser_init(&parser, str_data(input), str_len(input), NULL);
	test_assert(rfc2231_parse(&parser, &result) == 0);

	unsigned int count = str_array_length(result);
	test_assert(count == RFC2231_MAX_PARAMS * 2);
	for (unsigned int i = 0; i < count; i += 2) {
		str_truncate(input, 0);
		str_printfa(input, "a%u", i / 2);
		test_assert_strcmp_idx(result[i], str_c(input), i);

		str_truncate(input, 0);
		str_printfa(input, "b%u", i / 2);
		test_assert_strcmp_idx(result[i + 1], str_c(input), i);
	}
	rfc822_parser_deinit(&parser);
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_rfc2231_parser_rfc_tests_1,
		test_rfc2231_parser_rfc_tests_2,
		test_rfc2231_spaces,
		test_rfc2231_parser,
		test_rfc2231_parser_redundant_keys,
		test_rfc2231_parser_redundant_single_and_multisegment_keys,
		test_rfc2231_parser_redundant_extended_and_multisegment_keys,
		test_rfc2231_parser_redundant_multisegment_keys,
		test_rfc2231_parser_invalid_sequence,
		test_rfc2231_parser_out_of_range_index,
		test_rfc2231_parser_encodings,
		test_rfc2231_parser_utf8_encoding,
		test_rfc2231_parser_multi_encodings,
		test_rfc2231_parser_limits,
		NULL
	};
	return test_run(test_functions);
}
