/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "test-lib.h"
#include "str.h"
#include "buffer.h"
#include "unichar.h"
#include "unicode-transform.h"

#define TEST_DATA(str) { str, sizeof(str) - 1 }

struct test_data {
	const char *data;
	size_t size;
};

static void test_unichar_uni_ucs4_to_utf8(void)
{
	static const struct {
		unichar_t input[4];
		size_t len;
		struct test_data output;
	} tests[] = {
		{ { 'a', 0xe4, 0x20ac, 0x1f600 }, 4,
		  TEST_DATA("a\xc3\xa4\xe2\x82\xac\xf0\x9f\x98\x80") },
		/* only len characters are read */
		{ { 'a', 'b', 'c' }, 2, TEST_DATA("ab") },
		{ { 'a' }, 0, TEST_DATA("") },
		{ { 0, 'a', 0xe4 }, 3, TEST_DATA("\0a\xc3\xa4") },
		{ { 'a', 0, 0xe4 }, 3, TEST_DATA("a\0\xc3\xa4") },
		{ { 'a', 0xe4, 0 }, 3, TEST_DATA("a\xc3\xa4\0") },
		{ { 'a', 0, 0, 'b' }, 4, TEST_DATA("a\0\0b") },
		{ { 0 }, 1, TEST_DATA("\0") },
	};
	buffer_t *output = t_buffer_create(64);

	test_begin("uni_ucs4_to_utf8()");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		buffer_set_used_size(output, 0);
		uni_ucs4_to_utf8(tests[i].input, tests[i].len, output);
		test_assert_memcmp_idx(output->data, output->used,
				       tests[i].output.data,
				       tests[i].output.size, i);
	}
	test_end();
}

static void test_unichar_uni_utf8_strlen(void)
{
	static const char input[] = "\xC3\xA4\xC3\xA4\0a";

	test_begin("uni_utf8_strlen()");
	test_assert(uni_utf8_strlen(input) == 2);
	test_end();

	test_begin("uni_utf8_strlen_n()");
	test_assert(uni_utf8_strlen_n(input, 1) == 0);
	test_assert(uni_utf8_strlen_n(input, 2) == 1);
	test_assert(uni_utf8_strlen_n(input, 3) == 1);
	test_assert(uni_utf8_strlen_n(input, 4) == 2);
	test_end();
}

static void test_unichar_uni_utf8_partial_strlen_n(void)
{
	static const char input[] = "\xC3\xA4\xC3\xA4\0a";
	size_t pos;

	test_begin("uni_utf8_partial_strlen_n()");
	test_assert(uni_utf8_partial_strlen_n(input, 1, &pos) == 0 && pos == 0);
	test_assert(uni_utf8_partial_strlen_n(input, 2, &pos) == 1 && pos == 2);
	test_assert(uni_utf8_partial_strlen_n(input, 3, &pos) == 1 && pos == 2);
	test_assert(uni_utf8_partial_strlen_n(input, 4, &pos) == 2 && pos == 4);
	test_assert(uni_utf8_partial_strlen_n(input, 5, &pos) == 3 && pos == 5);
	test_assert(uni_utf8_partial_strlen_n(input, 6, &pos) == 4 && pos == 6);
	test_end();
}

static void test_unichar_uni_utf8_partial_strlen_n_invalid(void)
{
	static const struct {
		const char *input;
		size_t size;
		unsigned int len;
		size_t pos;
	} tests[] = {
		/* invalid lead octet, then a partial valid character */
		{ "\xee\xe6\x9a", 3, 1, 1 },
		{ "a\xee\xe6\x9a", 4, 2, 2 },
		/* invalid lead octet, then a complete valid character */
		{ "\xee\xc3\xa4", 3, 2, 3 },
		/* a partial character is still partial */
		{ "\xe6\x9a", 2, 0, 0 },
		{ "\xe0\xa0", 2, 0, 0 },
		{ "\xf0\x90\x80", 3, 0, 0 },
		/* a truncated sequence that can never become valid is not */
		{ "\xe0\x80", 2, 1, 2 },
		{ "a\xf4\x90", 3, 2, 3 },
		{ "\xf5\x80\x80", 3, 1, 3 },
		{ "\xf8\x80", 2, 1, 2 },
		/* same as when complete */
		{ "\xe0\x80\x80", 3, 1, 3 },
	};
	size_t pos;

	test_begin("uni_utf8_partial_strlen_n() invalid input");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		unsigned int len = uni_utf8_partial_strlen_n(tests[i].input,
							     tests[i].size,
							     &pos);

		test_assert_ucmp_idx(len, ==, tests[i].len, i);
		test_assert_ucmp_idx(pos, ==, tests[i].pos, i);
	}
	test_end();
}

static void test_unichar_valid_unicode(void)
{
	struct {
		const char *input;
		bool valid;
		unichar_t expected;
	} test_cases[] = {
		{ "a", TRUE, 'a' },
		{ "\xc3\xb1", TRUE, 0x00F1 }, /* U+00F1 */
		{ "\xc3\x28", FALSE, 0x0 }, /* has invalid 2nd octet */
		{ "\xa0\xa1", FALSE, 0x0 }, /* invalid sequence identifier */
		{ "\xed\xb2\x80", FALSE, 0x0 }, /* UTF-8B */
		{ "\xed\xa0\x80", FALSE, 0x0 }, /* surrogate halves, U+D800 .. */
		{ "\xed\xa0\x80", FALSE, 0x0 },
		{ "\xed\xa1\x80", FALSE, 0x0 },
		{ "\xed\xa2\x80", FALSE, 0x0 },
		{ "\xed\xa3\x80", FALSE, 0x0 },
		{ "\xed\xa4\x80", FALSE, 0x0 },
		{ "\xed\xa5\x80", FALSE, 0x0 },
		{ "\xed\xa6\x80", FALSE, 0x0 },
		{ "\xed\xa7\x80", FALSE, 0x0 },
		{ "\xed\xa8\x80", FALSE, 0x0 },
		{ "\xed\xa9\x80", FALSE, 0x0 },
		{ "\xed\xaa\x80", FALSE, 0x0 },
		{ "\xed\xab\x80", FALSE, 0x0 },
		{ "\xed\xac\x80", FALSE, 0x0 },
		{ "\xed\xad\x80", FALSE, 0x0 },
		{ "\xed\xaf\x80", FALSE, 0x0 },
		{ "\xed\xb0\x80", FALSE, 0x0 },
		{ "\xed\xb1\x80", FALSE, 0x0 },
		{ "\xed\xb2\x80", FALSE, 0x0 },
		{ "\xed\xb3\x80", FALSE, 0x0 },
		{ "\xed\xb4\x80", FALSE, 0x0 },
		{ "\xed\xb5\x80", FALSE, 0x0 },
		{ "\xed\xb6\x80", FALSE, 0x0 },
		{ "\xed\xb7\x80", FALSE, 0x0 },
		{ "\xed\xb8\x80", FALSE, 0x0 },
		{ "\xed\xb9\x80", FALSE, 0x0 },
		{ "\xed\xba\x80", FALSE, 0x0 },
		{ "\xed\xbb\x80", FALSE, 0x0 },
		{ "\xed\xbc\x80", FALSE, 0x0 },
		{ "\xed\xbd\x80", FALSE, 0x0 },
		{ "\xed\xbf\x80", FALSE, 0x0 }, /* .. U+DFFF */
		{ "\xe2\x82\xa1", TRUE, 0x20A1 },  /* U+20A1 */
		{ "\xe2\x28\xa1", FALSE, 0x0 }, /* invalid 2nd octet */
		{ "\xe2\x82\x28", FALSE, 0x0 }, /* invalid 3rd octet */
		{ "\xf0\x90\x8c\xbc", TRUE, 0x1033C },  /* U+1033C */
		{ "\xf0\x28\x8c\xbc", FALSE, 0x0 }, /*invalid 2nd octet*/
		{ "\xf0\x90\x28\xbc", FALSE, 0x0 }, /* invalid 3rd octet */
		{ "\xf0\x28\x8c\x28", FALSE, 0x0 }, /* invalid 4th octet */
		{ "\xf4\x80\x80\x80", TRUE, 0x100000 }, /* U+100000, supplementary plane start */
		{ "\xf4\x8f\xbf\xbf", TRUE, 0x10FFFF }, /* U+10FFFF, maximum value */
		{ "\xf8\xa1\xa1\xa1\xa1", FALSE, 0x0 }, /* invalid unicode */
		{ "\xfc\xa1\xa1\xa1\xa1\xa1", FALSE, 0x0 }, /* invalid unicode */
	};

	test_begin("unichar valid unicode");

	for(size_t i = 0; i < N_ELEMENTS(test_cases); i++) {
		unichar_t chr;
		if (test_cases[i].valid) {
			test_assert_idx(uni_utf8_get_char(test_cases[i].input, &chr) > 0, i);
			test_assert_idx(test_cases[i].expected == chr, i);
		} else {
			test_assert_idx(uni_utf8_get_char(test_cases[i].input, &chr) < 1, i);
		}
	}

	test_end();
}

static void test_unichar_invalid_lead_octet(void)
{
	unichar_t chr;

	test_begin("unichar invalid lead octet");

	/* 0xc0 and 0xc1 would be overlong, 0xf5..0xf7 would be above
	   U+10FFFF and RFC 3629 dropped 0xf8..0xfd. None of them can begin
	   a valid character, so however many of the following octets are
	   available, this is invalid input and not an incomplete trailing
	   character. */
	for (unsigned int lead = 0xc0; lead <= 0xfd; lead++) {
		const unsigned char input[] = {
			(unsigned char)lead,
			0xa1, 0xa1, 0xa1, 0xa1, 0xa1
		};
		const char cstr[] = { (char)lead, '\0' };

		if (lead >= 0xc2 && lead <= 0xf4)
			continue;
		for (size_t size = 1; size <= sizeof(input); size++) {
			test_assert_idx(uni_utf8_get_char_n(input, size,
							    &chr) < 0, lead);
		}
		test_assert_idx(uni_utf8_get_char_buf(input, 1, &chr) < 0, lead);
		test_assert_idx(uni_utf8_get_char(cstr, &chr) < 0, lead);
	}

	/* 0xc2..0xf4 do begin a valid character, so a truncated one of those
	   must still be reported as incomplete rather than invalid. */
	for (unsigned int lead = 0xc2; lead <= 0xf4; lead++) {
		const char cstr[] = { (char)lead, '\0' };

		test_assert_idx(uni_utf8_get_char(cstr, &chr) == 0, lead);
	}
	test_assert(uni_utf8_get_char_n("\xf0\x9f\x98\x80", 3, &chr) == 0);
	test_assert(uni_utf8_get_char_n("\xf0\x9f\x98\x80", 4, &chr) == 4 &&
		    chr == 0x1F600);

	test_end();
}

static void test_unichar_invalid_second_octet(void)
{
	static const struct {
		unsigned char lead, lo, hi;
	} tests[] = {
		{ 0xe0, 0xa0, 0xbf }, /* below this would be overlong */
		{ 0xed, 0x80, 0x9f }, /* above this would be a surrogate */
		{ 0xf0, 0x90, 0xbf }, /* below this would be overlong */
		{ 0xf4, 0x80, 0x8f }, /* above this would be above U+10FFFF */
	};
	unichar_t chr;

	test_begin("unichar invalid second octet");

	/* A second octet outside the range its lead octet accepts makes the
	   sequence invalid, not incomplete, whatever follows. */
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		const unsigned int len = uni_utf8_char_bytes(tests[i].lead);

		for (unsigned int second = 0x80; second <= 0xbf; second++) {
			const unsigned char input[] = {
				tests[i].lead, (unsigned char)second, 0x80, 0x80
			};
			const bool in_range = second >= tests[i].lo &&
				second <= tests[i].hi;

			for (size_t size = 2; size <= sizeof(input); size++) {
				const int ret = uni_utf8_get_char_n(input, size,
								    &chr);

				if (!in_range) {
					test_assert_idx(ret < 0, second);
				} else if (size < len) {
					test_assert_idx(ret == 0, second);
				} else {
					test_assert_idx(ret == (int)len,
							second);
				}
			}
		}

		/* without the second octet the sequence is only incomplete */
		const unsigned char lead_only[] = { tests[i].lead };
		test_assert_idx(uni_utf8_get_char_n(lead_only, 1,
						    &chr) == 0, i);
	}

	test_end();
}

static void test_unichar_surrogates(void)
{
	unichar_t orig, high, low;
	test_begin("unichar surrogates");

	orig = 0x10437;
	uni_split_surrogate(orig, &high, &low);
	test_assert(high == 0xD801);
	test_assert(low == 0xDC37);
	test_assert(uni_join_surrogate(high, low) == orig);

	test_end();
}

static void test_unichar_collation(void)
{
	const char *in[] = {
		/* Plain ASCII letters will be upper-cased */
		"Plain!",
		/* U+00FC " " U+00B3 */
		"\xc3\xbc \xc2\xb3",
		/* U+01C4 "enan" */
		"\xC7\x84\x65\x6E\x61\x6E",
		/* Bad characters will be substituted with replacement character */
		"Bad \xFF Characters",
		/* "c" U+00F4 "t" U+00E9 */
		"c\xC3\xB4t\xC3\xA9",
	};
	const char *exp[] = {
		/* Plain ASCII letters are upper-cased */
		"PLAIN!",
		/* "U" U+0308 " 3" */
		"U\xcc\x88 3",
		/* "Dz" U+030C "ENAN" */
		"\x44\x7A\xCC\x8C\x45\x4E\x41\x4E",
		/* Bad characters are substituted with replacement character */
		"BAD \xEF\xBF\xBD CHARACTERS",
		/* "CO" U+0302 "TE" U+0301 */
		"CO\xCC\x82TE\xCC\x81",
	};

	unsigned int n_in = N_ELEMENTS(in), n_exp = N_ELEMENTS(exp), i;
	buffer_t *collate_out;

	i_assert(n_in == n_exp);

	test_begin("unichar collation");

	collate_out = buffer_create_dynamic(default_pool, 32);

	for (i = 0; i < n_in; i++) {
		buffer_set_used_size(collate_out, 0);
		uni_utf8_to_decomposed_titlecase(in[i], strlen(in[i]),
						 collate_out);
		test_assert_strcmp_idx(str_c(collate_out), exp[i], i);
	}

	buffer_free(&collate_out);
	test_end();
}

static void test_unichar_collation_nul(void)
{
	static const struct {
		struct test_data input, output;
	} tests[] = {
		{ TEST_DATA("\0abc"), TEST_DATA("\0ABC") },
		{ TEST_DATA("a\0b\0cd"), TEST_DATA("A\0B\0CD") },
		{ TEST_DATA("abc\0"), TEST_DATA("ABC\0") },
		{ TEST_DATA("a\0\0b"), TEST_DATA("A\0\0B") },
		{ TEST_DATA("\0"), TEST_DATA("\0") },
		/* U+00E4 NUL U+00F6 */
		{ TEST_DATA("\xc3\xa4\0\xc3\xb6"),
		  TEST_DATA("A\xcc\x88\0O\xcc\x88") },
		/* "a" NUL U+0301 "b" */
		{ TEST_DATA("a\0\xcc\x81" "b"),
		  TEST_DATA("A\0\xcc\x81" "B") },
	};
	buffer_t *output = t_buffer_create(64);

	test_begin("unichar collation with NULs");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		buffer_set_used_size(output, 0);
		test_assert_cmp_idx(uni_utf8_to_decomposed_titlecase(
			tests[i].input.data, tests[i].input.size, output),
			==, 0, i);
		test_assert_memcmp_idx(output->data, output->used,
				       tests[i].output.data,
				       tests[i].output.size, i);
	}
	test_end();
}

static void test_unichar_grapheme_clusters(void)
{
	const char *in[] = {
		/* Simple ASCII */
		"frop",
		/* U+1019 U+1039 U+1018 U+102C U+1037 */
		"\xE1\x80\x99\xE1\x80\xB9\xE1\x80\x98\xE1\x80\xAC\xE1\x80\xB7"
	};
	/* Use TAB to mark grapheme boundaries */
	const char *tb[] = {
		/* Simple ASCII: break points after every byte */
		"f\tr\to\tp\t",
		/* U+1019 U+1039 U+1018 U+102C U+1037 */
		"\xE1\x80\x99\xE1\x80\xB9\xE1\x80\x98\t\xE1\x80\xAC\xE1\x80\xB7\t",
	};
	unsigned int n_in = N_ELEMENTS(in), n_tb = N_ELEMENTS(tb), i;

	i_assert(n_in == n_tb);

	test_begin("unichar grapheme clusters");

	string_t *tb_buf = t_str_new(256);
	for (i = 0; i < n_in; i++) {
		struct uni_gc_scanner gcsc;

		str_truncate(tb_buf, 0);
		uni_gc_scanner_init(&gcsc, in[i], strlen(in[i]));

		while (!uni_gc_scan_at_end(&gcsc)) {
			const unsigned char *gc;
			size_t gc_size;

			gc = uni_gc_scan_get(&gcsc, &gc_size);
			if (gc_size == 0)
				break;

			str_append_data(tb_buf, gc, gc_size);
			str_append_c(tb_buf, '\t');
			uni_gc_scan_shift(&gcsc);
		}

		test_assert_strcmp_idx(str_c(tb_buf), tb[i], i);
	}
	test_end();
}

struct test_refusing_transform {
	struct unicode_transform transform;
	unsigned int calls;
};

static ssize_t
test_refusing_transform_input(struct unicode_transform *trans,
			      const struct unicode_transform_buffer *buf,
			      const char **error_r)
{
	struct test_refusing_transform *rt =
		container_of(trans, struct test_refusing_transform, transform);

	/* Refuse the input twice, so unicode_transform_input() returns 0
	   even after flushing. */
	if (++rt->calls % 3 != 0)
		return 0;
	return uniform_transform_forward(trans, buf->cp, buf->cp_data, 1,
					 error_r);
}

static const struct unicode_transform_def test_refusing_transform_def = {
	.input = test_refusing_transform_input,
};

static void test_unichar_run_transform(void)
{
	static const struct {
		const char *input, *output;
		int ret;
	} tests[] = {
		{ "abc", "abc", 0 },
		{ "a\xc3\xa4o", "a\xc3\xa4o", 0 },
		{ "a\xff\xff\xff" "b", "a" UNICODE_REPLACEMENT_CHAR_UTF8 "b", -1 },
		{ "\xff" "a\xfe\xc3", UNICODE_REPLACEMENT_CHAR_UTF8 "a"
		  UNICODE_REPLACEMENT_CHAR_UTF8, -1 },
	};
	struct test_refusing_transform rt;
	buffer_t *output = t_buffer_create(64);
	const char *error;
	unsigned int i;
	int ret;

	test_begin("uni_utf8_run_transform()");
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		i_zero(&rt);
		unicode_transform_init(&rt.transform,
				       &test_refusing_transform_def);
		buffer_set_used_size(output, 0);
		ret = uni_utf8_run_transform(tests[i].input,
					     strlen(tests[i].input),
					     &rt.transform, output, &error);
		test_assert_idx(ret == tests[i].ret, i);
		test_assert_strcmp_idx(str_c(output), tests[i].output, i);
	}
	test_end();
}

static void test_unichar_buffer_sink_nul(void)
{
	static const uint32_t input[] = { 'a', 0, 0x0301, 0, 0, 'b', 0 };
	static const char expected[] = "a\0\xcc\x81\0\0b\0";
	struct unicode_buffer_sink sink;
	buffer_t *output = t_buffer_create(64);
	const char *error;

	test_begin("unicode buffer sink with NULs");
	unicode_buffer_sink_init(&sink, output);
	test_assert_cmp(unicode_transform_input(&sink.transform, input,
						N_ELEMENTS(input), &error),
			==, (ssize_t)N_ELEMENTS(input));
	test_assert_memcmp(output->data, output->used,
			   expected, sizeof(expected) - 1);
	test_end();
}

static void test_unichar_write_nul(void)
{
	enum { DECOMPOSED, COMPOSED, UPPER, LOWER, OUTPUT_COUNT };
	static const struct {
		const char *name;
		normalizer_func_t *func;
		unsigned int output_idx;
	} writers[] = {
		{ "uni_utf8_write_nfd", uni_utf8_write_nfd, DECOMPOSED },
		{ "uni_utf8_write_nfkd", uni_utf8_write_nfkd, DECOMPOSED },
		{ "uni_utf8_write_nfc", uni_utf8_write_nfc, COMPOSED },
		{ "uni_utf8_write_nfkc", uni_utf8_write_nfkc, COMPOSED },
		{ "uni_utf8_write_uppercase", uni_utf8_write_uppercase, UPPER },
		{ "uni_utf8_write_lowercase", uni_utf8_write_lowercase, LOWER },
		{ "uni_utf8_write_casefold", uni_utf8_write_casefold, LOWER },
	};
	static const struct {
		struct test_data input;
		struct test_data outputs[OUTPUT_COUNT];
	} tests[] = {
		{ TEST_DATA("\0aBc"),
		  { TEST_DATA("\0aBc"), TEST_DATA("\0aBc"),
		    TEST_DATA("\0ABC"), TEST_DATA("\0abc") } },
		{ TEST_DATA("a\0B\0cD"),
		  { TEST_DATA("a\0B\0cD"), TEST_DATA("a\0B\0cD"),
		    TEST_DATA("A\0B\0CD"), TEST_DATA("a\0b\0cd") } },
		{ TEST_DATA("aBc\0"),
		  { TEST_DATA("aBc\0"), TEST_DATA("aBc\0"),
		    TEST_DATA("ABC\0"), TEST_DATA("abc\0") } },
		{ TEST_DATA("a\0\0B"),
		  { TEST_DATA("a\0\0B"), TEST_DATA("a\0\0B"),
		    TEST_DATA("A\0\0B"), TEST_DATA("a\0\0b") } },
		{ TEST_DATA("\0"),
		  { TEST_DATA("\0"), TEST_DATA("\0"),
		    TEST_DATA("\0"), TEST_DATA("\0") } },
		/* U+00C4 NUL U+00E4 */
		{ TEST_DATA("\xc3\x84\0\xc3\xa4"),
		  { TEST_DATA("A\xcc\x88\0a\xcc\x88"),
		    TEST_DATA("\xc3\x84\0\xc3\xa4"),
		    TEST_DATA("\xc3\x84\0\xc3\x84"),
		    TEST_DATA("\xc3\xa4\0\xc3\xa4") } },
		/* "A" U+0308 NUL "a" U+0308 */
		{ TEST_DATA("A\xcc\x88\0a\xcc\x88"),
		  { TEST_DATA("A\xcc\x88\0a\xcc\x88"),
		    TEST_DATA("\xc3\x84\0\xc3\xa4"),
		    TEST_DATA("A\xcc\x88\0A\xcc\x88"),
		    TEST_DATA("a\xcc\x88\0a\xcc\x88") } },
		/* "a" NUL U+0301 "b": must not compose across the NUL */
		{ TEST_DATA("a\0\xcc\x81" "b"),
		  { TEST_DATA("a\0\xcc\x81" "b"),
		    TEST_DATA("a\0\xcc\x81" "b"),
		    TEST_DATA("A\0\xcc\x81" "B"),
		    TEST_DATA("a\0\xcc\x81" "b") } },
	};
	buffer_t *output = t_buffer_create(64);

	for (unsigned int i = 0; i < N_ELEMENTS(writers); i++) {
		test_begin(t_strdup_printf("%s() with NULs", writers[i].name));
		for (unsigned int j = 0; j < N_ELEMENTS(tests); j++) {
			const struct test_data *input = &tests[j].input;
			const struct test_data *expected =
				&tests[j].outputs[writers[i].output_idx];

			buffer_set_used_size(output, 0);
			test_assert_cmp_idx(writers[i].func(input->data,
							    input->size,
							    output), ==, 0, j);
			test_assert_memcmp_idx(output->data, output->used,
					       expected->data, expected->size,
					       j);
		}
		test_end();
	}
}

void test_unichar(void)
{
	static const char overlong_utf8[] = "\xf8\x80\x95\x81\xa1";
	unichar_t chr, chr2;
	string_t *str = t_str_new(16);

	test_begin("unichars encode/decode");
	for (chr = 0; chr <= 0x10ffff; chr++) {
		/* skip surrogates */
		if ((chr & 0xfff800) == 0xd800)
			continue;
		/* The bottom 6 bits should be irrelevant to code coverage,
		   only test 000000, 111111, and something in between. */
		if ((chr & 63) == 1)
			chr += i_rand_limit(62); /* After 0, somewhere between 1 and 62 */
		else if ((chr & 63) > 0 && (chr & 63) < 63)
			chr |= 63; /* After random, straight to 63 */

		str_truncate(str, 0);
		uni_ucs4_to_utf8_c(chr, str);
		test_assert(uni_utf8_str_is_valid(str_c(str)));
		test_assert(uni_utf8_get_char(str_c(str), &chr2) == (int)uni_utf8_char_bytes(*str_data(str)));
		test_assert(chr2 == chr);

		if ((chr & 0x63) == 0) {
			unsigned int utf8len = uni_utf8_char_bytes((unsigned char)*str_c(str));

			/* virtually truncate the byte string */
			while (--utf8len > 0)
				test_assert(uni_utf8_get_char_n(str_c(str), utf8len, &chr2) == 0);

			utf8len = uni_utf8_char_bytes((unsigned char)*str_c(str));

			/* actually truncate the byte stream */
			while (--utf8len > 0) {
				str_truncate(str, utf8len);
				test_assert(!uni_utf8_str_is_valid(str_c(str)));
				test_assert(uni_utf8_get_char(str_c(str), &chr2) == 0);
			}
		}
	}
	test_end();

	test_unichar_collation();
	test_unichar_collation_nul();

	test_begin("unichar overlong");
	test_assert(!uni_utf8_str_is_valid(overlong_utf8));
	test_assert(uni_utf8_get_char(overlong_utf8, &chr2) < 0);
	test_end();

	test_unichar_uni_ucs4_to_utf8();
	test_unichar_uni_utf8_strlen();
	test_unichar_uni_utf8_partial_strlen_n();
	test_unichar_uni_utf8_partial_strlen_n_invalid();
	test_unichar_valid_unicode();
	test_unichar_invalid_lead_octet();
	test_unichar_invalid_second_octet();
	test_unichar_surrogates();

	test_unichar_grapheme_clusters();
	test_unichar_run_transform();
	test_unichar_buffer_sink_nul();
	test_unichar_write_nul();
}
