/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "test-lib.h"
#include "str.h"
#include "str-sanitize.h"

struct str_sanitize_test {
	const char *str;
	unsigned int max_len;
	const char *sanitized; /* NULL for no change */
};

static void test_str_sanitize_max_bytes(void)
{
	static const struct str_sanitize_test tests[] = {
		{ NULL,    2, NULL },
		{ "",      2, NULL },
		{ "a",     2, NULL },
		{ "ab",    2, NULL },
		{ "abc",   2, "..." },
		{ "abcd",  3, "..." },
		{ "abcde", 4, "a..." },
		{ "\xD1\x81",     1, "..." },
		{ "\xD1\x81",     2, "\xD1\x81" },
		{ "\xD1\x81",     3, NULL },
		{ "\xC3\xA4\xC3\xA4zyxa", 1, "..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 2, "..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 3, "..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 4, "..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 5, "\xC3\xA4..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 6, "\xC3\xA4..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 7, "\xC3\xA4\xC3\xA4..." },
		{ "\xC3\xA4\xC3\xA4zyxa", 8, "\xC3\xA4\xC3\xA4zyxa" },
		{ "\001x\x1fy\x81", 10, "?x?y?" },
		{ "-\x7F-", 3, "-?-" },
	};
	const char *str;
	string_t *str2;
	unsigned int i;

	test_begin("str_sanitize");
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		str = str_sanitize(tests[i].str, tests[i].max_len);
		if (tests[i].sanitized != NULL)
			test_assert_idx(null_strcmp(str, tests[i].sanitized) == 0, i);
		else
			test_assert_idx(str == tests[i].str, i);
	}
	test_end();

	test_begin("str_sanitize_append");
	str2 = t_str_new(128);
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		if (tests[i].str == NULL)
			continue;
		str_truncate(str2, 0);
		str_append(str2, "1234567890");
		str_sanitize_append(str2, tests[i].str, tests[i].max_len);

		test_assert_idx(str_begins_with(str_c(str2), "1234567890"), i);
		if (tests[i].sanitized != NULL)
			test_assert_idx(strcmp(str_c(str2)+10, tests[i].sanitized) == 0, i);
		else
			test_assert_idx(strcmp(str_c(str2)+10, tests[i].str) == 0, i);
	}
	test_end();
}

static void test_str_sanitize_max_codepoints(void)
{
	static const struct str_sanitize_test tests[] = {
		{ NULL,    2, NULL },
		{ "",      2, NULL },
		{ "a",     2, NULL },
		{ "ab",    2, NULL },
		{ "abc",   2, "a\xE2\x80\xA6" },
		{ "abcd",  3, "ab\xE2\x80\xA6" },
		{ "abcde", 4, "abc\xE2\x80\xA6" },
		{ "\xD1\x81",     1, "\xD1\x81" },
		{ "\xD1\x81",     2, "\xD1\x81" },
		{ "\xD1\x81",     3, NULL },
		{ "\xC3\xA4\xC3\xA4zyxa", 1, "\xE2\x80\xA6" },
		{ "\xC3\xA4\xC3\xA4zyxa", 2, "\xC3\xA4\xE2\x80\xA6" },
		{ "\xC3\xA4\xC3\xA4zyxa", 3, "\xC3\xA4\xC3\xA4\xE2\x80\xA6" },
		{ "\xC3\xA4\xC3\xA4zyxa", 4, "\xC3\xA4\xC3\xA4z\xE2\x80\xA6" },
		{ "\xC3\xA4\xC3\xA4zyxa", 5, "\xC3\xA4\xC3\xA4zy\xE2\x80\xA6" },
		{ "\xC3\xA4\xC3\xA4zyxa", 6, "\xC3\xA4\xC3\xA4zyxa" },
		{ "\xC3\xA4\xC3\xA4zyxa", 7, "\xC3\xA4\xC3\xA4zyxa" },
		{ "\xC3\xA4\xC3\xA4zyxa", 8, "\xC3\xA4\xC3\xA4zyxa" },
		{ "\001x\x1fy\x81", 10, "\xEF\xBF\xBDx\xEF\xBF\xBDy\xEF\xBF\xBD" },
		{ "-\x7F-", 3, "-\xEF\xBF\xBD-" },
		{ "\xC2\x85", 5, "\xEF\xBF\xBD" },
		{ "\xFF\xFF\xFF", 2, "\xEF\xBF\xBD\xE2\x80\xA6" },
		{ "alice\xC3", 9, "alice\xEF\xBF\xBD" },
	};
	const char *str;
	string_t *str2;
	unsigned int i;

	test_begin("str_sanitize_utf8");
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		str = str_sanitize_utf8(tests[i].str, tests[i].max_len);
		if (tests[i].sanitized != NULL)
			test_assert_idx(null_strcmp(str, tests[i].sanitized) == 0, i);
		else
			test_assert_idx(str == tests[i].str, i);
	}
	test_end();

	test_begin("str_sanitize_append_utf8");
	str2 = t_str_new(128);
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		if (tests[i].str == NULL)
			continue;
		str_truncate(str2, 0);
		str_append(str2, "1234567890");
		str_sanitize_append_utf8(str2, tests[i].str, tests[i].max_len);

		test_assert_idx(strncmp(str_c(str2), "1234567890", 10) == 0, i);
		if (tests[i].sanitized != NULL)
			test_assert_idx(strcmp(str_c(str2)+10, tests[i].sanitized) == 0, i);
		else
			test_assert_idx(strcmp(str_c(str2)+10, tests[i].str) == 0, i);
	}
	test_end();
}

static void test_str_sanitize_utf8_data(void)
{
	static const struct {
		const char *data;
		size_t size;
		uintmax_t max_cps;
		const char *sanitized;
	} tests[] = {
#define T(str) .data = (str), .size = sizeof(str) - 1
		{ T(""), .max_cps = 2, .sanitized = "" },
		{ T("abc"), .max_cps = 3, .sanitized = "abc" },
		{ T("abc"), .max_cps = 1, .sanitized = "\xE2\x80\xA6" },
		/* NUL is a control character and doesn't end the data */
		{ T("a\0b"), .max_cps = 5, .sanitized = "a\xEF\xBF\xBD" "b" },
		{ T("\0"), .max_cps = 5, .sanitized = "\xEF\xBF\xBD" },
		{ T("ab\0c"), .max_cps = 3, .sanitized = "ab\xE2\x80\xA6" },
		/* C0, DEL and C1 are replaced, also when written in UTF-8, and
		   the characters on both sides of them are not */
		{ T("\x1f"), .max_cps = 5, .sanitized = "\xEF\xBF\xBD" },
		{ T(" "), .max_cps = 5, .sanitized = " " },
		{ T("\x7f"), .max_cps = 5, .sanitized = "\xEF\xBF\xBD" },
		{ T("\xC2\x80"), .max_cps = 5, .sanitized = "\xEF\xBF\xBD" },
		{ T("\xC2\x9F"), .max_cps = 5, .sanitized = "\xEF\xBF\xBD" },
		{ T("\xC2\xA0"), .max_cps = 5, .sanitized = "\xC2\xA0" },
		/* each invalid or incomplete byte is replaced */
		{ T("a\xFF" "b"), .max_cps = 5,
		  .sanitized = "a\xEF\xBF\xBD" "b" },
		{ T("\xE2\x82"), .max_cps = 5,
		  .sanitized = "\xEF\xBF\xBD\xEF\xBF\xBD" },
		/* data continues past size */
		{ .data = "a\xC3\xA4", .size = 2, .max_cps = 5,
		  .sanitized = "a\xEF\xBF\xBD" },
#undef T
	};
	string_t *str = t_str_new(128);

	test_begin("str_sanitize_utf8_data");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_assert_strcmp_idx(str_sanitize_utf8_data(tests[i].data,
				       tests[i].size, tests[i].max_cps),
				       tests[i].sanitized, i);

		str_truncate(str, 0);
		str_append(str, "1234567890");
		str_sanitize_append_utf8_data(str, tests[i].data,
					      tests[i].size, tests[i].max_cps);
		test_assert_idx(strncmp(str_c(str), "1234567890", 10) == 0, i);
		test_assert_strcmp_idx(str_c(str) + 10, tests[i].sanitized, i);
	}
	test_end();
}

void test_str_sanitize(void)
{
	test_str_sanitize_max_bytes();
	test_str_sanitize_max_codepoints();
	test_str_sanitize_utf8_data();
}
