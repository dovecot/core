/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "message-date.h"
#include "test-common.h"

struct test_message_date {
	const char *input;
	time_t time;
	int tz_offset;
	bool ret;
};

static void test_message_date_parse(void)
{
	static const struct test_message_date tests[] = {
		{ "Thu, 01 Jan 1970 01:59:59 +0200", -1, 2*60, TRUE },
		{ "Fri, 13 Dec 1901 20:45:53 +0000", -2147483647, 0, TRUE },
#if TIME_T_MAX_BITS > 32
		{ "Sun, 07 Feb 2106 06:28:15 +0000", 4294967295U, 0, TRUE },
#endif
		{ "Wed, 07 Nov 2007 01:07:20 +0200", 1194390440, 2*60, TRUE },
		{ "Wed, 07 Nov 2007 01:07:20", 1194397640, 0, TRUE },
		{ "Thu, 01 Jan 1970 02:00:00 +0200", 0, 2*60, TRUE },
		{ "Tue, 19 Jan 2038 03:14:07 +0000", 2147483647, 0, TRUE },
		{ "Tue, 19 Jan 2038", 0, 0, FALSE },
		/* June leap second */
		{ "Tue, 30 Jun 2015 23:59:59 +0300", 1435697999, 3*60, TRUE },
		{ "Tue, 30 Jun 2015 23:59:60 +0300", 1435697999, 3*60, TRUE },
		{ "Wed, 01 Jul 2015 00:00:00 +0300", 1435698000, 3*60, TRUE },
		/* Invalid leap second */
		{ "Tue, 24 Jan 2017 15:59:60 +0300", 1485262799, 3*60, TRUE },
		/* December leap second */
		{ "Sat, 31 Dec 2016 23:59:59 +0200", 1483221599, 2*60, TRUE },
		{ "Sat, 31 Dec 2016 23:59:60 +0200", 1483221599, 2*60, TRUE },
		{ "Sun, 01 Jan 2017 00:00:00 +0200", 1483221600, 2*60, TRUE },
		/* Unix timestamp -1 directly in UTC */
		{ "Wed, 31 Dec 1969 23:59:59 +0000", -1, 0, TRUE },
		{ "Wed, 31 Dec 1969 23:59:60 +0000", -1, 0, TRUE },
		/* Military timezones (uppercase and lowercase) */
		{ "Thu, 01 Jan 1970 01:00:00 A", 0, 1*60, TRUE },
		{ "Thu, 01 Jan 1970 01:00:00 a", 0, 1*60, TRUE },
		{ "Thu, 01 Jan 1970 09:00:00 i", 0, 9*60, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 j", 0, 0, TRUE },
		{ "Thu, 01 Jan 1970 10:00:00 k", 0, 10*60, TRUE },
		{ "Thu, 01 Jan 1970 12:00:00 m", 0, 12*60, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 n", 1*3600, -1*60, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 y", 12*3600, -12*60, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 z", 0, 0, TRUE },
		/* Non-letter 1-byte timezone atoms must default to 0 */
		{ "Thu, 01 Jan 1970 00:00:00 !", 0, 0, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 0", 0, 0, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 \xff", 0, 0, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 ~", 0, 0, TRUE },
		/* 3-letter timezones case-insensitive */
		{ "Thu, 01 Jan 1970 00:00:00 edt", 4*3600, -4*60, TRUE },
		{ "Thu, 01 Jan 1970 00:00:00 pst", 8*3600, -8*60, TRUE },
	};
	unsigned int i;
	bool success;
	time_t t;
	int tz;
	bool ret;

	for (i = 0; i < N_ELEMENTS(tests); i++) {
		const struct test_message_date *test = &tests[i];
		ret = message_date_parse((const unsigned char *)test->input,
					 strlen(test->input), &t, &tz);
		success = (!ret && !test->ret) ||
			(ret == test->ret && t == test->time &&
			 tz == test->tz_offset);
		test_out(t_strdup_printf("message_date_parse(%d)", i), success);
	}
}

static void test_message_date_create(void)
{
	const char *str;
	time_t parsed_t;
	int parsed_tz;

	test_begin("message_date_create()");

	/* Normal timestamp round-trips cleanly */
	str = message_date_create(1234567890);
	test_assert(message_date_parse((const unsigned char *)str, strlen(str),
				       &parsed_t, &parsed_tz));
	test_assert_cmp(parsed_t, ==, 1234567890);

#if TIME_T_MAX_BITS > 32
	/* Extreme 64-bit timestamps where localtime_r() fails (returns NULL)
	   must not dereference NULL and must saturate to valid 4-digit years */
	test_assert_strcmp(message_date_create((time_t)INT64_MAX),
			   "Fri, 31 Dec 9999 23:59:59 +0000");
	test_assert_strcmp(message_date_create((time_t)INT64_MIN),
			   "Sat, 01 Jan 0000 00:00:00 +0000");
	/* Year 10000 and year -1 saturate to [0000, 9999] in any timezone */
	test_assert_strcmp(message_date_create((time_t)(253402300800LL + 2*86400)),
			   "Fri, 31 Dec 9999 23:59:59 +0000");
	test_assert_strcmp(message_date_create((time_t)(-62167219201LL - 2*86400)),
			   "Sat, 01 Jan 0000 00:00:00 +0000");
#endif
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_message_date_parse,
		test_message_date_create,
		NULL
	};
	return test_run(test_functions);
}
