/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "env-util.h"
#include "imap-date.h"
#include "test-common.h"

#include <time.h>

static void test_imap_date(void)
{
	const struct {
		const char *str;
		time_t timestamp;
	} tests[] = {
		{ "01-Jan-1970", 0 },
		{ "19-Jan-2038", 2147472000 },
#if TIME_T_MAX_BITS >= 32
		{ "07-Feb-2106", 4294944000 },
#endif
#if TIME_T_MAX_BITS >= 37
		{ "08-Apr-6325", 137438899200LL },
#endif
#if TIME_T_MAX_BITS >= 38
		{ "31-Dec-9999", 253402214400LL },
#endif
		/* conversions to maximum values */
#if TIME_T_MAX_BITS == 31
		{ "20-Jan-2038", 2147483647 },
		{ "31-Dec-9999", 2147483647 },
#elif TIME_T_MAX_BITS == 32
		{ "08-Feb-2106", 4294967295 },
		{ "31-Dec-9999", 4294967295 },
#endif
	};
	const char *invalid_tests[] = {
		"32-Jan-2023",
		"29-Feb-2023",
		"31-Apr-2023",
		"32-Jan-1999",
		"29-Feb-1999",
		"31-Apr-1999",
		"00-Jan-1970",
		"29-Feb-1900",
	};
	time_t ts;

	test_begin("imap_parse_date()");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_assert_idx(imap_parse_date(tests[i].str, &ts), i);
		test_assert_cmp_idx(tests[i].timestamp, ==, ts, i);
	}
	test_assert(imap_parse_date("29-Feb-2000", &ts));
	for (unsigned int i = 0; i < N_ELEMENTS(invalid_tests); i++)
		test_assert_idx(!imap_parse_date(invalid_tests[i], &ts), i);
	test_end();
}

static void test_imap_datetime(void)
{
	const struct {
		const char *str;
		time_t timestamp;
		int tz;
	} tests[] = {
		{ "01-Jan-1970 00:00:00 +0000", 0, 0 },
		{ "31-Dec-1969 23:59:59 +0000", (time_t)-1, 0 },
		{ "31-Dec-1969 23:59:59 +0100", (time_t)-3601, 60 },
		{ "19-Jan-2038 03:14:07 +0000", 2147483647, 0 },
		{ "19-Jan-2038 05:14:07 +0200", 2147483647, 2*60 },
#if TIME_T_MAX_BITS >= 32
		{ "07-Feb-2106 06:28:15 +0000", 4294967295, 0 },
#endif
#if TIME_T_MAX_BITS >= 37
		{ "08-Apr-6325 15:04:31 +0000", 137438953471LL, 0 },
#endif
#if TIME_T_MAX_BITS >= 38
		{ "31-Dec-9999 23:59:59 +2359", 253402300799LL - 23*60*60 - 59*60, 23*60 + 59 },
		{ "31-Dec-9999 23:59:59 -2359", 253402300799LL + 23*60*60 + 59*60, -23*60 - 59 },
#endif
		/* conversions to maximum values */
#if TIME_T_MAX_BITS == 31
		{ "19-Jan-2038 03:14:08 +0000", 2147483647, 0 },
		{ "31-Dec-9999 23:59:59 -2359", 2147483647, -23*60 - 59 },
#elif TIME_T_MAX_BITS == 32
		{ "07-Feb-2106 06:28:16 +0000", 4294967295, 0 },
		{ "31-Dec-9999 23:59:59 -2359", 4294967295, -23*60 - 59 },
#endif
	};
	const char *invalid_tests[] = {
		"02-Jan-2023 24:00:00",
		"02-Jan-2023 23:60:00",
		"02-Jan-2023 23:00:60",
		"02-Jan-1999 24:00:00 +0000",
		"02-Jan-1999 23:60:00 +0000",
		"02-Jan-1999 23:00:61 +0000",
		"32-Jan-1999 00:00:00 +0000",
		"29-Feb-1999 12:00:00 +0000",
	};
	time_t ts;
	int tz;

	test_begin("imap_parse_date()");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_assert_idx(imap_parse_datetime(tests[i].str, &ts, &tz), i);
		test_assert_cmp_idx(tests[i].timestamp, ==, ts, i);
		test_assert_idx(tests[i].tz == tz, i);
	}
	for (unsigned int i = 0; i < N_ELEMENTS(invalid_tests); i++)
		test_assert_idx(!imap_parse_datetime(invalid_tests[i], &ts, &tz), i);
	test_end();
}

static void test_imap_to_date_datetime(void)
{
	const char *str;

	test_begin("imap_to_date() / imap_to_datetime()");
	T_BEGIN {
		test_assert_strcmp(imap_to_datetime(0),
				   "01-Jan-1970 00:00:00 +0000");
		test_assert_strcmp(imap_to_datetime_tz(0, 120),
				   "01-Jan-1970 02:00:00 +0200");
		test_assert_strcmp(imap_to_datetime_tz(0, -120),
				   "31-Dec-1969 22:00:00 -0200");
		test_assert(imap_to_date(0, &str));
		test_assert_strcmp(str, "01-Jan-1970");
		test_assert(!imap_to_date(3600, &str));
		test_assert_strcmp(str, "01-Jan-1970");

		/* Out-of-range timezone offsets must not trigger UB or emit
		   non-digit characters. */
		test_assert_strcmp(imap_to_datetime_tz(0, INT_MIN),
				   "27-Dec-1969 20:01:00 -9959");
		test_assert_strcmp(imap_to_datetime_tz(0, INT_MAX),
				   "05-Jan-1970 03:59:00 +9959");
		test_assert_strcmp(imap_to_datetime_tz(0, 6000),
				   "05-Jan-1970 03:59:00 +9959");
		test_assert_strcmp(imap_to_datetime_tz(0, -6000),
				   "27-Dec-1969 20:01:00 -9959");

#if TIME_T_MAX_BITS >= 38
		/* Boundary years 0000 and 9999 */
		test_assert_strcmp(imap_to_datetime_tz((time_t)253402300799LL, 0),
				   "31-Dec-9999 23:59:59 +0000");
		test_assert_strcmp(imap_to_datetime_tz((time_t)-62167219200LL, 0),
				   "01-Jan-0000 00:00:00 +0000");

		/* Years outside 0000..9999 saturate cleanly */
		test_assert_strcmp(imap_to_datetime_tz((time_t)253402300800LL, 0),
				   "31-Dec-9999 23:59:59 +0000");
		test_assert_strcmp(imap_to_datetime_tz((time_t)-62167219201LL, 0),
				   "01-Jan-0000 00:00:00 +0000");
		/* Extreme time_t values where localtime_r()/gmtime_r() return
		   NULL must saturate cleanly instead of dereferencing NULL. */
		test_assert_strcmp(imap_to_datetime((time_t)INT64_MAX),
				   "31-Dec-9999 23:59:59 +0000");
		test_assert_strcmp(imap_to_datetime((time_t)INT64_MIN),
				   "01-Jan-0000 00:00:00 +0000");
		test_assert_strcmp(imap_to_datetime_tz((time_t)INT64_MAX, 0),
				   "31-Dec-9999 23:59:59 +0000");
		test_assert_strcmp(imap_to_datetime_tz((time_t)INT64_MAX, -60),
				   "31-Dec-9999 23:59:59 -0100");
		test_assert_strcmp(imap_to_datetime_tz((time_t)INT64_MIN, 0),
				   "01-Jan-0000 00:00:00 +0000");
		test_assert_strcmp(imap_to_datetime_tz((time_t)INT64_MIN, 60),
				   "01-Jan-0000 00:00:00 +0100");
		test_assert(!imap_to_date((time_t)INT64_MAX, &str));
		test_assert_strcmp(str, "31-Dec-9999");
		test_assert(imap_to_date((time_t)INT64_MIN, &str));
		test_assert_strcmp(str, "01-Jan-0000");
#endif
	} T_END;
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_imap_date,
		test_imap_datetime,
		test_imap_to_date_datetime,
		NULL
	};
	env_put("TZ", "UTC");
	tzset();
	return test_run(test_functions);
}
