/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "test-common.h"
#include "maildir-filename.h"

#define NINES_40 "9999999999999999999999999999999999999999"
#define ONE_AND_40_ZEROS "10000000000000000000000000000000000000000"
#define TWO_AND_40_ZEROS "20000000000000000000000000000000000000000"

static void test_maildir_filename_sort_order(void)
{
	/* Each name must sort strictly before all the following ones. */
	static const char *const names[] = {
		/* no digits at all, '0' is a timestamp of 0 */
		"",
		"0",
		"a",
		"a0",
		"b",
		/* leading zeros don't change the timestamp */
		"01.a.host",
		"1.a.host",
		"2.a.host",
		/* the same timestamp without microseconds. An 'M' in the host
		   or after the flags is not the microseconds. */
		"5.a:2,M3",
		"5.a.M1host",
		"5.a.Mhost",
		"5.a.host",
		"5.b.host",
		/* microseconds, even if empty, sort after names without them */
		"5.MP1.host",
		"5.M1P1.host",
		"5.M02P1.host",
		"5.M2P1.host",
		"5.M2P2.host",
		"5.M10P1.host",
		"5.M99999999999999999999999999999999999999P1.host",
		"5.M"NINES_40"P1.host",
		"5.M"ONE_AND_40_ZEROS"P1.host",
		"9.a.host",
		"10.a.host",
		/* the difference doesn't fit in int */
		"2147483647.a.host",
		"2147483648.a.host",
		"4294967295.a.host",
		"4294967296.a.host",
		"4294967297.a.host",
		"4294967297.M1P1.host",
		"4294967297.M2P1.host",
		/* doesn't fit in time_t */
		"9223372036854775807.a.host",
		"9223372036854775808.a.host",
		"9223372036854775809.a.host",
		"18446744073709551615.a.host",
		"18446744073709551616.a.host",
		"18446744073709551617.a.host",
		/* doesn't fit in any integer type */
		NINES_40".a.host",
		NINES_40".b.host",
		NINES_40".M1P1.host",
		NINES_40".M2P1.host",
		ONE_AND_40_ZEROS".a.host",
		ONE_AND_40_ZEROS".M"NINES_40"P1.host",
		ONE_AND_40_ZEROS".M"ONE_AND_40_ZEROS"P1.host",
		"1"NINES_40".a.host",
		TWO_AND_40_ZEROS".a.host",
		TWO_AND_40_ZEROS".M1P1.host",
	};
	unsigned int i, j;
	int ij, ji;
	bool ok, reported;

	test_begin("maildir filename sort order");
	for (i = 0; i < N_ELEMENTS(names); i++) {
		ij = maildir_filename_sort_cmp(names[i], names[i]);
		test_assert_idx(ij == 0, i);
		reported = FALSE;
		for (j = i + 1; j < N_ELEMENTS(names); j++) {
			ij = maildir_filename_sort_cmp(names[i], names[j]);
			ji = maildir_filename_sort_cmp(names[j], names[i]);
			ok = ij < 0 && ji > 0;
			if (!ok && !reported) {
				i_error("order: %s vs %s", names[i], names[j]);
				reported = TRUE;
			}
			test_assert_idx(ok, i * N_ELEMENTS(names) + j);
		}
	}
	test_end();
}

static void test_maildir_filename_sort_transitive(void)
{
	static const char *const names[] = {
		"", "0", "a", "a:2,", "a:2,S", "a0", "a0:2,", "b", "b:2,",
		"1.a.host", "1.a.host:2,S", "01.a.host", "1.a.host0",
		"1.a:2,", "1.a0", "5.a:2,M3", "5.a.M1host", "5.a.Mhost",
		"5.a.host", "5.M1P1.host",
		"1.M1P1.host", "1.M1P1.host:2,S", "1.M01P1.host", "1.M2P1.host",
		"1.MP1.host", "1.M2P1", "1.M2P1:2,", "1.M2",
		"2.M1P1.host", "2.a.host", "10.a.host", "10.M1P1.host",
		"4294967296.a.host", "4294967296.M1P1.host",
		"4294967297.a.host", "4294967297.M2P1.host",
		"18446744073709551615.a.host", "18446744073709551616.a.host",
		"18446744073709551616.M1P1.host",
		"18446744073709551617.M2P1.host",
		NINES_40".a.host", NINES_40".M1P1.host", NINES_40".M"NINES_40".host",
		"1"NINES_40".a.host", "1"NINES_40".M1P1.host",
		ONE_AND_40_ZEROS".a.host", ONE_AND_40_ZEROS".M2P1.host",
		ONE_AND_40_ZEROS".M"NINES_40"P1.host",
		TWO_AND_40_ZEROS".a.host", TWO_AND_40_ZEROS".M1P1.host",
	};
	unsigned int i, j, k, count = N_ELEMENTS(names);
	int ij, ji, jk, ik;
	bool ok, reported;

	/* Cost is O(count^3) comparisons. Report only the first violation
	   of each name, so a broken comparator doesn't flood the log. */
	test_begin("maildir filename sort transitive");
	for (i = 0; i < count; i++) {
		ok = TRUE;
		reported = FALSE;
		for (j = 0; j < count; j++) {
			ij = maildir_filename_sort_cmp(names[i], names[j]);
			ji = maildir_filename_sort_cmp(names[j], names[i]);
			if ((ij < 0) != (ji > 0)) {
				if (!reported)
					i_error("antisymmetry: %s vs %s",
						names[i], names[j]);
				reported = TRUE;
				ok = FALSE;
			}
			for (k = 0; k < count; k++) {
				jk = maildir_filename_sort_cmp(names[j],
							       names[k]);
				ik = maildir_filename_sort_cmp(names[i],
							       names[k]);
				if (ij > 0 || jk > 0 || ik <= 0)
					continue;
				if (!reported)
					i_error("transitivity: %s <= %s <= %s "
						"but %s > %s", names[i],
						names[j], names[k],
						names[i], names[k]);
				reported = TRUE;
				ok = FALSE;
			}
		}
		test_assert_idx(ok, i);
	}
	test_end();
}

static void test_maildir_filename_flags_not_in_base(void)
{
	test_begin("maildir filename flags are not part of the base name");
	test_assert(maildir_filename_sort_cmp("1.a.host:2,S", "1.a.host") == 0);
	test_assert(maildir_filename_sort_cmp("1.M1P1.host",
					      "1.M1P1.host:2,") == 0);
	test_assert(maildir_filename_base_cmp("a:2,S", "a") == 0);
	test_assert(maildir_filename_base_cmp("a", "a:2,S") == 0);
	test_assert(maildir_filename_base_cmp("a:2,S", "a:2,F") == 0);
	test_assert(maildir_filename_base_cmp("a:2,S", "b") < 0);
	test_assert(maildir_filename_base_cmp("a:2,S", "a0") < 0);
	test_assert(maildir_filename_base_cmp("a0", "a:2,S") > 0);
	test_assert(maildir_filename_base_cmp("a0", "a") > 0);
	test_assert(maildir_filename_base_cmp("", "a") < 0);
	test_end();
}

int main(void)
{
	void (*const tests[])(void) = {
		test_maildir_filename_sort_order,
		test_maildir_filename_sort_transitive,
		test_maildir_filename_flags_not_in_base,
		NULL
	};
	return test_run(tests);
}
