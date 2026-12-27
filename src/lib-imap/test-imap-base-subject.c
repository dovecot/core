/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "imap-base-subject.h"
#include "test-common.h"

static void test_imap_base_subject(void)
{
	static const struct {
		const char *input;
		const char *subject;
		bool is_reply_or_forward;
	} tests[] = {
		{ "", "", FALSE },
		{ "Hello", "HELLO", FALSE },
		{ "Re: Hello", "HELLO", TRUE },
		{ "[blob] Re: Hello", "HELLO", TRUE },
		{ "Hello (fwd)", "HELLO", TRUE },
		{ "[fwd: Hello]", "HELLO", TRUE },
		{ "Hello \t  big \t World", "HELLO BIG WORLD", FALSE },
		/* encoded NULs */
		{ "=?utf-8?Q?=00Hello?=", "HELLO", FALSE },
		{ "=?utf-8?Q?Re:=00Hello?=", "HELLO", TRUE },
		{ "=?utf-8?Q?R=00e:_Hello?=", "R E: HELLO", FALSE },
		{ "=?utf-8?Q?Report=00?= January", "REPORT JANUARY", FALSE },
		{ "=?utf-8?Q?Hello_(fwd)=00?=", "HELLO", TRUE },
		{ "=?utf-8?Q?[fwd:_Hello]=00?=", "HELLO", TRUE },
		{ "=?utf-8?Q?Hello_=00=00_World?=", "HELLO WORLD", FALSE },
		{ "=?utf-8?Q?=00?=", "", FALSE },
		/* unknown charset bypasses the normalizer */
		{ "=?x-unknown?Q?Report=00?= January", "Report JANUARY", FALSE },
	};

	test_begin("imap base subject");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		bool is_reply_or_forward;
		const char *subject = imap_get_base_subject_cased(
			pool_datastack_create(), tests[i].input,
			&is_reply_or_forward);

		test_assert_strcmp_idx(subject, tests[i].subject, i);
		test_assert_cmp_idx(is_reply_or_forward, ==,
				    tests[i].is_reply_or_forward, i);
	} T_END;
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_imap_base_subject,
		NULL
	};
	return test_run(test_functions);
}
