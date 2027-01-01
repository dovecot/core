/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "message-id.h"
#include "test-common.h"

static void test_message_id_get_next(void)
{
	const char *input[] = {
		"<foo@bar>",
		"<foo@bar>,skipped,<foo2@bar2>",
		"(c) < (c) foo (c) @ (c) bar (c) > (c)",
		"<\"foo 2\"@bar>",
		/* Invalid slow-path IDs must not contaminate subsequent valid IDs */
		"<\"bad\" <\"good\"@example.com>",
		"<foo(c)@bad <\"good\"@example.com>",
		"<\"a\" (unclosed <\"good\"@example.com>",
		"<(unclosed <good@example.com>",
		"<\"unclosed <good@example.com>",
		/* Malformed quote/comment/literal must not drop valid subsequent IDs */
		"<(unclosed <good@example.com> <\"a)b\"@y.com>",
		"<\"unclosed <good@example.com> <\"x\"@y.com>",
		"<user@[unclosed <good@example.com> <user@[127.0.0.1]>",
		/* Unquoted '<' restarts fast-scan cleanly; '<' inside quote/comment/literal stays valid */
		"<a <good@example.com>",
		"<<foo@bar>",
		"<\"a<b\"@example.com>",
		"<(a<b)foo@example.com>",
		"<foo@[a<b]>",
		/* Escaped parens and CFWS around dots */
		"<(a\\)b)foo@bar>",
		"<a . (c) b @ (d) e . (f) g>",
		/* Unfinished/empty slow-path IDs */
		"<(comment)",
		"<(comment)>",
		"<foo@(comment)",
		"<(c)foo..bar@baz>",
		"<(c)foo.@baz>",
		/* RFC 5322 domain-literal id-right */
		"<user@[127.0.0.1]>",
		"<\"quoted user\"@[127.0.0.1]>",
	};
	const char *output[] = {
		"foo@bar", NULL,
		"foo@bar", "foo2@bar2", NULL,
		"foo@bar", NULL,
		"foo 2@bar", NULL,
		"good@example.com", NULL,
		"good@example.com", NULL,
		"good@example.com", NULL,
		"good@example.com", NULL,
		"good@example.com", NULL,
		"good@example.com", "a)b@y.com", NULL,
		"good@example.com", "x@y.com", NULL,
		"good@example.com", "user@[127.0.0.1]", NULL,
		"good@example.com", NULL,
		"foo@bar", NULL,
		"a<b@example.com", NULL,
		"foo@example.com", NULL,
		"foo@[a<b]", NULL,
		"foo@bar", NULL,
		"a.b@e.g", NULL,
		NULL,
		NULL,
		NULL,
		NULL,
		NULL,
		"user@[127.0.0.1]", NULL,
		"quoted user@[127.0.0.1]", NULL,
	};
	const char *msgid, *next_msgid;
	unsigned int i, j;

	test_begin("message id parser");
	for (i = 0, j = 0; i < N_ELEMENTS(input); i++) {
		msgid = input[i];
		while ((next_msgid = message_id_get_next(&msgid)) != NULL) {
			if (output[j] == NULL)
				break;
			test_assert_strcmp_idx(output[j], next_msgid, i);
			j++;
		}
		test_assert_idx(output[j++] == NULL && next_msgid == NULL, i);
	}
	test_assert(j == N_ELEMENTS(output));
	test_end();
}

static void test_message_id_linear_time(void)
{
	static const struct {
		const char *pattern;
		unsigned int repeat;
		const char *close_pattern;
		unsigned int close_repeat;
		const char *suffix;
		const char *expected;
	} tests[] = {
		/* Unclosed comments */
		{ "<(", 20000, "", 0, "", NULL },
		{ "<(", 40000, "", 0, "", NULL },
		{ "<(", 20000, "", 0, " <good@example.com>", "good@example.com" },
		{ "<(", 20000, "", 0, ") <good@example.com>", "good@example.com" },
		{ "<((() ", 10000, "", 0, "<good@example.com>", "good@example.com" },
		/* Nested matched comments (leading, dot-atom, after '@', after domain) */
		{ "<(", 20000, ")", 20000, "", NULL },
		{ "<(", 20000, ")", 20000, ">", NULL },
		{ "<(", 20000, ")", 20000, " <good@example.com>", "good@example.com" },
		{ "<(", 40000, ")", 40000, " <good@example.com>", "good@example.com" },
		{ "<a@(", 20000, ")", 20000, " <good@example.com>", "good@example.com" },
		{ "<a.(", 20000, ")", 20000, " <good@example.com>", "good@example.com" },
		{ "<a@b(", 20000, ")", 20000, " <good@example.com>", "good@example.com" },
		/* Repeated quotes and brackets */
		{ "<\"", 20000, "", 0, "", NULL },
		{ "<\"", 40000, "", 0, "", NULL },
		{ "<\"", 20000, "", 0, "\"", NULL },
		{ "<\"a", 20000, "", 0, " <good@example.com>", "good@example.com" },
		{ "<[", 20000, "", 0, " <good@example.com>", "good@example.com" },
		{ "<a@[", 20000, "", 0, " <good@example.com>", "good@example.com" },
		/* Fast-scan '<' restart patterns with trailing special chars */
		{ "<a ", 20000, "", 0, "(c) <good@example.com>", "good@example.com" },
		{ "<a ", 40000, "", 0, "(c) <good@example.com>", "good@example.com" },
		{ "<a ", 20000, "", 0, "\" <good@example.com>", "good@example.com" },
		{ "<a ", 40000, "", 0, "\" <good@example.com>", "good@example.com" },
		{ "< ", 20000, "", 0, "[ <good@example.com>", "good@example.com" },
		{ "< ", 40000, "", 0, "[ <good@example.com>", "good@example.com" },
	};
	string_t *buf = str_new(default_pool, 131072);

	test_begin("message id parser linear time");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		str_truncate(buf, 0);
		for (unsigned int r = 0; r < tests[i].repeat; r++)
			str_append(buf, tests[i].pattern);
		for (unsigned int r = 0; r < tests[i].close_repeat; r++)
			str_append(buf, tests[i].close_pattern);
		str_append(buf, tests[i].suffix);

		const char *p = str_c(buf);
		const char *id = message_id_get_next(&p);
		if (tests[i].expected == NULL)
			test_assert_idx(id == NULL, i);
		else {
			test_assert_idx(id != NULL, i);
			if (id != NULL)
				test_assert_strcmp_idx(id, tests[i].expected, i);
		}
		test_assert_idx(message_id_get_next(&p) == NULL, i);
	}

	/* Valid slow-path IDs (escaped comment, quoted string, domain-literal,
	   CFWS dot-atom) parsed after switching to indexed memoization mode */
	str_truncate(buf, 0);
	for (unsigned int r = 0; r < 20000; r++)
		str_append(buf, "<(");
	for (unsigned int r = 0; r < 20000; r++)
		str_append_c(buf, ')');
	str_append(buf, " <(a\\)b) \"x)y\" @ (c) [127.0.0.1] (d)>"
		   " <(c) u . (d) v @ (e) example.com>");
	const char *p = str_c(buf);
	test_assert_strcmp(message_id_get_next(&p), "x)y@[127.0.0.1]");
	test_assert_strcmp(message_id_get_next(&p), "u.v@example.com");
	test_assert(message_id_get_next(&p) == NULL);

	/* Repeated valid slow-path IDs must not trigger O(N^2) strlen() */
	str_truncate(buf, 0);
	for (unsigned int r = 0; r < 10000; r++)
		str_append(buf, "<(c)a@b> ");
	p = str_c(buf);
	unsigned int count = 0;
	const char *id;
	while ((id = message_id_get_next(&p)) != NULL) {
		test_assert_strcmp(id, "a@b");
		count++;
	}
	test_assert_cmp(count, ==, 10000);

	/* Stray '<(' before valid fast-path IDs must stay allocation-free
	   and extract every valid ID cleanly */
	str_truncate(buf, 0);
	for (unsigned int r = 0; r < 1000; r++)
		str_append(buf, "<( <a@b> ");
	p = str_c(buf);
	count = 0;
	while ((id = message_id_get_next(&p)) != NULL) {
		test_assert_strcmp(id, "a@b");
		count++;
	}
	test_assert_cmp(count, ==, 1000);

	str_free(&buf);
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_message_id_get_next,
		test_message_id_linear_time,
		NULL
	};
	return test_run(test_functions);
}
