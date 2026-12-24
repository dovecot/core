/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "test-common.h"
#include "array.h"
#include "lib-signals.h"
#include "str.h"
#include "dregex.h"

#ifdef HAVE_LIBPCRE

static const bool debug = FALSE;

struct test_case {
	const char *subject;
	const char *pattern;
	const char *replacement;
	const char *result;
	const char *error;
	enum dregex_flags flags;
	int compile_ret;
	int match_ret;
};

static void run_match_tests(const struct test_case *cases)
{
	unsigned int idx;
	struct dregex_code *code = dregex_code_create();

	for(idx = 0; cases[idx].pattern != NULL; idx++) {
		const char *error = NULL;
		const struct test_case *test = &cases[idx];

		if (debug) {
			i_debug("pattern = %s, subject = %s", test->pattern,
				test->subject);
		}

		/* compile pattern */
		int ret = dregex_code_compile(code, test->pattern, test->flags,
					     &error);
		test_assert_cmp_idx(test->compile_ret, ==, ret, idx);
		if (test->compile_ret < 0) {
			test_assert_strcmp_idx(test->error, error, idx);
			continue;
		} else if (ret < 0) {
			error = t_strdup_printf("Unexpected error: %s", error);
			test_assert_failed_idx(error, __FILE__, __LINE__, idx);
			continue;
		}

		ret = dregex_code_match(code, test->subject, &error);

		test_assert_cmp_idx(test->match_ret, ==, ret, idx);
		if (test->match_ret < 0)
			test_assert_strcmp_idx(test->error, error, idx);
		else if (ret < 0) {
			error = t_strdup_printf("Unexpected error: %s", error);
			test_assert_failed_idx(error, __FILE__, __LINE__, idx);
			continue;
		}
	}
	dregex_code_free(&code);
}

#define MATCH_CASE_FULL(pat, sub, err, cret, mret) \
	{ \
		.pattern = (pat), \
		.subject = (sub), \
		.replacement = NULL, \
		.result = NULL, \
		.error = (err), \
		.compile_ret = (cret), \
		.match_ret = (mret) \
	}
#define MATCH_CASE(pattern, subject) MATCH_CASE_FULL(pattern, subject, NULL, 0, 1)
#define MATCH_CASE_END { .pattern = NULL }

#define STR(x) x
#define REP(x) STR(x) STR(x) STR(x) STR(x) STR(x) STR(x) STR(x) STR(x) STR(x) STR(x)
#define REP10(x) REP(x) REP(x) REP(x) REP(x) REP(x) REP(x) REP(x) REP(x) REP(x) REP(x)

static void test_dregex_match(void)
{
	const struct test_case cases[] = {
		/* simple test case */
		MATCH_CASE(".*", "hello world"),
		/* .* matches empty string */
		MATCH_CASE_FULL(".*", "", NULL, 0, 0),
		/* but empty string does not match empty string */
		MATCH_CASE_FULL("", "", NULL, 0, 0),
		/* Match any single character except newline. */
		MATCH_CASE(".", "a"),
		MATCH_CASE_FULL(".", "\n", NULL, 0, 0),
		/* Bracket expression.  Match any one of the enclosed
		   characters.  A hypen (-) indicates a	range of
		   consecutive characters. */
		MATCH_CASE("[a-z]", "a"),
		MATCH_CASE_FULL("[a-z]", "A", NULL, 0, 0),
		/* Negated bracket expression. */
		MATCH_CASE("[^a-z]", "A"),
		MATCH_CASE_FULL("[^a-z]", "a", NULL, 0, 0),
		/* Character class */
		MATCH_CASE("^[[:alnum:]]+$", "abc123"),
		MATCH_CASE_FULL("^[[^:alnum:]]+$", "abc123", NULL, 0, 0),
		/* Unicode properties */
		MATCH_CASE("^\\p{L}$", "\xc3\xab"),
		MATCH_CASE("^\\pL$", "\xc3\xab"),
		/* Quantifiers */
		MATCH_CASE("^.$", "h"),
		MATCH_CASE("^.{2}$", "he"),
		MATCH_CASE("^.{2,3}$", "he"),
		MATCH_CASE("^.{2,3}$", "hel"),
		MATCH_CASE("^.+$", "hello"),
		MATCH_CASE_FULL("^.+$", "", NULL, 0, 0),
		/* Groups */
		MATCH_CASE(
			"the (.*) jumped over a (.*) dog",
			"the fox jumped over a lazy dog"
		),
		MATCH_CASE("the (a) of (b)", "the a of b"),
		MATCH_CASE("the \\(a\\) of \\(b\\)", "the (a) of (b)"),
		/* Alternation and grouping */
		MATCH_CASE("^(hello|world)$", "hello"),
		MATCH_CASE("^(hello|world)$", "world"),
		MATCH_CASE_FULL("^(hello|world)$", "hi", NULL, 0, 0),
		/* test that we can find 'mojiretsu' (test string) from
		  'Kore wa tesuto mojiretsudesu.' (this is a test string) */
		MATCH_CASE(
			"\xe6\x96\x87\xe5\xad\x97\xe5\x88\x97",
			"\xe3\x81\x93\xe3\x82\x8c\xe3\x81\xaf\xe3\x83\x86\xe3"
			"\x82\xb9\xe3\x83\x88\xe6\x96\x87\xe5\xad\x97\xe5\x88"
			"\x97\xe3\x81\xa7\xe3\x81\x99\xe3\x80\x82"
		),
		/* test that we can find <U+1F60A> from <U+1F600><U+1F60A> */
		MATCH_CASE("\xef\x85\xa0""A", "\xef\x85\xa0""0\xef\x85\xa0""A"),
		/* binary matching */
		{
			.pattern = "\xef\x85\xa0""A",
			.subject = "\xef\x85\xa0""0\xef\x85\xa0""A",
			.error = "",
			.flags = DREGEX_ASCII_ONLY,
			.compile_ret = 0,
			.match_ret = 1,
		},
		{
			.pattern = ".*",
			.subject = "\xef\x85\xa0""0\xef\x85\xa0""A",
			.error = "",
			.flags = DREGEX_ASCII_ONLY,
			.compile_ret = 0,
			.match_ret = 1,
		},
		/* invalid utf-8 */
		MATCH_CASE_FULL(".*", "\xc2\xc2", "bad data value", 0, -1),
		/* two evil patterns */
		MATCH_CASE_FULL(
			"^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@)"
			"{1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]"
			"{1}[a-z]{2,3}))$",
			"thisisabstractly.andtotally.long.email@"
			REP10(REP10("a") "." REP10("a") "." REP10("a") "." REP10("a"))
			".has",
			"matching depth limit exceeded",
			0,
			-1
		),
		MATCH_CASE_FULL(
			"(a|a?)+",
			REP10(REP10("a") REP10("a") REP10("a")),
			"matching depth limit exceeded",
			0,
			-1
		),
		/* Live test cases */
		MATCH_CASE("\\[.*PATCH.*\\]", "Subject: Re: [PATCH v2 3/6] arm64: dts: qcom: qcm6490-shift-otter: Ad"),
		/* IEEE.1003-2.1992 */
		MATCH_CASE("me(\\+.*)?@company\\.com",
			"me+hello@company.com"),
		MATCH_CASE("^[^[:lower:]]+$", "HELLO"),
		MATCH_CASE_FULL(
			"^[^[:lower:]]+$",
			"hello",
			NULL,
			0,
			0
		),
		{
			.pattern = "the (.*) jumps off the (.*)",
			.subject = "the cat jumps off the table",
			.error = NULL,
			.flags = (DREGEX_ICASE|DREGEX_ASCII_ONLY),
			.compile_ret = 0,
			.match_ret = 1,
		},
		MATCH_CASE("<(.*)@", "<simple-list@test.invalid>"),
		MATCH_CASE("^\\[(.*)\\] (.*)$", "[acme-users] [fwd]: hello, world"),
		MATCH_CASE_END
	};

	test_begin("matching");

	run_match_tests(cases);

	test_end();
}

static void run_replace_tests(const struct test_case *cases)
{
	unsigned int idx;
	struct dregex_code *code = dregex_code_create();
	string_t *dest = t_str_new(32);

	for(idx = 0; cases[idx].pattern != NULL; idx++) {
		const char *error = NULL;
		const struct test_case *test = &cases[idx];
		str_truncate(dest, 0);

		if (debug) {
			i_debug("pattern = %s, subject = %s, "
				"replacement = %s, result = %s",
				test->pattern, test->subject,
				test->replacement, test->result);
		}

		/* compile pattern */
		int ret = dregex_code_compile(code, test->pattern, test->flags,
					     &error);
		test_assert_cmp_idx(test->compile_ret, ==, ret, idx);
		if (test->compile_ret < 0) {
			test_assert_strcmp_idx(test->error, error, idx);
			continue;
		} else if (ret < 0) {
			error = t_strdup_printf("Unexpected error: %s", error);
			test_assert_failed_idx(error, __FILE__, __LINE__, idx);
			continue;
		}

		ret = dregex_code_replace(code, test->subject, test->replacement,
				         dest, test->flags, &error);

		test_assert_cmp_idx(test->match_ret, ==, ret, idx);
		if (test->match_ret < 0) {
			test_assert_strcmp_idx(test->error, error, idx);
			continue;
		} else if (ret < 0) {
			error = t_strdup_printf("Unexpected error: %s", error);
			test_assert_failed_idx(error, __FILE__, __LINE__, idx);
			continue;
		}
		test_assert_strcmp_idx(test->result, str_c(dest), idx);
	}
	dregex_code_free(&code);
}

#define REP_CASE_FULL(pat, sub, rep, res, err, cret, mret) \
	{ \
		.pattern = (pat), \
		.subject = (sub), \
		.replacement = (rep), \
		.result = (res), \
		.error = (err), \
		.compile_ret = (cret), \
		.match_ret = (mret) \
	}
#define REP_CASE(pattern, subject, replacement, result) \
	REP_CASE_FULL(pattern, subject, replacement, result, NULL, 0, 1)
#define REP_CASE_END { .pattern = NULL }

static void test_dregex_replace(void)
{
	const struct test_case cases[] = {
		/* non-match */
		REP_CASE_FULL("bar", "foo", "baz", "", NULL, 0, 0),
		/* simple replacement */
		REP_CASE(".*", "hello world", "world hello", "world hello"),
		/* simple swap */
		REP_CASE("(.*) (.*)", "hello world", "$2 $1", "world hello"),
		/* partial replace */
		REP_CASE("hello .*", "hello world", "$0", "hello world"),
		/* simple utf-8 test,
		 * '<U+1F600> <U+1F60A>' to '<U+1F60A> <U+1F600>' */
		REP_CASE(
			"(.*) (.*)",
			"\xef\x85\xa0""0 \xef\x85\xa0""A",
			"$2 $1",
			"\xef\x85\xa0""A \xef\x85\xa0""0"
		),
		/* Invalid back reference */
		REP_CASE_FULL(
			"hello .*",
			"hello world",
			"$5",
			"",
			"unknown substring",
			0,
			-1
		),
		REP_CASE_END
	};

	test_begin("replacing");

	run_replace_tests(cases);

	test_end();
}

struct group_test_case {
	const char *pattern;
	const char *subject;
	enum dregex_flags flags;
	int ret;
	const char *const *groups;
	const char *error;
};

/* Overwrite memory that a popped data stack frame left behind. */
static void clobber_data_stack(void)
{
	const size_t chunk_size = 1024;

	for (unsigned int i = 0; i < 256; i++) {
		char *buf = t_malloc_no0(chunk_size);

		for (size_t j = 0; j < chunk_size; j++)
			buf[j] = j % 8 == 7 ? '\0' : 'X';
	}
}

static void
check_groups(const ARRAY_TYPE(const_string) *groups,
	     const struct group_test_case *test, unsigned int idx)
{
	const unsigned int expected_count = str_array_length(test->groups);

	clobber_data_stack();
	test_assert_cmp_idx(array_count(groups), ==, expected_count, idx);
	if (array_count(groups) != expected_count)
		return;
	for (unsigned int i = 0; i < expected_count; i++) {
		const char *group = array_idx_elem(groups, i);
		test_assert_strcmp_idx(group, test->groups[i], idx);
	}
}

static void test_dregex_groups_run(bool use_code)
{
	const char *const no_groups[] = { NULL };
	const char *const basic[] = {
		"aaa-bb-ddd", "aaa", "bb", "", "ddd", NULL
	};
	const char *const skip_empty[] = {
		"aaa-bb-ddd", "aaa", "bb", "ddd", NULL
	};
	const char *const whole_foo[] = { "foo", NULL };
	const char *const whole_xyz[] = { "xyz", NULL };
	const char *const whole_b[] = { "b", NULL };
	const char *const empty_group[] = {
		"aaa--", "aaa", "", NULL
	};
	const char *const utf8[] = {
		"\xc3\xa4-\xe2\x82\xac\xe2\x82\xac", "\xc3\xa4",
		"\xe2\x82\xac\xe2\x82\xac", NULL
	};
	string_t *capture = t_str_new(16100);
	string_t *subject = t_str_new(16100);
	string_t *whole = t_str_new(16100);

	str_append_c(subject, '<');
	for (unsigned int i = 0; i < 16000; i++)
		str_append_c(capture, 'a' + i % 26);
	str_append_str(subject, capture);
	str_append_c(subject, '>');
	str_append_c(whole, '<');
	str_append_str(whole, capture);
	str_append_c(whole, '>');
	const char *const long_groups[] = {
		str_c(whole), str_c(capture), NULL
	};

	const struct group_test_case cases[] = {
		{ "(a+)-(b*)(c)?-(d+)", "aaa-bb-ddd", 0, 1, basic, NULL },
		{ "(a+)-(b*)(c)?-(d+)", "aaa-bb-ddd", DREGEX_NO_EMPTY_SUB, 1,
		  skip_empty, NULL },
		{ "(a+)-(b*)-", "aaa--", 0, 1, empty_group, NULL },
		{ "(\xc3\xa4)-(.+)", "\xc3\xa4-\xe2\x82\xac\xe2\x82\xac", 0, 1,
		  utf8, NULL },
		{ "<(.+)>", str_c(subject), 0, 1, long_groups, NULL },
		{ "foo", "xfoox", 0, 1, whole_foo, NULL },
		{ "x.z", "xyz", 0, 1, whole_xyz, NULL },
		{ "(a)?b", "b", 0, 1, whole_b, NULL },
		{ "x(a+)", "yyy", 0, 0, no_groups, NULL },
		{ "(", "x", 0, -1, no_groups, "missing closing parenthesis" },
		{ "a", "\xff", 0, -1, no_groups, "bad data value" },
	};
	struct dregex_code *code = NULL;

	if (use_code)
		code = dregex_code_create();
	for (unsigned int i = 0; i < N_ELEMENTS(cases); i++) T_BEGIN {
		const char *error = NULL;
		ARRAY_TYPE(const_string) groups;
		int ret;

		i_array_init(&groups, 4);
		if (use_code) {
			ret = dregex_code_compile(code, cases[i].pattern,
						  cases[i].flags, &error);
			if (ret == 0) {
				ret = dregex_code_match_groups(code,
							       cases[i].subject,
							       &groups, &error);
			}
		} else {
			ret = dregex_match_groups(cases[i].pattern,
						  cases[i].subject,
						  cases[i].flags, &groups,
						  &error);
		}
		test_assert_cmp_idx(ret, ==, cases[i].ret, i);
		check_groups(&groups, &cases[i], i);
		if (cases[i].ret < 0)
			test_assert_strcmp_idx(error, cases[i].error, i);
		array_free(&groups);
	} T_END;
	dregex_code_free(&code);
}

static void test_dregex_code_match_groups(void)
{
	test_begin("dregex_code_match_groups");
	test_dregex_groups_run(TRUE);
	test_end();
}

static void test_dregex_match_groups(void)
{
	test_begin("dregex_match_groups");
	test_dregex_groups_run(FALSE);
	test_end();
}

static struct dregex_code *create_limited_code(void)
{
	const struct dregex_params params = {
		.max_cpu_seconds = 1,
		.max_capture_groups = 3,
		.max_depth = 100,
	};

	return dregex_code_create_params(&params);
}

static void test_dregex_capture_group_limit(void)
{
	const char *const at_limit[] = { "abc", "a", "b", "c", NULL };
	const struct group_test_case at_limit_case = {
		.groups = at_limit,
	};
	const char *const kept[] = { "ac", "a", "c", NULL };
	const struct group_test_case kept_case = {
		.groups = kept,
	};
	const char *const too_many_error =
		"too many capture groups (maximum 3)";
	struct dregex_code *code = create_limited_code();
	const char *error = NULL;
	ARRAY_TYPE(const_string) groups;

	test_begin("dregex capture group limit");

	t_array_init(&groups, 4);
	test_assert_cmp(dregex_code_compile(code, "(a)(b)(c)", 0, &error),
			==, 0);
	test_assert_cmp(dregex_code_match_groups(code, "abc", &groups, &error),
			==, 1);
	check_groups(&groups, &at_limit_case, 0);

	test_assert_cmp(dregex_code_compile(code, "(a)(b)(c)(d)", 0, &error),
			==, -1);
	test_assert_strcmp(error, too_many_error);
	dregex_code_free(&code);

	struct dregex_code *big = dregex_code_create();
	buffer_t *exported = t_buffer_create(256);

	test_assert_cmp(dregex_code_compile(big, "(a)(b)(c)(d)", 0, &error),
			==, 0);
	dregex_code_export(big, exported);
	code = create_limited_code();
	test_assert_cmp(dregex_code_compile(code, "(a)(b)?(c)",
					    DREGEX_NO_EMPTY_SUB, &error),
			==, 0);
	test_assert_cmp(dregex_code_import(code, exported, &error), ==, -1);
	test_assert_strcmp(error, too_many_error);
	/* the failed import left the previous pattern and flags intact */
	t_array_init(&groups, 4);
	test_assert_cmp(dregex_code_match_groups(code, "ac", &groups, &error),
			==, 1);
	check_groups(&groups, &kept_case, 0);
	dregex_code_free(&code);

	buffer_set_used_size(exported, 0);
	test_assert_cmp(dregex_code_compile(big, "(a)(b)(c)", 0, &error),
			==, 0);
	dregex_code_export(big, exported);
	code = create_limited_code();
	test_assert_cmp(dregex_code_import(code, exported, &error), ==, 0);
	test_assert_cmp(dregex_code_match(code, "abc", &error), ==, 1);
	dregex_code_free(&code);
	dregex_code_free(&big);

	test_end();
}

static void test_dregex_cpu_limit(void)
{
	/* The match is quadratic: [a-z]* scans to the end of the subject from
	   every start position and finds no digit followed by X. */
	const char *const pattern = "(?:[a-z]*[0-9]X|1$)";
	const char *const limit_error = "CPU time limit exceeded";
	const unsigned int len = 200000;
	struct dregex_code *code = create_limited_code();
	const char *error = NULL;
	string_t *result = t_str_new(16);
	char *subject = t_malloc0(len + 2);

	test_begin("dregex cpu limit");

	lib_signals_init();
	memset(subject, 'a', len);
	subject[len] = '1';

	test_assert_cmp(dregex_code_compile(code, pattern, 0, &error), ==, 0);
	/* the pattern matches when nothing limits it */
	test_assert_cmp(dregex_code_match(code, "aa1", &error), ==, 1);
	test_assert_cmp(dregex_code_match(code, subject, &error), ==, -1);
	test_assert_strcmp(error, limit_error);
	test_assert_cmp(dregex_code_replace(code, subject, "R", result, 0,
					    &error), ==, -1);
	test_assert_strcmp(error, limit_error);
	test_assert_cmp(dregex_code_replace(code, "aa1", "R", result, 0,
					    &error), ==, 1);
	test_assert_strcmp(str_c(result), "aaR");

	dregex_code_free(&code);
	lib_signals_deinit();
	test_end();
}

static void test_dregex_export_import(void)
{
	const char *const skip_empty[] = { "ac", "a", "c", NULL };
	const struct group_test_case skip_empty_case = {
		.groups = skip_empty,
	};
	struct dregex_code *orig = dregex_code_create();
	struct dregex_code *code = dregex_code_create();
	buffer_t *exported = t_buffer_create(256);
	buffer_t *bad = t_buffer_create(256);
	const char *error = NULL;
	ARRAY_TYPE(const_string) groups;

	test_begin("dregex export and import");

	/* match flags are kept */
	test_assert_cmp(dregex_code_compile(orig, "(a)(b)?(c)",
					    DREGEX_NO_EMPTY_SUB, &error),
			==, 0);
	dregex_code_export(orig, exported);
	test_assert_cmp(dregex_code_compile(code, "x", 0, &error), ==, 0);
	test_assert_cmp(dregex_code_import(code, exported, &error), ==, 0);
	t_array_init(&groups, 4);
	test_assert_cmp(dregex_code_match_groups(code, "ac", &groups, &error),
			==, 1);
	check_groups(&groups, &skip_empty_case, 0);

	buffer_set_used_size(exported, 0);
	test_assert_cmp(dregex_code_compile(orig, "^a", DREGEX_NOTBOL, &error),
			==, 0);
	dregex_code_export(orig, exported);
	test_assert_cmp(dregex_code_match(orig, "a", &error), ==, 0);
	test_assert_cmp(dregex_code_import(code, exported, &error), ==, 0);
	test_assert_cmp(dregex_code_match(code, "a", &error), ==, 0);

	/* the size must match the data */
	const size_t used = exported->used;
	const struct {
		/* bytes removed from the end of the export */
		size_t drop;
		const char *append;
	} invalid_sizes[] = {
		/* empty */
		{ .drop = used },
		/* shorter than the header */
		{ .drop = used - 4 },
		/* header only */
		{ .drop = used - 8 },
		/* truncated data */
		{ .drop = 1 },
		/* trailing data */
		{ .append = "x" },
	};
	for (unsigned int i = 0; i < N_ELEMENTS(invalid_sizes); i++) {
		buffer_set_used_size(bad, 0);
		buffer_append(bad, exported->data, used - invalid_sizes[i].drop);
		if (invalid_sizes[i].append != NULL) {
			buffer_append(bad, invalid_sizes[i].append,
				      strlen(invalid_sizes[i].append));
		}
		test_assert_cmp_idx(dregex_code_import(code, bad, &error),
				    ==, -1, i);
		test_assert_strcmp_idx(error,
				       "exported regex has an invalid size", i);
	}

	/* the size matches, but there is no room for the PCRE2 header */
	const size_t tiny_sizes[] = { 0, 1, 15 };
	for (unsigned int i = 0; i < N_ELEMENTS(tiny_sizes); i++) {
		uint8_t header[2 * sizeof(uint32_t)];

		memset(header, 0, sizeof(header));
		cpu32_to_be_unaligned(tiny_sizes[i], header + sizeof(uint32_t));
		buffer_set_used_size(bad, 0);
		buffer_append(bad, header, sizeof(header));
		buffer_append_zero(bad, tiny_sizes[i]);
		test_assert_cmp_idx(dregex_code_import(code, bad, &error),
				    ==, -1, i);
		test_assert_strcmp_idx(error,
				       "exported regex has an invalid size", i);
	}

	/* unknown flags */
	buffer_set_used_size(bad, 0);
	buffer_append(bad, exported->data, used);
	cpu32_to_be_unaligned(BIT(31), buffer_get_modifiable_data(bad, NULL));
	test_assert_cmp(dregex_code_import(code, bad, &error), ==, -1);
	test_assert_strcmp(error, "exported regex has unknown flags");

	/* the rejected imports left the previous pattern and flags intact */
	test_assert_cmp(dregex_code_match(code, "a", &error), ==, 0);

	dregex_code_free(&code);
	dregex_code_free(&orig);
	test_end();
}

static void test_dregex_compile_size_limit(void)
{
	struct dregex_code *code = dregex_code_create();
	const char *error = NULL;

	test_begin("dregex compile size limit");
	/* The nested exact repeats of an alternation are expanded by
	   PCRE2, so this short pattern would allocate far more than
	   the compile limit for its compiled form. */
	test_assert_cmp(dregex_code_compile(code,
				    "(?:(?:ab|cd){1000}){1000}", 0, &error),
			==, -1);
	test_assert_strcmp(error,
			   "compiled regular expression is too large");

	/* The limit is reset afterwards: an ordinary pattern still
	   compiles and matches on the same code object. */
	error = NULL;
	test_assert_cmp(dregex_code_compile(code, "^a+$", 0, &error),
			==, 0);
	test_assert_cmp(dregex_code_match(code, "aaa", &error), ==, 0);
	dregex_code_free(&code);
	test_end();
}

int main(void)
{
	void (*const tests[])(void) = {
		test_dregex_match,
		test_dregex_replace,
		test_dregex_code_match_groups,
		test_dregex_match_groups,
		test_dregex_capture_group_limit,
		test_dregex_cpu_limit,
		test_dregex_compile_size_limit,
		test_dregex_export_import,
		NULL
	};

	return test_run(tests);
}

#else

int main(void) {
	return 0;
}

#endif
