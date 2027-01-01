/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "istream.h"
#include "mail-html2text.h"
#include "test-common.h"

static const struct {
	const char *input;
	const char *output;
} tests[] = {
	{ "&&aaaaaaaaaa", "" },

	{ "a&amp;&lt;&clubs;&gt;b",
	  "a&<\xE2\x99\xA3>b" },
	{ "&", "" },
	{ "&amp", "" },
	/* Treat form feed like other whitespace in broken entities. */
	{ "a&bad\f;b", "abad\f;b" },
	{ "a&bad\t;b", "abad\t;b" },

	{ "a<style>stylesheet is ignored</style>b",
	  "a b" },
	{ "a<stylea>b</stylea>c",
	  "a b c" },
	{ "a<!--x <p foo=\"bar\">commented tags ignored also</p> y-->b",
	  "ab" },
	/* Preserve the tolerant comment-end handling for whitespace. */
	{ "a<!--hidden--\f>b", "ab" },
	{ "a<!--hidden--\t>b", "ab" },
	{ "a<script>javascript <p>foo</p> ignored</script>b",
	  "a b" },
	{ "a<scripta>b</scripta>c",
	  "a b c" },
	{ "a<blockquote><blockquote>second level</blockquote>ignored</blockquote>b",
	  "a b" },
	{ "a<![CDATA[<style>]] >b</style>]]>c",
	  "a<style>]] >b</style>c" },

	/* Treat form feed as HTML whitespace. */
	{ "<script\f>hidden</script><p>visible</p>", "visible " },
	{ "<style\f>hidden</style><p>visible</p>", "visible " },
	{ "<blockquote\f>hidden</blockquote><p>visible</p>",
	  "visible " },

	/* Quotes outside quoted attribute values must not swallow text. */
	{ "<p title=\"x\"\">visible</p>", "visible " },
	{ "<p title='x''>visible</p>", "visible " },
	{ "<p title=x\"y>visible</p>", "visible " },
	{ "<p title=x'y>visible</p>", "visible " },
	{ "<p title=x=y\"z>visible</p>", "visible " },
	{ "<p title=\"x\"\"><b>visible</b><i>second</i></p>",
	  "visible second " },
	{ "<p title = \"a>b\">visible</p>", "visible " },
	{ "<p title='a>b'>visible</p>", "visible " },
	{ "<p title=x=y>visible</p>", "visible " },
	{ "<p title=x class=\"a>b\">visible</p>", "visible " },
	{ "<!DOCTYPE html PUBLIC \"a>b\" \"c\"><p>visible</p>",
	  "visible " },
	/* Keep declaration handling local to the declaration itself. */
	{ "<!DOCTYPE html PUBLIC \"a>b\" \"c\">"
	  "<p title=x\"y>visible</p>", "visible " },
	{ "<?example \"a>b\"?><p title=x\"y>visible</p>", "visible " },
	/* Skip the leading slash before parsing the end tag's name. */
	{ "<p>first</custom=\"x>second</p>", "first second " },
	{ "<p title=\"hidden\">visible</p>", "visible " },
	{ "<p title=\f\"a>b\">visible</p>", "visible " },
	{ "<p title=x\fclass=\"a>b\">visible</p>", "visible " },
	/* Distinguish attribute names, tag names, and value starts. */
	{ "<p =\"x>visible</p>", "visible " },
	{ "<custom=\"x>visible</custom>", "visible " },
	{ "<p title=\"x\"class=\"a>b\">visible</p>", "visible " },
	{ "<p title=x/y class=\"a>b\">visible</p>", "visible " },
	{ "<p title \t =\n 'a>b'>visible</p>", "visible " },
	{ "<p title=>visible</p>", "visible " },
	{ "<p checked title=\"a>b\">visible</p>", "visible " },
	{ "<p checked ' title=\"a>b\">visible</p>", "visible " },

	/* Backslashes are literal in HTML attributes. */
	{ "<p title=\"x\\\">visible</p>", "visible " },
	{ "<p title='x\\'>visible</p>", "visible " },
	{ "<p title=\"a>b\\\"><b>visible</b>", "visible " },
	{ "<p title='a>b\\'><b>visible</b>", "visible " },
	/* Preserve the existing declaration handling. */
	{ "<!DOCTYPE html PUBLIC \"a\\\">b\" \"c\"><p>visible</p>",
	  "visible " },
	/* Preserve legacy single-quoted declaration escapes. */
	{ "<!DOCTYPE html PUBLIC 'a\\'>b' 'c'><p>visible</p>",
	  "visible " },
	/* Keep declaration escapes local to the declaration itself. */
	{ "<?example \"a\\\">b\"?><p title='x\\'>visible</p>",
	  "visible " },
	/* Backslashes inside quoted values must not expose attribute text. */
	{ "<p title=\"a\\b>hidden\">visible</p>", "visible " },

	{ "a<foo", "a" },
	{ "a<blockquote", "a" },
	{ "a<blockquote>foo</blockquote", "a " },
	{ "a<", "a" },
	{ "a<![CDATA[b", "ab" },
	{ "a<![CDATA[b]]", "ab" },
	{ "a&#228;", "a\xC3\xA4" },
	{ "a&#xe4;", "a\xC3\xA4" },
	{ "&#8364;", "\xE2\x82\xAC" },
	{ "&#deee;", "" }, // invalid codepoint
};

static const char *test_blockquote_input[] = {
	"a<blockquote>b<blockquote><blockquote>c</blockquote>d</blockquote>e</blockquote>f",
	"a&amp;<blockquote>b&amp;<blockquote>&amp;<blockquote>&amp;c</blockquote>d&amp;</blockquote>&amp;e</blockquote>f&amp;",
	NULL
};

static const char *test_blockquote_output[] = {
	"a\n> b\n> \n> c\n> d\n> e\nf",
	"a&\n> b&\n> &\n> &c\n> d&\n> &e\nf&",
	NULL
};

static void test_mail_html2text(void)
{
	string_t *str = t_str_new(128);
	struct mail_html2text *ht;
	unsigned int i, j;

	test_begin("mail_html2text()");
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		ht = mail_html2text_init(MAIL_HTML2TEXT_FLAG_SKIP_QUOTED);
		for (j = 0; tests[i].input[j] != '\0'; j++) {
			unsigned char c = tests[i].input[j];
			mail_html2text_more(ht, &c, 1, str);
		}
		test_assert_idx(strcmp(str_c(str), tests[i].output) == 0, i);
		mail_html2text_deinit(&ht);
		str_truncate(str, 0);
	}

	/* test without skipping quoted */
	for (unsigned int i = 0; test_blockquote_input[i] != NULL; i++) {
		str_truncate(str, 0);
		ht = mail_html2text_init(0);
		mail_html2text_more(ht, (const void *)test_blockquote_input[i],
				    strlen(test_blockquote_input[i]), str);
		test_assert_idx(strcmp(str_c(str), test_blockquote_output[i]) == 0, i);
		mail_html2text_deinit(&ht);
	}

	test_end();
}

static void test_mail_html2text_random(void)
{
	string_t *str = t_str_new(128);
	struct mail_html2text *ht;

	test_begin("mail_html2text() random");
	for (unsigned int i = 0; i < 1000; i++) {
		char valid_chars[] = { '0', 'a', '<', '>', '&', ';', '\\', '\'', '"', '/' };
		unsigned char s[2];

		ht = mail_html2text_init(0);
		for (unsigned int i = 0; i < 100; i++) {
			s[0] = valid_chars[i_rand_limit(N_ELEMENTS(valid_chars))];
			s[1] = valid_chars[i_rand_limit(N_ELEMENTS(valid_chars))];
			mail_html2text_more(ht, s, i_rand_minmax(1, 2), str);
		}
		mail_html2text_deinit(&ht);
		str_truncate(str, 0);
	}
	test_end();
}

static void
test_mail_html2text_output_reset_one(const char *input, const char *output,
				     enum mail_html2text_flags flags,
				     unsigned int idx)
{
	string_t *str = t_str_new(128), *out = t_str_new(16);
	struct mail_html2text *ht;
	unsigned int i;

	ht = mail_html2text_init(flags);
	for (i = 0; input[i] != '\0'; i++) {
		unsigned char c = input[i];

		str_truncate(out, 0);
		mail_html2text_more(ht, &c, 1, out);
		str_append_str(str, out);
	}
	test_assert_strcmp_idx(str_c(str), output, idx);
	mail_html2text_deinit(&ht);
}

static void test_mail_html2text_output_reset(void)
{
	unsigned int i;

	/* Feed the input a byte at a time, emptying the output buffer between
	   the calls (like message-snippet does). The output must be the same
	   as when it's accumulated into the same buffer. */
	test_begin("mail_html2text() output buffer reset");
	for (i = 0; i < N_ELEMENTS(tests); i++) {
		test_mail_html2text_output_reset_one(tests[i].input,
			tests[i].output, MAIL_HTML2TEXT_FLAG_SKIP_QUOTED, i);
	}
	for (i = 0; test_blockquote_input[i] != NULL; i++) {
		test_mail_html2text_output_reset_one(test_blockquote_input[i],
			test_blockquote_output[i], 0, i);
	}
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_html2text,
		test_mail_html2text_random,
		test_mail_html2text_output_reset,
		NULL
	};
	return test_run(test_functions);
}
