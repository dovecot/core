/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "ioloop.h"
#include "istream.h"
#include "write-full.h"
#include "mail-namespace.h"
#include "mailbox-list-iter.h"
#include "mail-index.h"
#include "list/mailbox-list-index.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "test-mail-storage-common.h"

#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>

static const struct test_globals {
	const char *str;
	time_t timestamp;
	bool utc;
} human_timestamp_tests[] = {
	/* ISO */
	{ "2022-01-21", 1642723200, TRUE },
	/* IMAP date */
	{ "21-Jan-2022", 1642723200, FALSE },
	/* IMAP datetime */
	{ "21-Jan-2022 10:00:00 +0300", 1642723200 + 7*3600, TRUE },
	/* UNIX timestamp */
	{ "1642723200", 1642723200, TRUE },
};

static void test_init_storage(struct mail_storage *storage_r)
{
	i_zero(storage_r);
	storage_r->user = t_new(struct mail_user, 1);
	storage_r->user->event = event_create(NULL);
	storage_r->event = event_create(storage_r->user->event);
}

static void test_deinit_storage(struct mail_storage *storage)
{
	mail_storage_clear_error(storage);
	if (array_is_created(&storage->error_stack)) {
		mail_storage_clear_error(storage);
		i_assert(array_count(&storage->error_stack) == 0);
		array_free(&storage->error_stack);
	}
	event_unref(&storage->event);
	event_unref(&storage->user->event);
}

static void test_mail_storage_errors(void)
{
	/* NOTE: keep in sync with test-mailbox-list.c */
	struct mail_storage storage;
	enum mail_error mail_error;
	const char *errstr, *errstr_suffix = "";

	test_begin("mail storage errors");
	test_init_storage(&storage);

	/* try a regular error */
	mail_storage_set_error(&storage, MAIL_ERROR_PERM, "error1");
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "error1") == 0);
	test_assert(mail_error == MAIL_ERROR_PERM);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "error1") == 0);
	test_assert(mail_error == MAIL_ERROR_PERM);
	test_assert(!storage.last_error_is_internal);

	/* set the error to itself */
	mail_storage_set_error(&storage, MAIL_ERROR_PARAMS,
		mail_storage_get_last_error(&storage, &mail_error));
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "error1") == 0);
	test_assert(mail_error == MAIL_ERROR_PARAMS);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "error1") == 0);
	test_assert(mail_error == MAIL_ERROR_PARAMS);
	test_assert(!storage.last_error_is_internal);

	/* clear the error - asking for it afterwards is a bug */
	mail_storage_clear_error(&storage);
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "BUG: Unknown internal error") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "BUG: Unknown internal error") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(!storage.last_error_is_internal);

	/* set internal error in preparation for the next test */
	test_expect_error_string("critical0");
	mail_storage_set_critical(&storage, "critical0");
	test_expect_no_more_errors();
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "critical0") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(storage.last_error_is_internal);

	/* internal error without specifying what it is. this needs to clear
	   the previous internal error. */
	mail_storage_set_internal_error(&storage);
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strstr(mail_storage_get_last_internal_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(!storage.last_error_is_internal);

	/* proper internal error */
	test_expect_error_string("critical1");
	mail_storage_set_critical(&storage, "critical1");
	test_expect_no_more_errors();
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "critical1") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(storage.last_error_is_internal);

	/* use it in the following internal error */
	test_expect_error_string("critical2: critical1");
	mail_storage_set_critical(&storage, "critical2: %s",
		mail_storage_get_last_internal_error(&storage, &mail_error));
	test_expect_no_more_errors();
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "critical2: critical1") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(storage.last_error_is_internal);

	/* use the previous non-internal error as part of the internal error */
	test_expect_error_string("critical3: "MAIL_ERRSTR_CRITICAL_MSG);
	mail_storage_set_critical(&storage, "critical3: %s",
		mail_storage_get_last_error(&storage, &mail_error));
	test_expect_no_more_errors();
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	errstr = mail_storage_get_last_internal_error(&storage, &mail_error);
	test_assert(str_begins(errstr, "critical3: ", &errstr_suffix));
	test_assert(strstr(errstr_suffix, MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(storage.last_error_is_internal);

	/* clear the error again and check that all is as expected */
	mail_storage_clear_error(&storage);
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "BUG: Unknown internal error") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "BUG: Unknown internal error") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(!storage.last_error_is_internal);

	/* use internal error as a regular error (although that really
	   shouldn't be done) */
	test_expect_error_string("critical4");
	mail_storage_set_critical(&storage, "critical4");
	mail_storage_set_error(&storage, MAIL_ERROR_PARAMS,
		mail_storage_get_last_internal_error(&storage, &mail_error));
	test_expect_no_more_errors();
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "critical4") == 0);
	test_assert(mail_error == MAIL_ERROR_PARAMS);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "critical4") == 0);
	test_assert(mail_error == MAIL_ERROR_PARAMS);
	test_assert(!storage.last_error_is_internal);

	test_deinit_storage(&storage);
	test_end();
}

static void test_mail_storage_last_error_push_pop(void)
{
	/* NOTE: keep in sync with test-mailbox-list.c */
	struct mail_storage storage;
	enum mail_error mail_error;

	test_begin("mail_storage_last_error_push/pop()");
	test_init_storage(&storage);

	/* regular error 1 */
	mail_storage_set_error(&storage, MAIL_ERROR_PERM, "regular error 1");
	mail_storage_last_error_push(&storage);

	/* critical error 1 */
	test_expect_error_string("critical error 1");
	mail_storage_set_critical(&storage, "critical error 1");
	test_expect_no_more_errors();
	mail_storage_last_error_push(&storage);

	/* regular error 2 */
	mail_storage_set_error(&storage, MAIL_ERROR_PARAMS, "regular error 2");
	mail_storage_last_error_push(&storage);

	/* critical error 2 */
	test_expect_error_string("critical error 2");
	mail_storage_set_critical(&storage, "critical error 2");
	test_expect_no_more_errors();
	mail_storage_last_error_push(&storage);

	/* -- clear all errors -- */
	mail_storage_clear_error(&storage);

	/* critical error 2 pop */
	mail_storage_last_error_pop(&storage);
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "critical error 2") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(storage.last_error_is_internal);

	/* regular error 2 pop */
	mail_storage_last_error_pop(&storage);
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "regular error 2") == 0);
	test_assert(mail_error == MAIL_ERROR_PARAMS);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "regular error 2") == 0);
	test_assert(mail_error == MAIL_ERROR_PARAMS);
	test_assert(!storage.last_error_is_internal);

	/* critical error 1 pop */
	mail_storage_last_error_pop(&storage);
	test_assert(strstr(mail_storage_get_last_error(&storage, &mail_error),
			   MAIL_ERRSTR_CRITICAL_MSG) != NULL);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "critical error 1") == 0);
	test_assert(mail_error == MAIL_ERROR_TEMP);
	test_assert(storage.last_error_is_internal);

	/* regular error 1 pop */
	mail_storage_last_error_pop(&storage);
	test_assert(strcmp(mail_storage_get_last_error(&storage, &mail_error),
			   "regular error 1") == 0);
	test_assert(mail_error == MAIL_ERROR_PERM);
	test_assert(strcmp(mail_storage_get_last_internal_error(&storage, &mail_error),
			   "regular error 1") == 0);
	test_assert(mail_error == MAIL_ERROR_PERM);
	test_assert(!storage.last_error_is_internal);

	test_deinit_storage(&storage);
	test_end();
}

struct mailbox_verify_test_cases {
	char ns_sep;
	char list_sep;
	const char *box;
	int ret;
} test_cases[] = {
	{ '\0', '\0', "INBOX", 0 },
	{ '/', '/', ".DUMPSTER", 0 },
	{ '\0', '\0', "DUMPSTER", 0 },
	{ '\0', '\0', "~DUMPSTER", -1 },
	{ '/', '.', "INBOX/INBOX", 0 },
	{ '/', '/', "INBOX/INBOX", 0 },
	{ '.', '.', "INBOX/INBOX", 0 },
	{ '.', '/', "INBOX/INBOX", -1 },
	{ '\0', '\0', "/etc/passwd", -1 },
	{ '.', '.', "foo.bar", 0 },
	{ '/', '.', "foo.bar", -1 },
	{ '.', '/', "foo.bar", 0 },
	{ '/', '/', "foo.bar", 0 },
	{ '/', '\0', "/foo", -1 },
	{ '/', '\0', "foo/", -1 },
	{ '/', '\0', "foo//bar", -1 },
	{ '.', '/', "/foo", -1 },
	{ '.', '/', "foo/", -1 },
	{ '.', '/', "foo//bar", -1 },
	{ '.', '.', ".foo", -1 },
	{ '.', '.', "foo.", -1 },
	{ '.', '.', "foo..bar", -1 },
	{ '.', '/', ".foo", -1 },
	{ '.', '/', "foo.", -1 },
	{ '.', '/', "foo..bar", -1 },
	{ '.', '/', "/", -1 },
	{ '.', '.', ".", -1 },
	{ '/', '\0', "/", -1 },
	{ '\0', '/', "/", -1 },
	{ '\0', '\0', "", -1 },
};

struct mailbox_verify_test_cases layout_index_test_cases[] = {
	{ '\0', '\0', "INBOX", 0 },
	{ '/', '/', ".DUMPSTER", 0 },
	{ '\0', '\0', "DUMPSTER", 0 },
	{ '\0', '\0', "~DUMPSTER", 0 },
	{ '\0', '\0', "^DUMPSTER", 0 },
	{ '\0', '\0', "%DUMPSTER", 0 },
	{ '/', '.', "INBOX/INBOX", 0 },
	{ '/', '/', "INBOX/INBOX", 0 },
	{ '.', '.', "INBOX/INBOX", 0 },
	{ '.', '/', "INBOX/INBOX", -1 },
	{ '/', '\0', "/etc/passwd", -1 },
	{ '.', '\0', "/etc/passwd", 0 },
	{ '.', '.', "foo.bar", 0 },
	{ '/', '.', "foo.bar", -1 },
	{ '.', '/', "foo.bar", 0 },
	{ '/', '/', "foo.bar", 0 },
	{ '/', '\0', "/foo", -1 },
	{ '/', '\0', "foo/", -1 },
	{ '/', '\0', "foo//bar", -1 },
	{ '.', '/', "/foo", -1 },
	{ '.', '/', "foo/", -1 },
	{ '.', '/', "foo//bar", -1 },
	{ '.', '.', ".foo", -1 },
	{ '.', '.', "foo.", -1 },
	{ '.', '.', "foo..bar", -1 },
	{ '.', '/', ".foo", -1 },
	{ '.', '/', "foo.", -1 },
	{ '.', '/', "foo..bar", -1 },
	{ '.', '/', "/", -1 },
	{ '.', '.', ".", -1 },
	{ '/', '\0', "/", -1 },
	{ '\0', '/', "/", -1 },
	{ '\0', '\0', "", -1 },
};

static void
test_mailbox_verify_name_one(struct mailbox_verify_test_cases *test_case,
			     struct mail_namespace *ns,
			     size_t i)
{
	struct mailbox *box;
	int ret;

	box = mailbox_alloc(ns->list, test_case->box, 0);
	ret = mailbox_verify_name(box);
#ifdef DEBUG
	if (ret != test_case->ret) {
		i_debug("%c == %c %c == %c",
			test_case->ns_sep, mail_namespace_get_sep(ns),
			test_case->list_sep, mailbox_list_get_hierarchy_sep(ns->list));
		const char *error = "should have failed";
		if (ret < 0)
			error = mailbox_get_last_error(box, NULL);
		i_debug("Failed test for mailbox %s: %s", test_case->box, error);
	}
#endif
	test_assert_idx(ret == test_case->ret, i);

	/* Cannot rename to INBOX */
	if (strcmp(test_case->box, "INBOX") == 0) {
		ret = mailbox_create(box, NULL, FALSE);
		test_assert_idx(ret == 0, i);
		mailbox_delete(box);
		mailbox_free(&box);
		return;
	}

	struct mailbox *src = mailbox_alloc(ns->list, "RENAME", 0);
	enum mailbox_existence exists;
	/* check if the mailbox exists */
	ret = mailbox_exists(src, FALSE, &exists);
	test_assert_idx(ret == 0, i);
	if (ret != 0) {
		mailbox_free(&box);
		mailbox_free(&src);
		return;
	}
	if (exists == MAILBOX_EXISTENCE_NONE)
		(void)mailbox_create(src, NULL, FALSE);
	ret = mailbox_rename(src, box);
	#ifdef DEBUG
        if (ret != test_case->ret) {
                i_debug("%c == %c %c == %c",
                        test_case->ns_sep, mail_namespace_get_sep(ns),
                        test_case->list_sep, mailbox_list_get_hierarchy_sep(ns->list));
                const char *error = "should have failed";
                if (ret < 0)
                        error = mailbox_get_last_error(box, NULL);
                i_debug("Failed test for mailbox %s: %s", test_case->box, error);
        }
#endif
	test_assert_idx(ret == test_case->ret, i);
	mailbox_delete(box);
	mailbox_free(&box);
	mailbox_free(&src);
}

static void
test_mailbox_verify_name_continue(struct mailbox_verify_test_cases *test_cases,
				  size_t ncases, struct test_mail_storage_ctx *ctx)
{
	struct mail_namespace *ns =
		mail_namespace_find_inbox(ctx->user->namespaces);

	for(size_t i = 0; i < ncases; i++) {
		if ((test_cases[i].ns_sep != '\0' &&
		    (test_cases[i].ns_sep != mail_namespace_get_sep(ns))) ||
		    (test_cases[i].list_sep != '\0' &&
		     test_cases[i].list_sep != mailbox_list_get_hierarchy_sep(ns->list)))
			continue;
		test_mailbox_verify_name_one(&test_cases[i], ns, i);
	}
}

static void
test_mailbox_verify_name_driver_slash(const char *driver,
				      const char *mailbox_list_layout,
				      struct test_mail_storage_ctx *ctx)
{
	const char *layout_option =
		mailbox_list_layout[0] == '\0' ? NULL :
		t_strdup_printf("mailbox_list_layout=%s", mailbox_list_layout);
	const char *const ns2[] = {
		"namespace+=subspace",
		"namespace/subspace/separator=/",
		"namespace/subspace/prefix=SubSpace/",
		"namespace/subspace/mail_path=~/subspace",
		layout_option,
		NULL
	};
	struct test_mail_storage_settings set = {
		.driver = driver,
		.hierarchy_sep = "/",
		.extra_input = ns2,
	};
	test_mail_storage_init_user(ctx, &set);

	if (strcmp(mailbox_list_layout, "index") == 0)
		test_mailbox_verify_name_continue(layout_index_test_cases, N_ELEMENTS(layout_index_test_cases), ctx);
	else
		test_mailbox_verify_name_continue(test_cases, N_ELEMENTS(test_cases), ctx);

	test_mail_storage_deinit_user(ctx);
}

static void
test_mailbox_verify_name_driver_dot(const char *driver,
				    const char *mailbox_list_layout,
				    struct test_mail_storage_ctx *ctx)
{
	const char *layout_option =
		mailbox_list_layout[0] == '\0' ? NULL :
		t_strdup_printf("mailbox_list_layout=%s", mailbox_list_layout);
	const char *const ns2[] = {
		"namespace+=subspace",
		"namespace/subspace/separator=.",
		"namespace/subspace/prefix=SubSpace.",
		"namespace/subspace/mail_path=~/subspace",
		layout_option,
		NULL
	};
	struct test_mail_storage_settings set = {
		.driver = driver,
		.hierarchy_sep = ".",
		.extra_input = ns2,
	};
	test_mail_storage_init_user(ctx, &set);

	if (strcmp(mailbox_list_layout, "index") == 0)
		test_mailbox_verify_name_continue(layout_index_test_cases, N_ELEMENTS(layout_index_test_cases), ctx);
	else
		test_mailbox_verify_name_continue(test_cases, N_ELEMENTS(test_cases), ctx);

	test_mail_storage_deinit_user(ctx);
}

static void test_mailbox_verify_name(void)
{
	struct {
		const char *name;
		const char *driver;
		const char *mailbox_list_layout;
	} test_cases[] = {
		{ "mbox", "mbox", "" },
		{ "mbox mailbox_list_layout=fs", "mbox", "fs" },
		{ "mbox mailbox_list_layout=index", "mbox", "index" },
		{ "maildir mailbox_list_layout=index", "maildir", "index" },
		{ "sdbox", "sdbox", "" },
		{ "sdbox mailbox_list_layout=fs", "sdbox", "fs" },
		{ "sdbox mailbox_list_layout=index", "sdbox", "index" },
		{ "mdbox", "mdbox", "" },
		{ "mdbox mailbox_list_layout=fs", "mdbox", "fs" },
		{ "mdbox mailbox_list_layout=index", "mdbox", "index" },
	};
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();

	for(unsigned int i = 0; i < N_ELEMENTS(test_cases); i++) T_BEGIN {
		test_begin(t_strdup_printf("mailbox_verify_name (%s SEP=.)", test_cases[i].name));
		test_mailbox_verify_name_driver_dot(test_cases[i].driver,
			test_cases[i].mailbox_list_layout, ctx);
		test_end();
		test_begin(t_strdup_printf("mailbox_verify_name (%s SEP=/)", test_cases[i].name));
		test_mailbox_verify_name_driver_slash(test_cases[i].driver,
			test_cases[i].mailbox_list_layout, ctx);
		test_end();
	} T_END;

	test_mail_storage_deinit(&ctx);
}

static void test_mailbox_list_maildir_continue(struct test_mail_storage_ctx *ctx)
{
	struct mailbox_verify_test_cases test_cases[] = {
		{ '\0', '\0', "INBOX", 0 },
		{ '/', '/', ".DUMPSTER", 0 },
		{ '\0', '\0', "DUMPSTER", 0 },
		{ '\0', '\0', "~DUMPSTER", -1 },
		{ '\0', '/', "INBOX/new", -1 },
		{ '\0', '/', "INBOX/cur", -1 },
		{ '\0', '/', "INBOX/tmp", -1 },
		{ '\0', '\0', "/etc/passwd", -1 },
		{ '\0', '/', "SubSpace/new", -1 },
		{ '\0', '/', "SubSpace/cur", -1 },
		{ '\0', '/', "SubSpace/tmp", -1 },
		{ '.', '/', "INBOX.new", -1 },
		{ '.', '/', "INBOX.cur", -1 },
		{ '.', '/', "INBOX.tmp", -1 },
		{ '.', '/', "SubSpace.new", -1 },
		{ '.', '/', "SubSpace.cur", -1 },
		{ '.', '/', "SubSpace.tmp", -1 },
		{ '/', '.', "INBOX/INBOX", 0 },
		{ '/', '/', "INBOX/INBOX", 0 },
		{ '.', '.', "INBOX/INBOX", -1 },
		{ '.', '/', "INBOX/INBOX", -1 },
		{ '.', '.', "foo.bar", 0 },
		{ '/', '.', "foo.bar", -1 },
		{ '.', '/', "foo.bar", 0 },
		{ '/', '/', "foo.bar", 0 },
		{ '/', '\0', "/foo", -1 },
		{ '/', '\0', "foo/", -1 },
		{ '/', '\0', "foo//bar", -1 },
		{ '.', '/', "/foo", -1 },
		{ '.', '/', "foo/", -1 },
		{ '.', '/', "foo//bar", -1 },
		{ '.', '.', ".foo", -1 },
		{ '.', '.', "foo.", -1 },
		{ '.', '.', "foo..bar", -1 },
		{ '.', '/', ".foo", -1 },
		{ '.', '/', "foo.", -1 },
		{ '.', '/', "foo..bar", -1 },
		{ '.', '/', "/", -1 },
		{ '.', '.', ".", -1 },
		{ '/', '\0', "/", -1 },
		{ '\0', '/', "/", -1 },
		{ '\0', '\0', "", -1 },
	};

	test_mailbox_verify_name_continue(test_cases, N_ELEMENTS(test_cases), ctx);
}

static void test_mailbox_list_maildir_init(struct test_mail_storage_ctx *ctx,
					   const char *mailbox_list_layout,
					   const char *sep)
{
	const char *error ATTR_UNUSED;
	const char *layout_option =
		mailbox_list_layout[0] == '\0' ? NULL :
		t_strdup_printf("mailbox_list_layout=%s", mailbox_list_layout);
	const char *const ns2[] = {
		"namespace+=subspace",
		t_strdup_printf("namespace/subspace/separator=%s", sep),
		t_strdup_printf("namespace/subspace/prefix=SubSpace%s", sep),
		layout_option,
		NULL
	};

	struct test_mail_storage_settings set = {
		.driver = "maildir",
		.hierarchy_sep = sep,
		.extra_input = ns2,
	};
	test_mail_storage_init_user(ctx, &set);
	test_mailbox_list_maildir_continue(ctx);

	struct mail_namespace *ns =
		mail_namespace_find_prefix(ctx->user->namespaces,
					   t_strdup_printf("SubSpace%s", sep));

	struct mailbox *box = mailbox_alloc(ns->list, "SubSpace", 0);
	int ret = mailbox_verify_name(box);
	test_assert(ret == 0);
#ifdef DEBUG
	if (ret < 0) {
		error = mailbox_get_last_error(box, NULL);
		i_debug("Failed test for mailbox %s: %s",
			mailbox_get_vname(box), error);
	}
#endif
	mailbox_free(&box);
	box = mailbox_alloc(ns->list, t_strdup_printf("SubSpace%sInner", sep), 0);
	ret = mailbox_verify_name(box);
	test_assert(ret == 0);
#ifdef DEBUG
	if (ret < 0) {
		error = mailbox_get_last_error(box, NULL);
		i_debug("Failed test for mailbox %s: %s",
			mailbox_get_vname(box), error);
	}
#endif
	mailbox_free(&box);

	test_mail_storage_deinit_user(ctx);
}

static void test_mailbox_list_maildir(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();

	test_begin("mailbox_verify_name (maildir separator=.)");
	test_mailbox_list_maildir_init(ctx, "", ".");
	test_end();

	test_begin("mailbox_verify_name (maildir separator=/)");
	test_mailbox_list_maildir_init(ctx, "", "/");
	test_end();

	test_begin("mailbox_verify_name (maildir separator=. mailbox_list_layout=fs)");
	test_mailbox_list_maildir_init(ctx, "fs", ".");
	test_end();

	test_begin("mailbox_verify_name (maildir separator=/ mailbox_list_layout=fs)");
	test_mailbox_list_maildir_init(ctx, "fs", "/");
	test_end();

	test_mail_storage_deinit(&ctx);
}

static void test_mailbox_list_mbox(void)
{
	struct test_mail_storage_ctx *ctx;
	struct mailbox_verify_test_cases test_case;
	struct mail_namespace *ns;

	test_begin("mailbox_list_mbox");

	ctx = test_mail_storage_init();

	/* check that .lock cannot be used */
	struct test_mail_storage_settings set = {
		.driver = "mbox",
		.hierarchy_sep = ".",
	};
	test_mail_storage_init_user(ctx, &set);

	test_case.list_sep = '/';
	test_case.ns_sep = '.';
	test_case.box = "INBOX/.lock";
	test_case.ret = -1;

	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	test_mailbox_verify_name_one(&test_case, ns, 0);

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);

	test_end();
}

static void test_mailbox_invalid_utf8_name(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	struct test_mail_storage_settings set = {
		.driver = "maildir",
		.hierarchy_sep = ".",
	};
	struct mail_namespace *ns;

	test_begin("mailbox lookups with invalid UTF-8 name");
	test_mail_storage_init_user(ctx, &set);

	ns = mail_namespace_find(ctx->user->namespaces, "foo\xff");
	test_assert(ns != NULL);
	test_assert(ns == mail_namespace_find_inbox(ctx->user->namespaces));

	/* "foo\xff" must not alias the existing "foo\xEF\xBF\xBD" */
	struct mailbox *real = mailbox_alloc(ns->list, "foo\xEF\xBF\xBD", 0);
	struct mailbox *box = mailbox_alloc(ns->list, "foo\xff", 0);
	struct mailbox *other = mailbox_alloc(ns->list, "other", 0);
	enum mailbox_existence existence;
	enum mail_error error_code;

	test_assert_cmp(mailbox_create(real, NULL, FALSE), ==, 0);

	test_assert_cmp(mailbox_open(box), <, 0);
	(void)mailbox_get_last_error(box, &error_code);
	test_assert_cmp(error_code, ==, MAIL_ERROR_PARAMS);
	test_assert_cmp(mailbox_create(box, NULL, FALSE), <, 0);
	(void)mailbox_get_last_error(box, &error_code);
	test_assert_cmp(error_code, ==, MAIL_ERROR_PARAMS);
	test_assert_cmp(mailbox_exists(box, FALSE, &existence), <, 0);
	test_assert_cmp(mailbox_rename(real, box), <, 0);
	test_assert_cmp(mailbox_rename(box, other), <, 0);

	test_assert_cmp(mailbox_exists(real, FALSE, &existence), ==, 0);
	test_assert_cmp(existence, ==, MAILBOX_EXISTENCE_SELECT);
	test_assert_cmp(mailbox_exists(other, FALSE, &existence), ==, 0);
	test_assert_cmp(existence, ==, MAILBOX_EXISTENCE_NONE);
	mailbox_free(&other);
	mailbox_free(&box);
	mailbox_free(&real);

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void test_subscriptions_invalid_utf8(void)
{
	static const char subscriptions[] = "foo\xff\nbar\n";
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	struct test_mail_storage_settings set = {
		.driver = "maildir",
		.hierarchy_sep = ".",
	};
	struct mailbox_list_iterate_context *iter;
	const struct mailbox_info *info;
	const char *path;
	unsigned int count = 0;
	int fd;

	test_begin("subscriptions file with invalid UTF-8 name");
	/* an error for the invalid name and a warning for removing it */
	test_expect_errors(2);
	test_mail_storage_init_user(ctx, &set);

	path = t_strdup_printf("%s%s/subscriptions", ctx->home_root, "testuser");
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	if (write_full(fd, subscriptions, sizeof(subscriptions) - 1) < 0)
		i_fatal("write(%s) failed: %m", path);
	i_close_fd(&fd);

	iter = mailbox_list_iter_init(ctx->user->namespaces->list, "*",
				      MAILBOX_LIST_ITER_SELECT_SUBSCRIBED |
				      MAILBOX_LIST_ITER_RETURN_NO_FLAGS);
	while ((info = mailbox_list_iter_next(iter)) != NULL) {
		test_assert_strcmp(info->vname, "bar");
		count++;
	}
	test_assert(mailbox_list_iter_deinit(&iter) == 0);
	test_assert(count == 1);

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void test_mailbox_get_guid(struct mail_namespace *ns,
				  const char *vname, guid_128_t guid_r)
{
	struct mailbox *box = mailbox_alloc(ns->list, vname, 0);
	struct mailbox_metadata metadata;

	if (mailbox_get_metadata(box, MAILBOX_METADATA_GUID, &metadata) < 0) {
		test_failed(t_strdup_printf("mailbox_get_metadata(%s) failed",
					    vname));
		guid_128_empty(guid_r);
	} else {
		memcpy(guid_r, metadata.guid, GUID_128_SIZE);
	}
	mailbox_free(&box);
}

static void test_mailbox_rename_create_guid(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	const char *const input[] = { "mailbox_list_index=yes", NULL };
	const struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.extra_input = input,
	};
	const struct test_mail_storage_settings reopen_set = {
		.driver = "sdbox",
		.extra_input = input,
		.keep_home = TRUE,
	};
	struct mail_namespace *ns;
	struct mailbox *box, *dest;
	guid_128_t guid_p, guid_q;

	test_begin("mailbox CREATE after RENAME gets a new GUID");
	test_mail_storage_init_user(ctx, &set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);

	/* CREATE p, RENAME p q, CREATE p without a list index refresh
	   between them */
	box = mailbox_alloc(ns->list, "p", 0);
	test_assert_cmp(mailbox_create(box, NULL, FALSE), ==, 0);
	dest = mailbox_alloc(ns->list, "q", 0);
	test_assert_cmp(mailbox_rename(box, dest), ==, 0);
	mailbox_free(&dest);
	mailbox_free(&box);
	box = mailbox_alloc(ns->list, "p", 0);
	test_assert_cmp(mailbox_create(box, NULL, FALSE), ==, 0);
	mailbox_free(&box);

	/* the GUIDs come from the mailbox list index without opening
	   the mailboxes */
	test_mail_storage_deinit_user(ctx);
	test_mail_storage_init_user(ctx, &reopen_set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	test_mailbox_get_guid(ns, "p", guid_p);
	test_mailbox_get_guid(ns, "q", guid_q);
	test_assert(!guid_128_is_empty(guid_p));
	test_assert(!guid_128_is_empty(guid_q));
	test_assert(!guid_128_equals(guid_p, guid_q));

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void test_mailbox_rename_ns_refill_guid(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	const char *const ns2[] = {
		"namespace+=subspace",
		"namespace/subspace/separator=/",
		"namespace/subspace/prefix=SubSpace/",
		"namespace/subspace/mail_path=~/subspace",
		"mailbox_list_index=yes",
		NULL
	};
	const struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = ns2,
	};
	const struct test_mail_storage_settings reopen_set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = ns2,
		.keep_home = TRUE,
	};
	struct mail_namespace *ns;
	struct mailbox *box, *dest;
	guid_128_t guid_c1, guid_c2;

	test_begin("mailbox RENAME from another namespace to a renamed name");
	test_mail_storage_init_user(ctx, &set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);

	/* CREATE c1, CREATE SubSpace/x, RENAME c1 c2, RENAME SubSpace/x c1
	   without a list index refresh between them */
	box = mailbox_alloc(ns->list, "c1", 0);
	test_assert_cmp(mailbox_create(box, NULL, FALSE), ==, 0);
	mailbox_free(&box);
	struct mail_namespace *ns_sub =
		mail_namespace_find_prefix(ctx->user->namespaces, "SubSpace/");
	box = mailbox_alloc(ns_sub->list, "SubSpace/x", 0);
	test_assert_cmp(mailbox_create(box, NULL, FALSE), ==, 0);
	mailbox_free(&box);

	box = mailbox_alloc(ns->list, "c1", 0);
	dest = mailbox_alloc(ns->list, "c2", 0);
	test_assert_cmp(mailbox_rename(box, dest), ==, 0);
	mailbox_free(&dest);
	mailbox_free(&box);
	box = mailbox_alloc(ns_sub->list, "SubSpace/x", 0);
	dest = mailbox_alloc(ns->list, "c1", 0);
	test_assert_cmp(mailbox_rename(box, dest), ==, 0);
	mailbox_free(&dest);
	mailbox_free(&box);

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_init_user(ctx, &reopen_set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	test_mailbox_get_guid(ns, "c1", guid_c1);
	test_mailbox_get_guid(ns, "c2", guid_c2);
	test_assert(!guid_128_is_empty(guid_c1));
	test_assert(!guid_128_is_empty(guid_c2));
	test_assert(!guid_128_equals(guid_c1, guid_c2));

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void test_mailbox_create_name(struct mail_namespace *ns,
				     const char *vname)
{
	struct mailbox *box = mailbox_alloc(ns->list, vname, 0);

	test_assert_cmp(mailbox_create(box, NULL, FALSE), ==, 0);
	mailbox_free(&box);
}

static void test_mailbox_rename_name(struct mail_namespace *ns,
				     const char *old_vname,
				     const char *new_vname)
{
	struct mailbox *box = mailbox_alloc(ns->list, old_vname, 0);
	struct mailbox *dest = mailbox_alloc(ns->list, new_vname, 0);

	test_assert_cmp(mailbox_rename(box, dest), ==, 0);
	mailbox_free(&dest);
	mailbox_free(&box);
}

/* Reopen the user and list the mailboxes to sync the list index */
static struct mail_namespace *
test_mailbox_list_reopen_sync(struct test_mail_storage_ctx *ctx,
			      const struct test_mail_storage_settings *set)
{
	struct mailbox_list_iterate_context *iter;
	struct mail_namespace *ns;

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_init_user(ctx, set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	iter = mailbox_list_iter_init(ns->list, "*", 0);
	while (mailbox_list_iter_next(iter) != NULL) ;
	test_assert(mailbox_list_iter_deinit(&iter) == 0);
	return ns;
}

static void test_mailbox_assert_no_guid(struct mail_namespace *ns,
					const char *vname)
{
	struct mailbox *box = mailbox_alloc(ns->list, vname, 0);
	struct mailbox_metadata metadata;

	test_assert(mailbox_get_metadata(box, MAILBOX_METADATA_GUID,
					 &metadata) < 0);
	test_assert(mailbox_get_last_mail_error(box) == MAIL_ERROR_NOTFOUND);
	mailbox_free(&box);
}

static void
test_mailbox_list_index_lookup_rec(struct mailbox_list *list,
				   struct mail_index_view *view,
				   const char *name, uint32_t *seq_r,
				   struct mailbox_list_index_record *rec_r)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mailbox_list_index_node *node;
	const void *data;
	bool expunged;

	node = mailbox_list_index_lookup(list, name);
	i_assert(node != NULL);
	if (!mail_index_lookup_seq(view, node->uid, seq_r))
		i_unreached();
	mail_index_lookup_ext(view, *seq_r, ilist->ext_id, &data, &expunged);
	i_assert(data != NULL);
	memcpy(rec_r, data, sizeof(*rec_r));
}

/* Check the GUID in the list index record. mailbox_get_metadata() would
   fall back to the storage if the record had lost it. */
static void
test_mailbox_list_index_assert_guid(struct mailbox_list *list,
				    const char *name, const guid_128_t guid)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mailbox_list_index_record rec;
	struct mail_index_view *view;
	uint32_t seq;

	view = mail_index_view_open(ilist->index);
	test_mailbox_list_index_lookup_rec(list, view, name, &seq, &rec);
	test_assert(guid_128_equals(rec.guid, guid));
	mail_index_view_close(&view);
}

static void test_mailbox_rename_create_child_guid(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	const char *const input[] = { "mailbox_list_index=yes", NULL };
	const struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = input,
	};
	const struct test_mail_storage_settings reopen_set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = input,
		.keep_home = TRUE,
	};
	struct mail_namespace *ns;
	guid_128_t guid_a;

	test_begin("mailbox CREATE of a child after RENAME drops parent's GUID");
	test_mail_storage_init_user(ctx, &set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);

	/* CREATE a, RENAME a b, CREATE a/c leaves a as a non-selectable
	   parent directory */
	test_mailbox_create_name(ns, "a");
	test_mailbox_get_guid(ns, "a", guid_a);
	test_mailbox_rename_name(ns, "a", "b");
	test_mailbox_create_name(ns, "a/c");

	ns = test_mailbox_list_reopen_sync(ctx, &reopen_set);
	test_mailbox_list_index_assert_guid(ns->list, "b", guid_a);
	/* a has no GUID, it isn't a mailbox */
	test_mailbox_assert_no_guid(ns, "a");

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void
test_mailbox_list_index_copy_guid(struct mailbox_list *list,
				  const char *src_name, const char *dest_name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mailbox_list_index_record src_rec, dest_rec;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t src_seq, dest_seq;

	view = mail_index_view_open(ilist->index);
	test_mailbox_list_index_lookup_rec(list, view, src_name,
					   &src_seq, &src_rec);
	test_mailbox_list_index_lookup_rec(list, view, dest_name,
					   &dest_seq, &dest_rec);

	dest_rec.uid_validity = src_rec.uid_validity;
	memcpy(dest_rec.guid, src_rec.guid, sizeof(dest_rec.guid));
	trans = mail_index_transaction_begin(view,
		MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_ext(trans, dest_seq, ilist->ext_id, &dest_rec, NULL);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
}

static void test_mailbox_list_index_repair_stale_guid(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	const char *const input[] = { "mailbox_list_index=yes", NULL };
	const struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = input,
	};
	const struct test_mail_storage_settings reopen_set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = input,
		.keep_home = TRUE,
	};
	struct mail_namespace *ns;
	guid_128_t guid_a, guid;

	test_begin("mailbox list index sync drops stale GUID of a directory");
	test_mail_storage_init_user(ctx, &set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	test_mailbox_create_name(ns, "a");
	test_mailbox_get_guid(ns, "a", guid_a);
	test_mailbox_rename_name(ns, "a", "b");
	test_mailbox_create_name(ns, "a/c");
	ns = test_mailbox_list_reopen_sync(ctx, &reopen_set);

	/* put b's GUID back into the record of the non-selectable a, as
	   older versions left it */
	test_mailbox_list_index_copy_guid(ns->list, "b", "a");
	test_mailbox_get_guid(ns, "a", guid);
	test_assert(guid_128_equals(guid, guid_a));

	ns = test_mailbox_list_reopen_sync(ctx, &reopen_set);
	test_mailbox_list_index_assert_guid(ns->list, "b", guid_a);
	test_mailbox_assert_no_guid(ns, "a");

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void test_mailbox_save_mail(struct mail_namespace *ns,
				   const char *vname)
{
	static const char mail[] = "Subject: test\n\nbody\n";
	struct mailbox *box = mailbox_alloc(ns->list, vname, 0);
	struct mailbox_transaction_context *trans;
	struct mail_save_context *save_ctx;
	struct istream *input;

	test_assert(mailbox_open(box) == 0);
	input = i_stream_create_from_data(mail, sizeof(mail) - 1);
	trans = mailbox_transaction_begin(box,
		MAILBOX_TRANSACTION_FLAG_EXTERNAL, __func__);
	save_ctx = mailbox_save_alloc(trans);
	test_assert(mailbox_save_begin(&save_ctx, input) == 0);
	do {
		test_assert(mailbox_save_continue(save_ctx) == 0);
	} while (i_stream_read(input) > 0);
	test_assert(mailbox_save_finish(&save_ctx) == 0);
	test_assert(mailbox_transaction_commit(&trans) == 0);
	i_stream_unref(&input);
	mailbox_free(&box);
}

static void test_mailbox_assert_messages(struct mail_namespace *ns,
					 const char *vname,
					 unsigned int messages)
{
	struct mailbox *box = mailbox_alloc(ns->list, vname, 0);
	struct mailbox_status status;

	test_assert(mailbox_get_status(box, STATUS_MESSAGES, &status) == 0);
	test_assert_ucmp(status.messages, ==, messages);
	mailbox_free(&box);
}

static void test_mailbox_get_first_save_date(struct mail_namespace *ns,
					     const char *vname)
{
	struct mailbox *box = mailbox_alloc(ns->list, vname, 0);
	struct mailbox_metadata metadata;

	test_assert(mailbox_get_metadata(box, MAILBOX_METADATA_FIRST_SAVE_DATE,
					 &metadata) == 0);
	mailbox_free(&box);
}

/* Each status item is looked up separately, so that any one record left
   behind would be returned. */
static void test_mailbox_assert_no_status(struct mail_namespace *ns,
					  const char *vname)
{
	static const enum mailbox_status_items items[] = {
		STATUS_MESSAGES, STATUS_HIGHESTMODSEQ, STATUS_DELETED,
	};
	struct mailbox *box;
	struct mailbox_status status;
	struct mailbox_metadata metadata;

	for (unsigned int i = 0; i < N_ELEMENTS(items); i++) {
		box = mailbox_alloc(ns->list, vname, 0);
		test_assert_idx(mailbox_get_status(box, items[i],
						   &status) < 0, i);
		test_assert_idx(mailbox_get_last_mail_error(box) ==
				MAIL_ERROR_NOTFOUND, i);
		mailbox_free(&box);
	}

	box = mailbox_alloc(ns->list, vname, 0);
	test_assert(mailbox_get_metadata(box, MAILBOX_METADATA_FIRST_SAVE_DATE,
					 &metadata) < 0);
	test_assert(mailbox_get_last_mail_error(box) == MAIL_ERROR_NOTFOUND);
	mailbox_free(&box);
}

/* Clearing the status must not add the extensions that aren't in the
   list index yet. */
static void test_mailbox_list_index_assert_no_vsize(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mail_index_view *view;
	const void *data;
	bool expunged;
	uint32_t seq, count;

	view = mail_index_view_open(ilist->index);
	count = mail_index_view_get_messages_count(view);
	test_assert(count > 0);
	for (seq = 1; seq <= count; seq++) {
		mail_index_lookup_ext(view, seq, ilist->vsize_ext_id,
				      &data, &expunged);
		test_assert_idx(data == NULL, seq);
	}
	mail_index_view_close(&view);
}

static void test_mailbox_rename_create_child_status(void)
{
	struct test_mail_storage_ctx *ctx = test_mail_storage_init();
	const char *const input[] = {
		"mailbox_list_index=yes",
		"mailbox_list_index_very_dirty_syncs=yes",
		NULL
	};
	const struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = input,
	};
	const struct test_mail_storage_settings reopen_set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = input,
		.keep_home = TRUE,
	};
	struct mail_namespace *ns;

	test_begin("mailbox CREATE of a child after RENAME drops status");
	test_mail_storage_init_user(ctx, &set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	test_mailbox_create_name(ns, "a");
	test_mailbox_save_mail(ns, "a");
	test_mailbox_assert_messages(ns, "a", 1);
	/* start caching the first save date */
	test_mailbox_get_first_save_date(ns, "a");
	test_mailbox_rename_name(ns, "a", "b");
	test_mailbox_create_name(ns, "a/c");

	ns = test_mailbox_list_reopen_sync(ctx, &reopen_set);
	test_mailbox_assert_no_status(ns, "a");
	test_mailbox_assert_messages(ns, "b", 1);
	test_mailbox_list_index_assert_no_vsize(ns->list);

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

static void test_mail_parse_human_timestamp(void)
{
	int ret;
	time_t timestamp;
	bool is_utc;

	test_begin("mail_parse_human_timestamp()");

	for (unsigned int i = 0; i < N_ELEMENTS(human_timestamp_tests); i++) {
		ret = mail_parse_human_timestamp(human_timestamp_tests[i].str,
						 &timestamp, &is_utc);

		test_assert_idx(ret == 0, i);
		test_assert_idx(timestamp == human_timestamp_tests[i].timestamp, i);
		test_assert_idx(is_utc == human_timestamp_tests[i].utc, i);
	}

	test_end();
}

static void test_mail_parse_human_timestamp_time_interval(void)
{
	int ret;
	time_t timestamp;
	bool is_utc;

	test_begin("mail_parse_human_timestamp (time interval)");

	/* make sure the time interval of 5 minutes (=300 seconds) is
	   correctly parsed and reduced from the main ioloop's timestamp */
	ret = mail_parse_human_timestamp("5 mins", &timestamp, &is_utc);

	test_assert(ret == 0);
	test_assert(timestamp == ioloop_time - 300);
	test_assert(is_utc);

	test_end();
}

static const char *invalid_timestamps[] = {
	/* ISO format, upper case 's' instead of numeric '5' */
	"1234-S6-78",
	/* IMAP format, incorrect month abbreviation "Jam" */
	"01-Jam-2022",
	/* IMAP format, missing '-' separators */
	"02 Feb 2022",
	/* unix timestamp, upper case 'o' instead of numeric '0' */
	"148314240O",
	/* time interval, spelling error */
	"1minsa",
	/* time interval, negative value */
	"-100D",
	/* Note: for further tests regarding time interval, see
		 `src/lib-settings/test-settings-parser.c` */

	/* arbitrary string */
	"invalid timestamp"
};

static void test_mail_parse_human_timestamp_fail(void)
{
	unsigned int i;
	test_begin("mail_parse_human_timestamp (fail)");
	for (i = 0; i < N_ELEMENTS(invalid_timestamps); i++) {
		const char *item = invalid_timestamps[i];
		test_assert_idx(
			mail_parse_human_timestamp(item, NULL, NULL) == -1, i);
	}
	test_end();
}

static void test_mail_storage_dbox_index_memory(void)
{
	static const struct {
		const char *driver;
		bool second_namespace;
	} tests[] = {
		{ "sdbox", FALSE },
		{ "sdbox", TRUE },
		{ "mdbox", FALSE },
		{ "mdbox", TRUE },
	};
	const char *const memory_input[] = {
		"mail_index_path=MEMORY",
		NULL
	};
	/* the second namespace uses the first namespace's storage */
	const char *const second_ns_input[] = {
		"namespace+=second",
		"namespace/second/separator=/",
		"namespace/second/prefix=Second/",
		"namespace/second/mail_index_path=MEMORY",
		NULL
	};
	struct test_mail_storage_ctx *ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	const char *error, *expected_error;

	test_begin("mail storage dbox with mail_index_path=MEMORY");
	ctx = test_mail_storage_init();
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		struct test_mail_storage_settings set = {
			.driver = tests[i].driver,
			.hierarchy_sep = "/",
			.extra_input = tests[i].second_namespace ?
				second_ns_input : memory_input,
		};

		expected_error = t_strdup_printf(
			"%s: mail_index_path=MEMORY is not supported",
			tests[i].driver);
		if (test_mail_storage_try_init_user(ctx, &set, &error) < 0) {
			if (tests[i].second_namespace)
				test_failed(error);
			else {
				test_assert_strcmp_idx(error, t_strconcat(
					"Namespace inbox: ", expected_error,
					NULL), i);
			}
			continue;
		}
		if (!tests[i].second_namespace) {
			test_failed(t_strdup_printf("%s: user initialized",
						    tests[i].driver));
			test_mail_storage_deinit_user(ctx);
			continue;
		}
		ns = mail_namespace_find_prefix(ctx->user->namespaces,
						"Second/");
		test_assert_idx(ns->storage == mail_namespace_find_inbox(
					ctx->user->namespaces)->storage, i);
		box = mailbox_alloc(ns->list, "Second/box", 0);
		test_expect_error_string(expected_error);
		test_assert_idx(mailbox_open(box) < 0, i);
		test_expect_no_more_errors();
		mailbox_free(&box);
		test_mail_storage_deinit_user(ctx);
	}
	test_mail_storage_deinit(&ctx);
	test_end();
}

/* A private index that can't be opened: the mailbox close must not close an
   index that isn't open, and the next attempt opens the index in memory. */
static void test_mailbox_private_index_open_failure(void)
{
	struct test_mail_storage_ctx *ctx;
	struct mailbox *box;
	struct dirent *dp;
	const char *dir;
	DIR *d;

	test_begin("mailbox private index that can't be opened");
	if (geteuid() == 0) {
		/* chmod() doesn't stop root */
		test_end();
		return;
	}
	ctx = test_mail_storage_init();
	const char *const private_input[] = {
		"mail_uid=", "mail_gid=",
		t_strdup_printf("mail_index_private_path=%stestuser/pvt",
				ctx->home_root),
		NULL
	};
	struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = private_input,
	};

	/* make the private index */
	test_mail_storage_init_user(ctx, &set);
	box = mailbox_alloc(ctx->user->namespaces->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(mailbox_open_index_pvt(box) == 1);
	test_assert(mailbox_get_path_to(box,
		MAILBOX_LIST_PATH_TYPE_INDEX_PRIVATE, &dir) > 0);
	dir = t_strdup(dir);
	mailbox_free(&box);
	test_mail_storage_deinit_user(ctx);

	/* the existing index can't be read */
	d = opendir(dir);
	test_assert(d != NULL);
	while (d != NULL && (dp = readdir(d)) != NULL) {
		if (str_begins_with(dp->d_name, "dovecot.index.pvt")) {
			test_assert(chmod(t_strdup_printf("%s/%s", dir,
							  dp->d_name), 0) == 0);
		}
	}
	if (d != NULL)
		closedir(d);
	set.keep_home = TRUE;
	test_mail_storage_init_user(ctx, &set);

	/* the failed open has the error, and the mailbox is closed */
	box = mailbox_alloc(ctx->user->namespaces->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_expect_errors(1);
	test_assert(mailbox_open_index_pvt(box) < 0);
	test_expect_no_more_errors();
	test_assert(box->view_pvt == NULL);
	test_assert(strstr(mailbox_get_last_internal_error(box, NULL),
			   "dovecot.index.pvt") != NULL);
	mailbox_free(&box);

	/* the index that couldn't be opened is opened in memory the next time */
	box = mailbox_alloc(ctx->user->namespaces->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_expect_errors(1);
	test_assert(mailbox_open_index_pvt(box) < 0);
	test_expect_no_more_errors();
	test_assert(mailbox_open_index_pvt(box) == 1);
	test_assert(box->view_pvt != NULL);
	mailbox_free(&box);

	/* the index that was kept in memory isn't taken for the one of the
	   directory by the next mailbox object */
	box = mailbox_alloc(ctx->user->namespaces->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_expect_errors(1);
	test_assert(mailbox_open_index_pvt(box) < 0);
	test_expect_no_more_errors();
	mailbox_free(&box);
	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

int main(int argc, char **argv)
{
	int ret;
	void (*const tests[])(void) = {
		test_mail_storage_errors,
		test_mail_storage_last_error_push_pop,
		test_mailbox_verify_name,
		test_mailbox_list_maildir,
		test_mailbox_list_mbox,
		test_mailbox_invalid_utf8_name,
		test_subscriptions_invalid_utf8,
		test_mailbox_rename_create_guid,
		test_mailbox_rename_ns_refill_guid,
		test_mailbox_rename_create_child_guid,
		test_mailbox_list_index_repair_stale_guid,
		test_mailbox_rename_create_child_status,
		test_mail_storage_dbox_index_memory,
		test_mailbox_private_index_open_failure,
		test_mail_parse_human_timestamp,
		test_mail_parse_human_timestamp_time_interval,
		test_mail_parse_human_timestamp_fail,
		NULL
	};

	master_service = master_service_init("test-mail-storage",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");
	test_dir_init("test-mail-storage");
	ret = test_run(tests);

	master_service_deinit(&master_service);

	return ret;
}
