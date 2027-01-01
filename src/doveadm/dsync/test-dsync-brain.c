/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "istream.h"
#include "str.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "master-service-settings.h"
#include "mail-namespace.h"
#include "mail-search-build.h"
#include "test-mail-storage-common.h"
#include "dsync-brain.h"
#include "dsync-ibc.h"

#define TEST_TIME_OLD 1000000000
#define TEST_TIME_NEW 1700000000
#define TEST_TIME_LIMIT 1500000000
#define TEST_SIZE_LIMIT 1000

struct test_mail {
	const char *subject;
	time_t received_date;
	unsigned int body_size;
	enum mail_flags flags;
};

struct test_dsync_ctx {
	struct test_mail_storage_ctx *storage_ctx;
	/* [0] is the local (master) side, [1] is the remote side */
	struct mail_user *users[2];
};

static const struct test_mail test_mails[] = {
	{ "first", TEST_TIME_NEW, 10, 0 },
	{ "old", TEST_TIME_OLD, 10, 0 },
	{ "large", TEST_TIME_NEW, 2000, 0 },
	{ "flagged", TEST_TIME_NEW, 10, MAIL_FLAGGED },
	{ "last", TEST_TIME_NEW, 10, 0 },
};
#define TEST_MAILS_ALL "1=first 2=old 3=large 4=flagged 5=last"

static const struct test_mail test_mail_added =
	{ "added", TEST_TIME_NEW, 10, 0 };

static const struct dsync_brain_settings test_filter_none;
static const struct dsync_brain_settings test_filter_since = {
	.sync_since_timestamp = TEST_TIME_LIMIT,
};
static const struct dsync_brain_settings test_filter_max_size = {
	.sync_max_size = TEST_SIZE_LIMIT,
};

static const struct dsync_brain_settings test_filter_until = {
	.sync_until_timestamp = TEST_TIME_LIMIT,
};
static const struct dsync_brain_settings test_filter_flagged = {
	.sync_flag = "\\Flagged",
};
static const struct dsync_brain_settings test_filter_not_flagged = {
	.sync_flag = "-\\Flagged",
};

static struct mailbox *test_inbox_open(struct mail_user *user)
{
	struct mail_namespace *ns = mail_namespace_find_inbox(user->namespaces);
	struct mailbox *box = mailbox_alloc(ns->list, "INBOX", 0);

	if (mailbox_open(box) < 0 || mailbox_sync(box, 0) < 0) {
		i_fatal("Failed to open INBOX: %s",
			mailbox_get_last_internal_error(box, NULL));
	}
	return box;
}

static void
test_save_mail(struct mail_user *user, const struct test_mail *test_mail)
{
	struct mailbox *box = test_inbox_open(user);
	struct mailbox_transaction_context *trans;
	struct mail_save_context *save_ctx;
	struct istream *input;
	string_t *str = t_str_new(256);
	int ret;

	str_printfa(str, "Subject: %s\n\n", test_mail->subject);
	for (unsigned int i = 1; i < test_mail->body_size; i++)
		str_append_c(str, i % 70 == 0 ? '\n' : 'x');
	str_append_c(str, '\n');

	input = i_stream_create_from_data(str_data(str), str_len(str));
	trans = mailbox_transaction_begin(box,
		MAILBOX_TRANSACTION_FLAG_EXTERNAL, __func__);
	save_ctx = mailbox_save_alloc(trans);
	mailbox_save_set_received_date(save_ctx, test_mail->received_date, 0);
	mailbox_save_set_flags(save_ctx, test_mail->flags, NULL);
	if (mailbox_save_begin(&save_ctx, input) < 0)
		i_fatal("mailbox_save_begin() failed");
	while ((ret = i_stream_read(input)) > 0) {
		if (mailbox_save_continue(save_ctx) < 0)
			i_fatal("mailbox_save_continue() failed");
	}
	i_assert(ret == -1);
	if (mailbox_save_finish(&save_ctx) < 0)
		i_fatal("mailbox_save_finish() failed");
	if (mailbox_transaction_commit(&trans) < 0)
		i_fatal("mailbox_transaction_commit() failed");
	i_stream_unref(&input);
	mailbox_free(&box);
}

static void
test_save_mails(struct mail_user *user, const struct test_mail *mails,
		unsigned int count)
{
	for (unsigned int i = 0; i < count; i++) T_BEGIN {
		test_save_mail(user, &mails[i]);
	} T_END;
}

static void test_expunge_mail(struct mail_user *user, uint32_t uid)
{
	struct mailbox *box = test_inbox_open(user);
	struct mailbox_transaction_context *trans =
		mailbox_transaction_begin(box, 0, __func__);
	struct mail *mail = mail_alloc(trans, 0, NULL);

	if (!mail_set_uid(mail, uid))
		i_fatal("mail_set_uid(%u) failed", uid);
	mail_expunge(mail);
	mail_free(&mail);
	if (mailbox_transaction_commit(&trans) < 0 ||
	    mailbox_sync(box, 0) < 0)
		i_fatal("Failed to expunge mail");
	mailbox_free(&box);
}

static const char *test_get_mails(struct mail_user *user)
{
	struct mailbox *box = test_inbox_open(user);
	struct mailbox_transaction_context *trans;
	struct mail_search_args *search_args;
	struct mail_search_context *search_ctx;
	struct mail *mail;
	const char *subject;
	string_t *str = t_str_new(128);

	trans = mailbox_transaction_begin(box, 0, __func__);
	search_args = mail_search_build_init();
	mail_search_build_add_all(search_args);
	search_ctx = mailbox_search_init(trans, search_args, NULL, 0, NULL);
	mail_search_args_unref(&search_args);
	while (mailbox_search_next(search_ctx, &mail)) {
		if (mail_get_first_header(mail, "Subject", &subject) <= 0)
			i_fatal("mail_get_first_header() failed");
		if (str_len(str) > 0)
			str_append_c(str, ' ');
		str_printfa(str, "%u=%s", mail->uid, subject);
	}
	if (mailbox_search_deinit(&search_ctx) < 0)
		i_fatal("mailbox_search_deinit() failed");
	if (mailbox_transaction_commit(&trans) < 0)
		i_fatal("mailbox_transaction_commit() failed");
	mailbox_free(&box);
	return str_c(str);
}

static void
test_dsync(struct test_dsync_ctx *ctx, enum dsync_brain_flags flags,
	   const struct dsync_brain_settings *filter)
{
	static const char *const hashed_headers[] = {
		"Date", "Message-ID", NULL
	};
	struct dsync_brain_settings set = *filter;
	struct dsync_brain *brains[2];
	struct dsync_ibc *ibcs[2];
	struct mail_namespace *ns =
		mail_namespace_find_inbox(ctx->users[0]->namespaces);
	enum mail_error error;
	bool running[2] = { TRUE, TRUE }, changed;

	t_array_init(&set.sync_namespaces, 1);
	array_push_back(&set.sync_namespaces, &ns);
	set.process_title_prefix = "";
	set.mailbox_alt_char = '_';
	set.hashed_headers = hashed_headers;

	dsync_ibc_init_pipe(&ibcs[0], &ibcs[1]);
	brains[0] = dsync_brain_master_init(ctx->users[0], ibcs[0],
		DSYNC_BRAIN_SYNC_TYPE_FULL,
		DSYNC_BRAIN_FLAG_SEND_MAIL_REQUESTS | flags, &set);
	brains[1] = dsync_brain_slave_init(ctx->users[1], ibcs[1], TRUE,
					   "", '_', 0);
	while ((running[0] || running[1]) &&
	       !dsync_brain_has_failed(brains[0]) &&
	       !dsync_brain_has_failed(brains[1])) {
		running[0] = dsync_brain_run(brains[0], &changed);
		running[1] = dsync_brain_run(brains[1], &changed);
	}
	test_assert(dsync_brain_deinit(&brains[1], &error) == 0);
	test_assert(dsync_brain_deinit(&brains[0], &error) == 0);
	dsync_ibc_deinit(&ibcs[0]);
	dsync_ibc_deinit(&ibcs[1]);
}

static void test_dsync_init(struct test_dsync_ctx *ctx)
{
	i_zero(ctx);
	ctx->storage_ctx = test_mail_storage_init();
	for (unsigned int i = 0; i < N_ELEMENTS(ctx->users); i++) {
		struct test_mail_storage_settings set = {
			.username = i == 0 ? "local" : "remote",
			.driver = "sdbox",
		};
		struct mail_namespace *ns;

		test_mail_storage_init_user(ctx->storage_ctx, &set);
		ctx->users[i] = ctx->storage_ctx->user;
		ctx->users[i]->dsyncing = TRUE;
		for (ns = ctx->users[i]->namespaces; ns != NULL; ns = ns->next) {
			struct dsync_mailbox_list *dlist =
				p_new(ns->list->pool,
				      struct dsync_mailbox_list, 1);
			MODULE_CONTEXT_SET(ns->list, dsync_mailbox_list_module,
					   dlist);
		}
	}
}

static void test_dsync_deinit(struct test_dsync_ctx *ctx)
{
	for (unsigned int i = 0; i < N_ELEMENTS(ctx->users); i++)
		mail_user_deinit(&ctx->users[i]);
	test_mail_storage_deinit(&ctx->storage_ctx);
}

static void test_dsync_filter_existing_mails(void)
{
	static const struct {
		const char *name;
		enum dsync_brain_flags flags;
		const struct dsync_brain_settings *filter;
		/* number of test_mails to use */
		unsigned int count;
		const char *result;
	} tests[] = {
		{ "since", 0, &test_filter_since,
		  5, TEST_MAILS_ALL" 6=added" },
		{ "max size", 0, &test_filter_max_size,
		  5, TEST_MAILS_ALL" 6=added" },
		{ "since, highest UID", 0, &test_filter_since,
		  2, "1=first 2=old 3=added" },
		{ "max size, highest UID", 0, &test_filter_max_size,
		  3, "1=first 2=old 3=large 4=added" },
		{ "backup since", DSYNC_BRAIN_FLAG_BACKUP_SEND,
		  &test_filter_since, 5, TEST_MAILS_ALL" 6=added" },
		{ "backup since, highest UID", DSYNC_BRAIN_FLAG_BACKUP_SEND,
		  &test_filter_since, 2, "1=first 2=old 3=added" },
	};
	struct test_dsync_ctx ctx;

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		test_begin(t_strdup_printf(
			"dsync filter: mails on both sides (%s)",
			tests[i].name));
		test_dsync_init(&ctx);
		test_save_mails(ctx.users[0], test_mails, tests[i].count);
		test_dsync(&ctx, 0, &test_filter_none);
		test_save_mail(ctx.users[0], &test_mail_added);
		test_dsync(&ctx, tests[i].flags, tests[i].filter);
		test_assert_strcmp(test_get_mails(ctx.users[0]), tests[i].result);
		test_assert_strcmp(test_get_mails(ctx.users[1]), tests[i].result);
		test_dsync_deinit(&ctx);
		test_end();
	} T_END;
}

static void test_dsync_filter_empty_remote(void)
{
	static const struct {
		const char *name;
		const struct dsync_brain_settings *filter;
		/* number of test_mails to use */
		unsigned int count;
		const char *local, *remote;
	} tests[] = {
		{ "since", &test_filter_since, 5,
		  TEST_MAILS_ALL, "1=first 3=large 4=flagged 5=last" },
		{ "until", &test_filter_until, 2,
		  "1=first 2=old", "2=old" },
		{ "max size", &test_filter_max_size, 5,
		  TEST_MAILS_ALL, "1=first 2=old 4=flagged 5=last" },
		{ "flag", &test_filter_flagged, 4,
		  "1=first 2=old 3=large 4=flagged", "4=flagged" },
		{ "no flag", &test_filter_not_flagged, 5,
		  TEST_MAILS_ALL, "1=first 2=old 3=large 5=last" },
	};
	struct test_dsync_ctx ctx;

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		test_begin(t_strdup_printf(
			"dsync filter: empty remote, sync twice (%s)",
			tests[i].name));
		test_dsync_init(&ctx);
		test_save_mails(ctx.users[0], test_mails, tests[i].count);
		for (unsigned int j = 0; j < 2; j++) {
			test_dsync(&ctx, 0, tests[i].filter);
			test_assert_strcmp_idx(test_get_mails(ctx.users[0]),
					       tests[i].local, j);
			test_assert_strcmp_idx(test_get_mails(ctx.users[1]),
					       tests[i].remote, j);
		}
		test_dsync_deinit(&ctx);
		test_end();
	} T_END;
}

static void test_dsync_filter_expunge(void)
{
	struct test_dsync_ctx ctx;

	/* expunges found from the transaction log are still synced */
	test_begin("dsync filter: expunge");
	test_dsync_init(&ctx);
	test_save_mails(ctx.users[0], test_mails, N_ELEMENTS(test_mails));
	test_dsync(&ctx, 0, &test_filter_none);
	test_expunge_mail(ctx.users[0], 4);
	test_dsync(&ctx, 0, &test_filter_max_size);
	test_assert_strcmp(test_get_mails(ctx.users[0]),
			   "1=first 2=old 3=large 5=last");
	test_assert_strcmp(test_get_mails(ctx.users[1]),
			   "1=first 2=old 3=large 5=last");
	test_dsync_deinit(&ctx);
	test_end();
}

int main(int argc, char **argv)
{
	void (*const tests[])(void) = {
		test_dsync_filter_existing_mails,
		test_dsync_filter_empty_remote,
		test_dsync_filter_expunge,
		NULL
	};
	const char *error;
	int ret;

	master_service = master_service_init("test-dsync-brain",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");
	if (master_service_settings_read_simple(master_service, &error) < 0)
		i_fatal("%s", error);

	test_dir_init("test-dsync-brain");
	ret = test_run(tests);
	master_service_deinit(&master_service);
	return ret;
}
