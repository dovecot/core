/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "istream.h"
#include "str.h"
#include "hash.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "mail-storage-private.h"
#include "test-mail-storage-common.h"
#include "dsync-mail.h"
#include "dsync-brain-private.h"
#include "dsync-mailbox-import.h"
#include "dsync-transaction-log-scan.h"

struct test_import_mail {
	uint32_t uid;
	const char *guid;
};

struct test_import {
	const char *name;
	struct test_import_mail local_mails[5];
	uint32_t local_uid_next;
	struct test_import_mail remote_mails[7];
	uint32_t remote_uid_next;
	/* GUIDs of the mails that are saved locally during the import */
	const char *new_local_guids[5];
	/* UIDs of the mails that are expunged by another session while the
	   new local mails are moved to new UIDs. One mail is expunged in each
	   attempt to move them, just before the first mail is moved. */
	uint32_t expunge_uids[3];
	/* Number of mail bodies that are received before the connection
	   is lost. */
	unsigned int recv_count;
	/* The connection isn't lost */
	bool finished;
	/* uid:guid list of the local mails afterwards */
	const char *result;
	/* The same after intermediate commits, if it differs */
	const char *intermediate_result;
};

static const struct test_import import_tests[] = {
	{
		.name = "new mails only in remote",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = {
			{ 1, "old" }, { 2, "r2" }, { 3, "r3" }, { 4, "r4" }
		},
		.remote_uid_next = 5,
		.recv_count = 2,
		/* the received mails can be kept */
		.result = "1:old 2:r2 3:r3",
	},
	{
		.name = "new mails on both sides",
		.local_mails = { { 1, "old" }, { 2, "l2" } },
		.local_uid_next = 3,
		.remote_mails = {
			{ 1, "old" }, { 2, "r2" }, { 3, "r3" }, { 4, "r4" }
		},
		.remote_uid_next = 5,
		.recv_count = 2,
		.result = "1:old 2:l2",
	},
	{
		.name = "duplicate GUID in remote",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = {
			{ 1, "old" }, { 2, "r2" }, { 3, "r3" }, { 4, "r2" }
		},
		.remote_uid_next = 5,
		.recv_count = 1,
		.result = "1:old",
	},
	{
		.name = "duplicate GUID in remote, some UIDs not usable",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 4,
		.remote_mails = {
			{ 1, "old" }, { 2, "r2" }, { 3, "r3" }, { 4, "r2" }
		},
		.remote_uid_next = 5,
		.recv_count = 1,
		.result = "1:old",
	},
	{
		.name = "local mail saved during import",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = { { 1, "old" }, { 4, "r4" }, { 5, "r5" } },
		.remote_uid_next = 6,
		.new_local_guids = { "new" },
		.recv_count = 2,
		.finished = TRUE,
		.result = "1:old 4:r4 5:r5 6:new",
	},
	{
		.name = "local mails saved during import, some expunged",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = { { 1, "old" }, { 7, "r7" }, { 8, "r8" } },
		.remote_uid_next = 9,
		.new_local_guids = { "n1", "n2", "n3", "n4" },
		.expunge_uids = { 3, 5 },
		.recv_count = 2,
		.finished = TRUE,
		/* the other new mails must still be moved */
		.result = "1:old 7:r7 8:r8 9:n1 10:n3",
	},
	{
		.name = "local mail saved during import",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = {
			{ 1, "old" }, { 4, "r4" }, { 5, "r5" }, { 6, "r6" }
		},
		.remote_uid_next = 7,
		.new_local_guids = { "new" },
		.recv_count = 2,
		/* the new mail must not be left below the received mails */
		.result = "1:old 4:r4 5:r5 6:new",
	},
	{
		.name = "local mail saved during import, UID conflict",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = {
			{ 1, "old" }, { 2, "r2" }, { 3, "r3" }, { 4, "r4" }
		},
		.remote_uid_next = 5,
		.new_local_guids = { "new" },
		.recv_count = 2,
		.result = "1:old 3:r3 5:new 6:r2",
	},
	{
		.name = "local mail saved during import, duplicate GUID in remote",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = {
			{ 1, "old" }, { 4, "r4" }, { 5, "r5" }, { 6, "r6" },
			{ 7, "r7" }, { 8, "r6" }
		},
		.remote_uid_next = 9,
		.new_local_guids = { "new" },
		.recv_count = 3,
		/* everything is rolled back */
		.result = "1:old 2:new",
		/* only the mails after the intermediate commit are rolled
		   back */
		.intermediate_result = "1:old 4:r4 5:r5 6:new",
	},
	{
		.name = "local mails saved during import, some expunged",
		.local_mails = { { 1, "old" } },
		.local_uid_next = 2,
		.remote_mails = {
			{ 1, "old" }, { 7, "r7" }, { 8, "r8" }, { 9, "r9" }
		},
		.remote_uid_next = 10,
		.new_local_guids = { "n1", "n2", "n3", "n4" },
		.expunge_uids = { 3, 5 },
		.recv_count = 2,
		.result = "1:old 7:r7 8:r8 9:n1 10:n3",
	},
};

static void
test_import_save_mail(struct mailbox_transaction_context *trans, uint32_t uid,
		      const char *guid)
{
	struct mail_save_context *save_ctx;
	struct istream *input;

	input = i_stream_create_from_data("a: b\n\nbody\n", 11);
	save_ctx = mailbox_save_alloc(trans);
	if (uid != 0)
		mailbox_save_set_uid(save_ctx, uid);
	mailbox_save_set_guid(save_ctx, guid);
	test_assert(mailbox_save_begin(&save_ctx, input) == 0);
	while (i_stream_read(input) > 0)
		test_assert(mailbox_save_continue(save_ctx) == 0);
	test_assert(mailbox_save_finish(&save_ctx) == 0);
	i_stream_unref(&input);
}

static void
test_import_save_mails(struct mailbox *box, const struct test_import *test)
{
	struct mailbox_transaction_context *trans;
	struct mailbox_update update = {
		.min_next_uid = test->local_uid_next,
	};

	trans = mailbox_transaction_begin(box,
			MAILBOX_TRANSACTION_FLAG_EXTERNAL |
			MAILBOX_TRANSACTION_FLAG_ASSIGN_UIDS, __func__);
	for (unsigned int i = 0; test->local_mails[i].uid != 0; i++) {
		test_import_save_mail(trans, test->local_mails[i].uid,
				      test->local_mails[i].guid);
	}
	test_assert(mailbox_transaction_commit(&trans) == 0);
	test_assert(mailbox_update(box, &update) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
}

static struct mailbox *test_import_open_again(struct mailbox *import_box)
{
	struct mailbox *box;

	box = mailbox_alloc(mailbox_get_namespace(import_box)->list,
			    mailbox_get_vname(import_box), 0);
	test_assert(mailbox_open(box) == 0);
	return box;
}

static void
test_import_save_new_local_mails(struct mailbox *import_box,
				 const char *const *guids)
{
	struct mailbox_transaction_context *trans;
	struct mailbox *box;

	box = test_import_open_again(import_box);
	trans = mailbox_transaction_begin(box,
			MAILBOX_TRANSACTION_FLAG_EXTERNAL |
			MAILBOX_TRANSACTION_FLAG_ASSIGN_UIDS, __func__);
	for (; *guids != NULL; guids++)
		test_import_save_mail(trans, 0, *guids);
	test_assert(mailbox_transaction_commit(&trans) == 0);
	mailbox_free(&box);
}

static void
test_import_expunge_mail(struct mailbox *import_box, uint32_t uid)
{
	struct mailbox_transaction_context *trans;
	struct mailbox *box;
	struct mail *mail;

	box = test_import_open_again(import_box);
	test_assert(mailbox_sync(box, 0) == 0);
	trans = mailbox_transaction_begin(box, 0, __func__);
	mail = mail_alloc(trans, 0, NULL);
	test_assert(mail_set_uid(mail, uid));
	mail_expunge(mail);
	mail_free(&mail);
	test_assert(mailbox_transaction_commit(&trans) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
	mailbox_free(&box);
}

static struct {
	int (*orig_copy)(struct mail_save_context *ctx, struct mail *mail);
	uint32_t first_uid;
	const uint32_t *expunge_uids;
	unsigned int attempts;
} test_move;

static int test_import_copy(struct mail_save_context *ctx, struct mail *mail)
{
	struct mailbox *box = ctx->transaction->box;
	uint32_t expunge_uid;

	if (!ctx->moving)
		return test_move.orig_copy(ctx, mail);

	if (mail->uid == test_move.first_uid)
		test_move.attempts++;
	test_assert(test_move.attempts > 0);
	expunge_uid = test_move.expunge_uids[test_move.attempts - 1];
	if (mail->uid == test_move.first_uid && expunge_uid != 0)
		test_import_expunge_mail(box, expunge_uid);
	if (mail->uid == expunge_uid &&
	    strcmp(box->storage->name, "mdbox") == 0) {
		/* mdbox could still copy the mail until it's purged */
		mail_storage_set_error(box->storage, MAIL_ERROR_EXPUNGED,
				       "Mail was expunged");
		mailbox_save_cancel(&ctx);
		return -1;
	}
	return test_move.orig_copy(ctx, mail);
}

static const char *test_import_get_mails(struct mailbox *box)
{
	struct mailbox_transaction_context *trans;
	struct mailbox_status status;
	struct mail *mail;
	string_t *str = t_str_new(64);
	const char *guid;

	test_assert(mailbox_sync(box, 0) == 0);
	mailbox_get_open_status(box, STATUS_MESSAGES, &status);
	trans = mailbox_transaction_begin(box, 0, __func__);
	mail = mail_alloc(trans, 0, NULL);
	for (uint32_t seq = 1; seq <= status.messages; seq++) {
		mail_set_seq(mail, seq);
		test_assert(mail_get_special(mail, MAIL_FETCH_GUID, &guid) == 0);
		str_printfa(str, "%s%u:%s", seq == 1 ? "" : " ",
			    mail->uid, guid);
	}
	mail_free(&mail);
	test_assert(mailbox_transaction_commit(&trans) == 0);
	return str_c(str);
}

static void
test_import_run(struct mailbox *box, const struct test_import *test,
		unsigned int commit_msgs_interval)
{
	const struct dsync_mailbox_import_settings set = {
		.remote_uid_next = test->remote_uid_next,
		.commit_msgs_interval = commit_msgs_interval,
		.flags = DSYNC_MAILBOX_IMPORT_FLAG_MASTER_BRAIN |
			DSYNC_MAILBOX_IMPORT_FLAG_WANT_MAIL_REQUESTS |
			DSYNC_MAILBOX_IMPORT_FLAG_MAILS_HAVE_GUIDS,
	};
	struct dsync_brain brain = { .box = box };
	struct dsync_mailbox_importer *importer;
	const struct dsync_mail_request *request;
	const char *changes_during_sync;
	uint32_t last_common_uid, last_messages_count;
	uint64_t last_common_modseq, last_common_pvt_modseq;
	bool pvt_too_old, require_full_resync;
	unsigned int expunge_count = 0;
	enum mail_error error;
	int ret;

	test_assert(dsync_transaction_log_scan_init(&brain, UINT32_MAX, 0, 0,
						    &pvt_too_old) >= 0);
	importer = dsync_mailbox_import_init(box, brain.log_scan, &set);

	for (unsigned int i = 0; test->remote_mails[i].uid != 0; i++) {
		const struct dsync_mail_change change = {
			.type = DSYNC_MAIL_CHANGE_TYPE_SAVE,
			.uid = test->remote_mails[i].uid,
			.guid = test->remote_mails[i].guid,
			.virtual_size = UOFF_T_MAX,
		};
		test_assert(dsync_mailbox_import_change(importer, &change) == 0);
	}
	test_assert(dsync_mailbox_import_changes_finish(importer) == 0);
	while ((request = dsync_mailbox_import_next_request(importer)) != NULL)
		test_assert(request->guid != NULL);

	if (test->new_local_guids[0] != NULL)
		test_import_save_new_local_mails(box, test->new_local_guids);
	while (test->expunge_uids[expunge_count] != 0)
		expunge_count++;
	if (expunge_count > 0) {
		i_zero(&test_move);
		test_move.orig_copy = box->v.copy;
		test_move.first_uid = test->local_uid_next;
		test_move.expunge_uids = test->expunge_uids;
		box->v.copy = test_import_copy;
	}

	/* remote sends the mails sorted by their UIDs */
	for (unsigned int i = 0; i < test->recv_count; i++) {
		struct dsync_mail mail = {
			/* skip over the first mail that already exists */
			.guid = test->remote_mails[i + 1].guid,
			.input = i_stream_create_from_data("a: b\n\nbody\n", 11),
		};
		test_assert(dsync_mailbox_import_mail(importer, &mail) == 0);
		i_stream_unref(&mail.input);
	}

	/* each failed attempt logs an error */
	test_expect_errors(expunge_count);
	ret = dsync_mailbox_import_deinit(&importer, test->finished,
		&last_common_uid, &last_common_modseq, &last_common_pvt_modseq,
		&last_messages_count, &changes_during_sync,
		&require_full_resync, &error);
	test_expect_no_more_errors();
	if (expunge_count > 0) {
		test_assert(ret < 0);
		test_assert(error == MAIL_ERROR_EXPUNGED);
	} else if (test->finished) {
		test_assert(ret == 0);
		test_assert(error == MAIL_ERROR_NONE);
	} else {
		test_assert(ret < 0);
		test_assert(error == MAIL_ERROR_TEMP);
	}
	dsync_transaction_log_scan_deinit(&brain.log_scan);
}

static void test_dsync_mailbox_import(void)
{
	static const char *const drivers[] = { "sdbox", "mdbox", "maildir" };
	static const unsigned int commit_msgs_intervals[] = { 100, 2 };
	struct test_mail_storage_ctx *ctx;
	struct mailbox *box;
	unsigned int d, i, j;

	for (d = 0; d < N_ELEMENTS(drivers); d++)
	for (i = 0; i < N_ELEMENTS(commit_msgs_intervals); i++)
	for (j = 0; j < N_ELEMENTS(import_tests); j++) T_BEGIN {
		const struct test_import *test = &import_tests[j];
		const char *result = test->result;
		struct test_mail_storage_settings set = {
			.driver = drivers[d],
		};

		test_begin(t_strdup_printf(
			"dsync %s import: %s (%s, commit interval %u)",
			test->finished ? "finished" : "interrupted",
			test->name, drivers[d], commit_msgs_intervals[i]));
		ctx = test_mail_storage_init();
		test_mail_storage_init_user(ctx, &set);
		box = mailbox_alloc(ctx->user->namespaces->list, "INBOX", 0);
		test_assert(mailbox_open(box) == 0);

		test_import_save_mails(box, test);
		test_import_run(box, test, commit_msgs_intervals[i]);
		if (commit_msgs_intervals[i] < test->recv_count &&
		    test->intermediate_result != NULL)
			result = test->intermediate_result;
		test_assert_strcmp(test_import_get_mails(box), result);

		mailbox_free(&box);
		test_mail_storage_deinit_user(ctx);
		test_mail_storage_deinit(&ctx);
		test_end();
	} T_END;
}

int main(int argc, char **argv)
{
	static void (*const test_functions[])(void) = {
		test_dsync_mailbox_import,
		NULL
	};
	const enum master_service_flags service_flags =
		MASTER_SERVICE_FLAG_STANDALONE |
		MASTER_SERVICE_FLAG_DONT_SEND_STATS |
		MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
		MASTER_SERVICE_FLAG_NO_SSL_INIT |
		MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME;
	int ret;

	master_service = master_service_init("test-dsync-mailbox-import",
					     service_flags, &argc, &argv, "");
	test_dir_init("test-dsync-mailbox-import");
	ret = test_run(test_functions);
	master_service_deinit(&master_service);
	return ret;
}
