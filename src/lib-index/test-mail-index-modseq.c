/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "test-common.h"
#include "test-mail-index.h"
#include "mail-index-modseq.h"
#include "mail-transaction-log-private.h"

static void test_mail_index_modseq_get_next_log_offset(void)
{
	static const struct {
		uint32_t log_seq;
		uoff_t log_offset;
	} tests[] = {
		{ 0, 0 },
		{ 2, 40 },
		{ 2, 148 },
		{ 2, 164 },
		{ 3, 40 },
		{ 3, 56 },
		{ 3, 72 },
		{ 3, 88 },
	};
	struct mail_index *index;
	struct mail_index_view *view, *view2;
	struct mail_index_transaction *trans;
	uint32_t seq, uid;

	test_begin("mail_transaction_log_file_get_modseq_next_offset()");
	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	mail_index_modseq_enable(index);

	trans = mail_index_transaction_begin(view, 0);
	uid = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid, sizeof(uid), TRUE);
	test_assert(mail_index_transaction_commit(&trans) == 0);

	for (uid = 1; uid <= 3; uid++) {
		trans = mail_index_transaction_begin(view, 0);
		mail_index_append(trans, uid, &seq);
		test_assert(mail_index_transaction_commit(&trans) == 0);
	}
	test_assert(mail_transaction_log_file_lock(index->log->head) == 0);
	test_assert(mail_transaction_log_rotate(index->log, FALSE) == 0);
	mail_transaction_log_file_unlock(index->log->head, "rotating");
	for (uid = 4; uid <= 6; uid++) {
		trans = mail_index_transaction_begin(view, 0);
		mail_index_append(trans, uid, &seq);
		test_assert(mail_index_transaction_commit(&trans) == 0);
	}

	view2 = mail_index_view_open(index);
	for (uint64_t modseq = 1; modseq <= 7; modseq++) {
		uint32_t log_seq = 0;
		uoff_t log_offset;

		test_assert_idx(mail_index_modseq_get_next_log_offset(view2, modseq, &log_seq, &log_offset) == (tests[modseq].log_seq != 0), modseq);
		test_assert_idx(tests[modseq].log_seq == log_seq && tests[modseq].log_offset == log_offset, modseq);
	}

	mail_index_view_close(&view);
	mail_index_view_close(&view2);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_modseq_enable_broken_hdr_size(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const struct mail_index_modseq_header *modseq_hdr;
	uint32_t seq, uid;

	test_begin("mail_index_modseq_enable() with broken header size");
	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	mail_index_modseq_enable(index);
	test_assert(mail_index_have_modseq_tracking(index));

	trans = mail_index_transaction_begin(view, 0);
	uid = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid, sizeof(uid), TRUE);
	mail_index_append(trans, 1, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);

	/* corrupt the modseq header size */
	trans = mail_index_transaction_begin(view, 0);
	mail_index_ext_resize_hdr(trans, index->modseq_ext_id, 8);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	test_assert(!mail_index_have_modseq_tracking(index));

	/* enabling modseqs fixes the header size */
	mail_index_modseq_enable(index);
	test_assert(mail_index_have_modseq_tracking(index));
	modseq_hdr = mail_index_map_get_modseq_header(index->map);
	uint64_t highest_modseq = modseq_hdr->highest_modseq;
	test_assert(highest_modseq > 0);

	/* the header is updated again */
	trans = mail_index_transaction_begin(view, 0);
	mail_index_append(trans, 2, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	modseq_hdr = mail_index_map_get_modseq_header(index->map);
	test_assert(modseq_hdr->highest_modseq > highest_modseq);

	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_append_mail(struct mail_index *index, uint32_t uid)
{
	struct mail_index_view *view = mail_index_view_open(index);
	struct mail_index_transaction *trans;
	uint32_t seq;

	trans = mail_index_transaction_begin(view, 0);
	if (uid == 1) {
		uint32_t uid_validity = 1234;
		mail_index_update_header(trans,
			offsetof(struct mail_index_header, uid_validity),
			&uid_validity, sizeof(uid_validity), TRUE);
	}
	mail_index_append(trans, uid, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
}

/* Write a modseq extension intro with the given header size to the log */
static void
test_append_modseq_intro(struct mail_index *index, uint32_t hdr_size)
{
	struct mail_transaction_log_append_ctx *ctx;
	struct {
		struct mail_transaction_ext_intro intro;
		char name[8];
	} intro = {
		.intro = {
			.ext_id = UINT32_MAX,
			.hdr_size = hdr_size,
			.record_size = sizeof(uint64_t),
			.record_align = sizeof(uint64_t),
			.name_size = strlen(MAIL_INDEX_MODSEQ_EXT_NAME),
		},
		.name = MAIL_INDEX_MODSEQ_EXT_NAME,
	};

	test_assert(mail_transaction_log_append_begin(index, 0, &ctx) == 0);
	mail_transaction_log_append_add(ctx, MAIL_TRANSACTION_EXT_INTRO,
					&intro, sizeof(intro));
	test_assert(mail_transaction_log_append_commit(&ctx) == 0);
}

static void test_mail_index_modseq_short_hdr(void)
{
	static const uint32_t hdr_sizes[] = { 0, 8 };
	struct mail_index *index;
	struct mail_index_view *view, *view2, *view3;
	struct mail_index_view_sync_ctx *sync_ctx;
	struct mail_index_sync_ctx *index_sync_ctx;
	struct mail_index_view_sync_rec sync_rec;
	struct mail_index_transaction *trans;
	bool delayed_expunges;

	test_begin("mail index modseq header with unexpected size");
	for (unsigned int i = 0; i < N_ELEMENTS(hdr_sizes); i++) {
		index = test_mail_index_init(TRUE);
		test_append_mail(index, 1);
		test_append_mail(index, 2);
		test_append_modseq_intro(index, hdr_sizes[i]);
		test_assert_idx(mail_index_refresh(index) == 0, i);
		test_assert_idx(!mail_index_have_modseq_tracking(index), i);

		/* view and view2 share the map, so the view sync copies it
		   into an exactly sized header buffer that valgrind checks */
		view = mail_index_view_open(index);
		view2 = mail_index_view_open(index);
		test_assert_idx(mail_index_sync_begin(index, &index_sync_ctx,
						      &view3, &trans, 0) == 1, i);
		mail_index_expunge(trans, 1);
		test_assert_idx(mail_index_sync_commit(&index_sync_ctx) == 0, i);

		sync_ctx = mail_index_view_sync_begin(view, 0);
		while (mail_index_view_sync_next(sync_ctx, &sync_rec)) ;
		test_assert_idx(mail_index_view_sync_commit(&sync_ctx,
							    &delayed_expunges) == 0, i);
		test_assert_idx(mail_index_view_get_messages_count(view) == 1, i);
		mail_index_view_close(&view);
		mail_index_view_close(&view2);
		test_mail_index_deinit(&index);
	}
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_index_modseq_get_next_log_offset,
		test_mail_index_modseq_enable_broken_hdr_size,
		test_mail_index_modseq_short_hdr,
		NULL
	};
	test_dir_init("mail-index-modseq");
	return test_run(test_functions);
}
