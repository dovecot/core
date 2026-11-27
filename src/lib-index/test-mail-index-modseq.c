/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "buffer.h"
#include "test-common.h"
#include "test-mail-index.h"
#include "mail-index-modseq.h"
#include "mail-index-util.h"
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

/* Write dovecot.index with a modseq extension of the given record and header
   size, and a log that the index is synced with. */
static void
test_write_modseq_rec_size_index(uint32_t messages_count, uint32_t record_size,
				 uint16_t modseq_offset, uint16_t modseq_size,
				 uint32_t modseq_hdr_size, bool modseqs_synced)
{
	struct mail_transaction_log_header log_hdr = {
		.major_version = MAIL_TRANSACTION_LOG_MAJOR_VERSION,
		.minor_version = MAIL_TRANSACTION_LOG_MINOR_VERSION,
		.hdr_size = sizeof(log_hdr),
		.indexid = 1000000,
		.file_seq = 1,
		.create_stamp = 1000000,
	};
	struct {
		struct mail_transaction_header hdr;
		struct mail_transaction_flag_update u;
	} log_rec = {
		.hdr = {
			.size = mail_index_uint32_to_offset(sizeof(log_rec)),
			.type = MAIL_TRANSACTION_FLAG_UPDATE |
				MAIL_TRANSACTION_EXTERNAL,
		},
		.u = { .uid1 = 1, .uid2 = 1 },
	};
	const uint32_t log_size = sizeof(log_hdr) + sizeof(log_rec);
	struct {
		struct mail_index_ext_header ext;
		char name[8];
		struct mail_index_modseq_header modseq_hdr;
	} ext = {
		.ext = {
			.hdr_size = modseq_hdr_size,
			/* the reset must not make the resize ignored */
			.reset_id = 1,
			.record_offset = modseq_offset,
			.record_size = modseq_size,
			.record_align = 1,
			.name_size = strlen(MAIL_INDEX_MODSEQ_EXT_NAME),
		},
		.name = MAIL_INDEX_MODSEQ_EXT_NAME,
		.modseq_hdr = {
			/* larger than the uid and flags in a record */
			.highest_modseq = 0x700000002ULL,
			.log_seq = modseqs_synced ? 1 : 0,
			.log_offset = modseqs_synced ? log_size : 0,
		},
	};
	/* modseq_hdr_size is a multiple of 8 and at most the header's size */
	const size_t ext_size = sizeof(ext) - sizeof(ext.modseq_hdr) +
		modseq_hdr_size;
	struct mail_index_header hdr = {
		.major_version = MAIL_INDEX_MAJOR_VERSION,
		.minor_version = MAIL_INDEX_MINOR_VERSION,
		.base_header_size = sizeof(hdr),
		.header_size = sizeof(hdr) + ext_size,
		.record_size = record_size,
		.indexid = 1000000,
		.uid_validity = 1234,
		.next_uid = messages_count + 1,
		.messages_count = messages_count,
		.first_recent_uid = 1,
		.first_unseen_uid_lowwater = 1,
		.first_deleted_uid_lowwater = 1,
		.log_file_seq = 1,
		.log_file_tail_offset = log_size,
		.log_file_head_offset = log_size,
	};
	buffer_t *buf = t_buffer_create(sizeof(hdr) + ext_size +
					messages_count * record_size);

#ifndef WORDS_BIGENDIAN
	hdr.compat_flags = MAIL_INDEX_COMPAT_LITTLE_ENDIAN;
	log_hdr.compat_flags = MAIL_INDEX_COMPAT_LITTLE_ENDIAN;
#endif
	buffer_append(buf, &hdr, sizeof(hdr));
	buffer_append(buf, &ext, ext_size);
	for (uint32_t uid = 1; uid <= messages_count; uid++) {
		struct mail_index_record rec;

		/* zero the padding too */
		i_zero(&rec);
		rec.uid = uid;
		buffer_append(buf, &rec, sizeof(rec));
		/* the extension data isn't a valid modseq */
		for (uint32_t n = sizeof(rec); n < record_size; n++)
			buffer_append_c(buf, 0xff);
	}
	test_mail_index_write_file("test.dovecot.index", buf->data, buf->used);

	buffer_set_used_size(buf, 0);
	buffer_append(buf, &log_hdr, sizeof(log_hdr));
	buffer_append(buf, &log_rec, sizeof(log_rec));
	test_mail_index_write_file("test.dovecot.index.log", buf->data, buf->used);
}

static void test_mail_index_modseq_repair_twice(void)
{
	struct mail_index *index, *index2;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint64_t modseq;

	test_begin("mail index modseq extension repaired by two processes");
	index = test_mail_index_init(TRUE);
	test_mail_index_close(&index);
	test_write_modseq_rec_size_index(5, 12, 8, 1, 16, TRUE);
	index = test_mail_index_open(FALSE);
	index2 = test_mail_index_open(FALSE);

	/* the first process repairs the extension and changes a mail */
	mail_index_modseq_enable(index);
	test_assert(mail_index_have_modseq_tracking(index));
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	/* the log scan of a later repair wouldn't find this modseq */
	mail_index_update_modseq(trans, 1, 1000);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	view = mail_index_view_open(index);
	modseq = mail_index_modseq_lookup(view, 1);
	test_assert(modseq >= 1000);
	mail_index_view_close(&view);

	/* the second one hasn't seen the repair, but doesn't undo it */
	mail_index_modseq_enable(index2);
	test_assert(mail_index_have_modseq_tracking(index2));
	test_assert(mail_index_refresh(index) == 0);
	view = mail_index_view_open(index);
	test_assert_cmp(mail_index_modseq_lookup(view, 1), ==, modseq);
	test_assert_cmp(mail_index_modseq_get_highest(view), >=, modseq);
	mail_index_view_close(&view);

	test_mail_index_close(&index2);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_modseq_wrong_rec_size(void)
{
	static const struct {
		uint32_t messages_count;
		uint32_t record_size;
		uint16_t modseq_offset, modseq_size;
		uint32_t modseq_hdr_size;
		bool modseqs_synced;
	} tests[] = {
		/* the records end 4 bytes before a 4096 byte allocation, and
		   the last modseq is read and written past it */
		{ 341, 12, 11, 1, 16, FALSE },
		/* the modseq of an appended mail is written over its uid */
		{ 5, 8, 0, 0, 16, TRUE },
		/* the modseqs aren't aligned */
		{ 5, 16, 5, 8, 16, TRUE },
		/* the records are too large */
		{ 5, 24, 8, 16, 16, TRUE },
		/* the records and the header are too small */
		{ 5, 12, 8, 1, 8, TRUE },
	};
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_view_sync_ctx *sync_ctx;
	struct mail_index_view_sync_rec sync_rec;
	bool delayed_expunges;
	uint32_t ext_idx, uid, count;

	test_begin("mail index modseq extension with wrong record size or alignment");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		count = tests[i].messages_count;
		index = test_mail_index_init(TRUE);
		test_mail_index_close(&index);
		test_write_modseq_rec_size_index(count,
			tests[i].record_size, tests[i].modseq_offset,
			tests[i].modseq_size, tests[i].modseq_hdr_size,
			tests[i].modseqs_synced);

		/* the modseq extension is ignored */
		index = test_mail_index_open(FALSE);
		test_assert_idx(!mail_index_have_modseq_tracking(index), i);
		view = mail_index_view_open(index);
		test_assert_idx(mail_index_view_get_messages_count(view) == count, i);
		test_assert_idx(mail_index_modseq_lookup(view, count) ==
				I_MAX(mail_index_modseq_get_highest(view), 1), i);

		/* syncing the view appends the mail to the view's own map */
		test_append_mail(index, count + 1);
		sync_ctx = mail_index_view_sync_begin(view, 0);
		while (mail_index_view_sync_next(sync_ctx, &sync_rec)) ;
		test_assert_idx(mail_index_view_sync_commit(&sync_ctx,
						&delayed_expunges) == 0, i);
		mail_index_lookup_uid(view, count + 1, &uid);
		test_assert_idx(uid == count + 1, i);
		mail_index_view_close(&view);

		/* enabling modseqs fixes the record size */
		mail_index_modseq_enable(index);
		test_assert_idx(mail_index_have_modseq_tracking(index), i);
		test_assert_idx(mail_index_map_get_modseq_ext_idx(index->map,
								  &ext_idx), i);
		view = mail_index_view_open(index);
		for (uint32_t seq = 1; seq <= count + 1; seq++) {
			uint64_t modseq = mail_index_modseq_lookup(view, seq);

			test_assert_idx(modseq > 0, i);
			test_assert_idx(modseq <=
					mail_index_modseq_get_highest(view), i);
		}
		mail_index_view_close(&view);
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
		test_mail_index_modseq_wrong_rec_size,
		test_mail_index_modseq_repair_twice,
		NULL
	};
	test_dir_init("mail-index-modseq");
	return test_run(test_functions);
}
