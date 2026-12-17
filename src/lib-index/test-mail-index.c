/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "write-full.h"
#include "test-common.h"
#include "test-mail-index.h"
#include "mail-index-alloc-cache.h"
#include "mail-index-strmap.h"
#include "mail-transaction-log-private.h"

static void test_mail_index_rotate(void)
{
	struct mail_index *index, *index2;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_transaction_log_file *file;
	const char *reason;

	test_begin("mail index rotate");
	index = test_mail_index_init(TRUE);
	index2 = test_mail_index_open(FALSE);
	view = mail_index_view_open(index);

	/* First rotation of the index. The view will point to the old index. */
	trans = mail_index_transaction_begin(view, 0);
	mail_index_reset(trans);
	test_assert(mail_index_transaction_commit(&trans) == 0);

	/* Second rotation of the index. The log head doesn't have any extra
	   references. */
	trans = mail_index_transaction_begin(view, 0);
	mail_index_reset(trans);
	test_assert(mail_index_transaction_commit(&trans) == 0);

	/* The 2nd index's log head also doesn't have any extra references.
	   Check that it doesn't crash. */
	test_assert(mail_transaction_log_find_file(index2->log, 3, FALSE, &file, &reason) == 0);

	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_mail_index_deinit(&index2);
	test_end();
}

static void test_mail_index_log_refresh_rotation_race(void)
{
	struct mail_index *index, *index2;
	struct mail_index_view *view, *view2;
	struct mail_index_transaction *trans;
	struct mail_transaction_log_file *file;
	const char *reason, *log_path, *log2_path;
	uint32_t file_seq, seq;
	uoff_t file_offset;
	unsigned int i;

	test_begin("mail index log refresh rotation race");
	index = test_mail_index_init(TRUE);
	log_path = t_strconcat(test_mail_index_get_dir(),
			       "/test.dovecot.index.log", NULL);
	log2_path = t_strconcat(log_path, ".2", NULL);

	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	/* Rotate twice, so .log.2 also exists */
	for (i = 0; i < 2; i++) {
		test_assert(mail_transaction_log_sync_lock(index->log, "test",
			&file_seq, &file_offset) == 0);
		mail_index_write(index, TRUE, "test");
		mail_transaction_log_sync_unlock(index->log, "test");
	}

	/* Second "process" opens the index and sees the latest log head */
	index2 = test_mail_index_open(FALSE);
	uint32_t base_seq = index2->log->head->hdr.file_seq;

	/* First index rotates again: .log=base+1, .log.2=base */
	test_assert(mail_transaction_log_sync_lock(index->log, "test",
		&file_seq, &file_offset) == 0);
	mail_index_write(index, TRUE, "test");
	mail_transaction_log_sync_unlock(index->log, "test");

	/* Simulate the middle of the next rotation: the new log file has
	   been hard-linked to .log.2, but the newer .log hasn't been
	   created yet, so both .log and .log.2 point to the base+1 file. */
	test_assert(i_unlink(log2_path) == 0);
	test_assert(link(log_path, log2_path) == 0);

	/* index2 (head=base) tries to find an already deleted file seq,
	   e.g. for syncing a view. It opens .log.2 and finds base+1 in it,
	   which gets added to its file list, while its head still points
	   to base. */
	test_assert(mail_transaction_log_find_file(index2->log, base_seq - 2,
						   FALSE, &file, &reason) == 0);

	/* index2 appends to the log. Refreshing the log sees that the .log
	   inode differs from its head (base), but reopening .log finds the
	   same base+1 file that is already opened via the .log.2 path.
	   This must not fail the append. */
	view2 = mail_index_view_open(index2);
	trans = mail_index_transaction_begin(view2,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_append(trans, 2, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view2);
	test_assert(index2->log->head->hdr.file_seq == base_seq + 1);

	test_mail_index_close(&index2);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_log_rotate_max_file_seq(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const char *path;
	uint32_t file_seq, seq;
	uoff_t file_offset;
	int fd;

	test_begin("mail index log rotate max file_seq");
	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	/* write dovecot.index without rotating */
	test_assert(mail_transaction_log_sync_lock(index->log, "test",
		&file_seq, &file_offset) == 0);
	mail_index_write(index, FALSE, "test");
	mail_transaction_log_sync_unlock(index->log, "test");
	test_mail_index_close(&index);

	/* set the highest allowed file_seq to both the log and the index */
	file_seq = MAIL_TRANSACTION_LOG_MAX_FILE_SEQ;
	path = t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index.log", NULL);
	fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert(pwrite(fd, &file_seq, sizeof(file_seq),
		offsetof(struct mail_transaction_log_header, file_seq)) ==
		sizeof(file_seq));
	i_close_fd(&fd);
	path = t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index", NULL);
	fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert(pwrite(fd, &file_seq, sizeof(file_seq),
		offsetof(struct mail_index_header, log_file_seq)) ==
		sizeof(file_seq));
	i_close_fd(&fd);

	index = test_mail_index_open(FALSE);
	test_assert(index->log->head->hdr.file_seq ==
		    MAIL_TRANSACTION_LOG_MAX_FILE_SEQ);

	/* rotating must not create a log file older than the head */
	test_assert(mail_transaction_log_sync_lock(index->log, "test",
		&file_seq, &file_offset) == 0);
	mail_index_write(index, TRUE, "test");
	mail_transaction_log_sync_unlock(index->log, "test");
	test_assert(index->log->head->hdr.file_seq >
		    MAIL_TRANSACTION_LOG_MAX_FILE_SEQ);

	/* changes written to the new log file are seen */
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_append(trans, 2, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	test_assert(mail_index_refresh(index) == 0);
	view = mail_index_view_open(index);
	test_assert(mail_index_view_get_messages_count(view) == 2);
	mail_index_view_close(&view);

	test_mail_index_deinit(&index);
	test_end();
}

static void
test_mail_index_new_extension_rotate_write(struct mail_index *index2,
					   uint32_t uid)
{
	struct mail_index_view *view2;
	struct mail_index_transaction *trans;
	uint32_t hdr_ext_id, rec_ext_id, file_seq, seq, rec_ext = 0x12345678;
	uoff_t file_offset;

	/* Rotate the index in the index */
	test_assert(mail_transaction_log_sync_lock(index2->log, "test",
						   &file_seq, &file_offset) == 0);
	mail_index_write(index2, TRUE, "test");
	mail_transaction_log_sync_unlock(index2->log, "test");

	/* Write a new extension header to the 2nd index. */
	hdr_ext_id = mail_index_ext_register(index2, "test",
					     sizeof(hdr_ext_id), 0, 0);
	rec_ext_id = mail_index_ext_register(index2, "test-rec", 0,
					     sizeof(uint32_t), sizeof(uint32_t));
	view2 = mail_index_view_open(index2);
	trans = mail_index_transaction_begin(view2,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header_ext(trans, hdr_ext_id, 0,
				     &hdr_ext_id, sizeof(hdr_ext_id));
	mail_index_append(trans, uid, &seq);
	mail_index_update_ext(trans, seq, rec_ext_id, &rec_ext, NULL);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view2);
}

static void test_mail_index_new_extension_sync(struct mail_index_view *view)
{
	struct mail_index_view_sync_ctx *sync_ctx;
	struct mail_index_view_sync_rec sync_rec;
	bool delayed_expunges;

	test_assert(mail_index_refresh(view->index) == 0);
	sync_ctx = mail_index_view_sync_begin(view,
		MAIL_INDEX_VIEW_SYNC_FLAG_NOEXPUNGES);
	test_assert(!mail_index_view_sync_next(sync_ctx, &sync_rec));
	test_assert(mail_index_view_sync_commit(&sync_ctx, &delayed_expunges) == 0);
}

static void test_mail_index_new_extension(void)
{
	struct mail_index *index, *index2;
	struct mail_index_view *view, *view2;
	struct mail_index_transaction *trans;
	uint32_t seq, rec_ext_id, rec_ext = 0x12345678;

	test_begin("mail index new extension");
	index = test_mail_index_init(TRUE);
	index2 = test_mail_index_open(FALSE);
	view = mail_index_view_open(index);

	rec_ext_id = mail_index_ext_register(index, "test-rec", 0,
					     sizeof(uint32_t), sizeof(uint32_t));

	/* Save two mails */
	uint32_t uid_validity = 123456;
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	mail_index_update_ext(trans, seq, rec_ext_id, &rec_ext, NULL);
	mail_index_append(trans, 2, &seq);
	mail_index_update_ext(trans, seq, rec_ext_id, &rec_ext, NULL);
	test_assert(mail_index_transaction_commit(&trans) == 0);

	/* refresh indexes and view */
	test_assert(mail_index_refresh(index2) == 0);
	mail_index_view_close(&view);
	view = mail_index_view_open(index);

	/* Expunge the mail in the 2nd index */
	view2 = mail_index_view_open(index2);
	trans = mail_index_transaction_begin(view2,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_expunge(trans, 1);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view2);

	/* Sync the first view without expunges */
	test_mail_index_new_extension_sync(view);

	for (unsigned int i = 0; i < 3; i++)
		test_mail_index_new_extension_rotate_write(index2, 3 + i);

	/* Sync the first view. It needs to generate the missing view. */
	test_expect_error_string("generating missing logs");
	test_mail_index_new_extension_sync(view);
	test_expect_no_more_errors();
	test_assert(mail_index_get_header(view)->messages_count == 5);

	/* Make sure the extensions records are still there.
	   Note that this works, because the extensions are looked up from the
	   newly refreshed index, not the old index. */
	for (seq = 1; seq <= 5; seq++) {
		const void *data;
		bool expunged;
		mail_index_lookup_ext(view, seq, rec_ext_id, &data, &expunged);
		test_assert_idx(memcmp(data, &rec_ext, sizeof(rec_ext)) == 0, seq);
	}

	/* Once more rotate and write using the new extension */
	test_mail_index_new_extension_rotate_write(index2, 6);
	/* Make sure the first view understands the new extension by ID */
	test_mail_index_new_extension_sync(view);

	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_mail_index_deinit(&index2);
	test_end();
}

static void test_mail_index_corruption_message_count(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	test_begin("mail index corruption: message count");
	index = test_mail_index_init(TRUE);

	/* make dovecot.index at least MAIL_INDEX_MMAP_MIN_SIZE bytes */
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);

	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
				 offsetof(struct mail_index_header, uid_validity),
				 &uid_validity, sizeof(uid_validity), TRUE);

	uint32_t seq;
	for (uint32_t uid = 1; uid <= 10000; uid++)
		mail_index_append(trans, uid, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	/* write dovecot.index */
	struct mail_index_sync_ctx *sync_ctx;
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	test_mail_index_close(&index);

	/* write a corrupted messages_count */
	const char *path = t_strconcat(test_mail_index_get_dir(),
				       "/test.dovecot.index", NULL);
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);

	uint32_t messages_count = 0x80000000;
	test_assert(pwrite(fd, &messages_count, sizeof(messages_count),
			   offsetof(struct mail_index_header, messages_count)) ==
		    sizeof(messages_count));
	i_close_fd(&fd);

	test_expect_error_string_n_times("test.dovecot.index", 3);
	index = test_mail_index_open(FALSE);
	test_expect_no_more_errors();
	test_mail_index_deinit(&index);

	test_end();
}

static void test_mail_index_corruption_record_size_zero(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	test_begin("mail index corruption: record_size zero");
	index = test_mail_index_init(TRUE);

	/* make dovecot.index at least MAIL_INDEX_MMAP_MIN_SIZE bytes */
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);

	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
				 offsetof(struct mail_index_header, uid_validity),
				 &uid_validity, sizeof(uid_validity), TRUE);

	uint32_t seq;
	for (uint32_t uid = 1; uid <= 10000; uid++)
		mail_index_append(trans, uid, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	/* write dovecot.index */
	struct mail_index_sync_ctx *sync_ctx;
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	test_mail_index_close(&index);

	/* write a corrupted record_size */
	const char *path = t_strconcat(test_mail_index_get_dir(),
				       "/test.dovecot.index", NULL);
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);

	uint32_t record_size = 0;
	test_assert(pwrite(fd, &record_size, sizeof(record_size),
			   offsetof(struct mail_index_header, record_size)) ==
		    sizeof(record_size));
	i_close_fd(&fd);

	test_expect_error_string("record_size too small");
	index = test_mail_index_open(FALSE);
	test_expect_no_more_errors();
	test_mail_index_deinit(&index);

	test_end();
}

static void test_mail_index_log_garbage_at_eof(void)
{
	static const unsigned char garbage[8] = { 0 };
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_sync_ctx *sync_ctx = NULL;
	struct mail_index_view *sync_view;
	struct mail_index_transaction *sync_trans;
	struct mail_transaction_log_file *file;
	const char *path;
	struct stat st;
	uoff_t old_sync_offset;
	uint32_t seq, old_file_seq;
	int fd;

	test_begin("mail index log garbage at EOF");
	index = test_mail_index_init(TRUE);

	/* Write something to the log */
	uint32_t uid_validity = 123456;
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	test_assert_cmp(mail_index_transaction_commit(&trans), ==, 0);
	mail_index_view_close(&view);

	file = index->log->head;
	old_file_seq = file->hdr.file_seq;
	old_sync_offset = file->sync_offset;

	/* Simulate a transaction that another process couldn't write fully */
	path = t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index.log", NULL);
	fd = open(path, O_RDWR | O_APPEND);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert_cmp(write_full(fd, garbage, sizeof(garbage)), ==, 0);
	i_close_fd(&fd);

	/* Syncing must rotate the log instead of truncating the garbage
	   away. */
	test_assert_cmp(mail_index_sync_begin(index, &sync_ctx, &sync_view,
					      &sync_trans, 0), >=, 0);
	if (sync_ctx != NULL)
		test_assert_cmp(mail_index_sync_commit(&sync_ctx), ==, 0);

	file = index->log->head;
	test_assert_ucmp(file->hdr.file_seq, ==, old_file_seq + 1);
	test_assert_ucmp(file->hdr.prev_file_seq, ==, old_file_seq);
	test_assert_ucmp(file->hdr.prev_file_offset, ==, old_sync_offset);
	test_assert(!file->garbage_at_eof);

	/* The old log still has the partially written transaction */
	path = t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index.log.2", NULL);
	if (stat(path, &st) < 0)
		i_fatal("stat(%s) failed: %m", path);
	test_assert_ucmp((uoff_t)st.st_size, ==,
			 old_sync_offset + sizeof(garbage));

	/* Appending works again */
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_append(trans, 2, &seq);
	test_assert_cmp(mail_index_transaction_commit(&trans), ==, 0);
	mail_index_view_close(&view);
	test_assert_ucmp(index->log->head->hdr.file_seq, ==, old_file_seq + 1);

	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_log_rotate_at_close(void)
{
	static const unsigned char garbage[8] = { 0 };
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_transaction_log_file *file;
	const char *path;
	uoff_t old_sync_offset;
	uint32_t seq, old_file_seq;
	int fd;

	test_begin("mail index log rotate at close");
	index = test_mail_index_init(TRUE);

	uint32_t uid_validity = 123456;
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	test_assert_cmp(mail_index_transaction_commit(&trans), ==, 0);
	mail_index_view_close(&view);

	file = index->log->head;
	old_file_seq = file->hdr.file_seq;
	old_sync_offset = file->sync_offset;

	path = t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index.log", NULL);
	fd = open(path, O_RDWR | O_APPEND);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert_cmp(write_full(fd, garbage, sizeof(garbage)), ==, 0);
	i_close_fd(&fd);

	/* Simulate this process having failed to fully write the transaction.
	   The rotation must not be left for the next process, which couldn't
	   append to the log either. */
	mail_transaction_log_file_set_garbage_at_eof(file, "test");
	test_mail_index_close(&index);

	index = test_mail_index_open(FALSE);
	test_assert_ucmp(index->log->head->hdr.file_seq, ==, old_file_seq + 1);
	test_assert_ucmp(index->log->head->hdr.prev_file_seq, ==, old_file_seq);
	test_assert_ucmp(index->log->head->hdr.prev_file_offset, ==,
			 old_sync_offset);

	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_map_fsck_fail_restores_map(void)
{
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *sync_view;
	struct mail_index_transaction *sync_trans;
	const char *idx_path;
	uint32_t seen_count;
	int fd;

	test_begin("mail index map: fsck fail restores old map");

	/* Create a valid index and force the .index file to be written. */
	index = test_mail_index_init(TRUE);
	int ret = mail_index_sync_begin(index, &sync_ctx, &sync_view,
					&sync_trans, 0);
	test_assert_cmp(ret, >, 0);
	mail_index_write(index, FALSE, "test");
	ret = mail_index_sync_commit(&sync_ctx);
	test_assert_cmp(ret, ==, 0);
	test_mail_index_close(&index);

	/* Corrupt seen_messages_count > messages_count (0 messages, so 1 > 0).
	 * mail_index_map_check_header() returns 0 (soft error) for this,
	 * which triggers mail_index_fsck() inside mail_index_map_latest_file(). */
	idx_path = t_strconcat(test_mail_index_get_dir(),
			       "/test.dovecot.index", NULL);
	fd = open(idx_path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", idx_path);
	seen_count = 1;
	ssize_t len = pwrite(fd, &seen_count, sizeof(seen_count),
			     offsetof(struct mail_index_header,
				    seen_messages_count));
	test_assert_cmp(len, ==, (ssize_t)sizeof(seen_count));
	i_close_fd(&fd);

	/* Opening readonly causes fsck to fail immediately (can't write-lock a
	 * readonly index). Without the fix in mail_index_map_latest_file(),
	 * index->map is left pointing to the freed new_map, and the subsequent
	 * mail_index_unmap() in mail_index_close_nonopened() is a use-after-free
	 * caught by ASAN/valgrind. */
	test_expect_errors(2);
	index = mail_index_alloc(NULL, test_mail_index_get_dir(),
				 "test.dovecot.index");
	ret = mail_index_open(index, MAIL_INDEX_OPEN_FLAG_READONLY);
	test_assert_cmp(ret, ==, -1);
	mail_index_free(&index);
	test_expect_no_more_errors();

	test_mail_index_delete();
	test_end();
}

static void
test_mail_index_sync_add_flag(struct mail_index *index, uint32_t seq,
			      enum mail_flags flag)
{
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_flags(trans, seq, MODIFY_ADD, flag);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
}

/* Read all the sync records. Returns the number of records. If there was
   exactly one record, its first UID is returned in uid_r. */
static unsigned int
test_mail_index_sync_read(struct mail_index_sync_ctx *sync_ctx, uint32_t *uid_r)
{
	struct mail_index_sync_rec sync_rec;
	unsigned int count = 0;

	*uid_r = 0;
	while (mail_index_sync_next(sync_ctx, &sync_rec)) {
		test_assert(sync_rec.type == MAIL_INDEX_SYNC_TYPE_FLAGS);
		*uid_r = sync_rec.uid1;
		count++;
	}
	return count;
}

static void
test_mail_index_sync_full(struct mail_index *index,
			  unsigned int expected_count, uint32_t expected_uid)
{
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t uid;

	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans,
					  0) == 1);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == expected_count);
	if (expected_count == 1)
		test_assert(uid == expected_uid);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
}

static struct mail_index *test_mail_index_sync_init(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t seq, uid_validity = 1;

	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	mail_index_append(trans, 2, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	test_mail_index_sync_full(index, 0, 0);
	return index;
}

static void test_mail_index_sync_read_only(void)
{
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t uid, log_seq, seq1, seq2;
	uoff_t log_offset, offset1, offset2;

	test_begin("mail index sync read-only");
	index = test_mail_index_sync_init();
	test_mail_index_sync_add_flag(index, 1, MAIL_SEEN);
	mail_transaction_log_get_head(index->log, &log_seq, &log_offset);

	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans,
					  MAIL_INDEX_SYNC_FLAG_READ_ONLY) == 1);
	test_assert(!mail_index_is_locked(index));
	/* the transaction log can be written to during the sync, but the
	   sync doesn't see the change */
	test_mail_index_sync_add_flag(index, 2, MAIL_FLAGGED);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 1);
	test_assert(uid == 1);
	mail_index_sync_get_offsets(sync_ctx, &seq1, &offset1, &seq2, &offset2);
	test_assert(seq2 == log_seq && offset2 == log_offset);
	mail_index_sync_rollback(&sync_ctx);

	/* the changes are still waiting to be synced */
	test_mail_index_sync_full(index, 2, 0);
	test_mail_index_sync_full(index, 0, 0);

	test_mail_index_deinit(&index);
	test_end();
}

/* Write the index with a tail offset beyond the head offset and close it */
static void test_mail_index_sync_break_tail_offset(struct mail_index **index)
{
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const char *idx_path;
	uint32_t tail_offset;
	int fd;

	test_assert(mail_index_sync_begin(*index, &sync_ctx, &view, &trans,
					  0) == 1);
	mail_index_write(*index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	tail_offset = (*index)->map->hdr.log_file_head_offset + 100;
	test_mail_index_close(index);

	idx_path = t_strconcat(test_mail_index_get_dir(),
			       "/test.dovecot.index", NULL);
	fd = open(idx_path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", idx_path);
	if (pwrite(fd, &tail_offset, sizeof(tail_offset),
		   offsetof(struct mail_index_header,
			    log_file_tail_offset)) != (ssize_t)sizeof(tail_offset))
		i_fatal("pwrite(%s) failed: %m", idx_path);
	i_close_fd(&fd);
}

static void test_mail_index_sync_read_only_fsck(void)
{
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const struct mail_index_header *hdr;
	uint32_t uid;

	test_begin("mail index sync read-only fsck");
	index = test_mail_index_sync_init();
	test_mail_index_sync_add_flag(index, 1, MAIL_SEEN);
	test_mail_index_sync_break_tail_offset(&index);

	/* the broken sync positions are fixed even though the sync doesn't
	   otherwise lock the transaction log */
	index = test_mail_index_open(FALSE);
	test_expect_errors(3);
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans,
					  MAIL_INDEX_SYNC_FLAG_READ_ONLY) == 1);
	test_expect_no_more_errors();
	test_assert(!mail_index_is_locked(index));
	hdr = &index->map->hdr;
	test_assert(hdr->log_file_tail_offset <= hdr->log_file_head_offset);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 0);
	mail_index_sync_rollback(&sync_ctx);
	test_mail_index_close(&index);

	/* the fsck fails if the transaction log can't be locked */
	index = test_mail_index_sync_init();
	test_mail_index_sync_add_flag(index, 1, MAIL_SEEN);
	test_mail_index_sync_break_tail_offset(&index);
	index = mail_index_alloc(NULL, test_mail_index_get_dir(),
				 "test.dovecot.index");
	test_assert(mail_index_open(index, MAIL_INDEX_OPEN_FLAG_READONLY) == 1);
	test_expect_errors(3);
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans,
					  MAIL_INDEX_SYNC_FLAG_READ_ONLY) < 0);
	test_expect_no_more_errors();
	test_assert(!mail_index_is_locked(index));

	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_sync_stop_at_offset(void)
{
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const struct mail_index_header *hdr;
	uint32_t log_seq, uid, seq1, seq2;
	uoff_t log_offset, offset1, offset2;

	test_begin("mail index sync stop at offset");
	index = test_mail_index_sync_init();

	/* nothing to sync - the sync is still started */
	mail_transaction_log_get_head(index->log, &log_seq, &log_offset);
	test_assert(mail_index_sync_begin_to(index, &sync_ctx, &view, &trans,
			log_seq, log_offset,
			MAIL_INDEX_SYNC_FLAG_STOP_AT_OFFSET) == 1);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 0);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	test_mail_index_sync_add_flag(index, 1, MAIL_SEEN);
	mail_transaction_log_get_head(index->log, &log_seq, &log_offset);
	test_mail_index_sync_add_flag(index, 2, MAIL_FLAGGED);

	/* only the change before the offset is synced */
	test_assert(mail_index_sync_begin_to(index, &sync_ctx, &view, &trans,
			log_seq, log_offset,
			MAIL_INDEX_SYNC_FLAG_STOP_AT_OFFSET) == 1);
	mail_index_sync_get_offsets(sync_ctx, &seq1, &offset1, &seq2, &offset2);
	test_assert(seq2 == log_seq && offset2 == log_offset);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 1);
	test_assert(uid == 1);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	hdr = &index->map->hdr;
	test_assert(hdr->log_file_seq == log_seq);
	test_assert(hdr->log_file_tail_offset == log_offset);

	/* the change after the offset is synced by the next sync */
	test_mail_index_sync_full(index, 1, 2);

	/* the offset is already synced */
	test_assert(mail_index_sync_begin_to(index, &sync_ctx, &view, &trans,
			log_seq, log_offset,
			MAIL_INDEX_SYNC_FLAG_STOP_AT_OFFSET) == 1);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 0);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_sync_stop_at_offset_write(bool rotate)
{
	struct mail_index *index, *index2;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t log_seq, uid;
	uoff_t log_offset;

	test_begin(rotate ? "mail index sync stop at offset rotate" :
		   "mail index sync stop at offset write");
	index = test_mail_index_sync_init();
	/* make the sync want to rewrite the index or rotate the log */
	if (rotate)
		index->optimization_set.log.max_size = 0;
	else
		index->optimization_set.index.rewrite_max_log_bytes = 0;

	test_mail_index_sync_add_flag(index, 1, MAIL_SEEN);
	mail_transaction_log_get_head(index->log, &log_seq, &log_offset);
	test_mail_index_sync_add_flag(index, 2, MAIL_FLAGGED);

	test_assert(mail_index_sync_begin_to(index, &sync_ctx, &view, &trans,
			log_seq, log_offset,
			MAIL_INDEX_SYNC_FLAG_STOP_AT_OFFSET) == 1);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 1);
	test_assert(uid == 1);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	/* another process still sees the change after the offset */
	index2 = test_mail_index_open(FALSE);
	test_mail_index_sync_full(index2, 1, 2);
	test_mail_index_deinit(&index2);

	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_sync_stop_at_offset_index_write(void)
{
	test_mail_index_sync_stop_at_offset_write(FALSE);
}

static void test_mail_index_sync_stop_at_offset_rotate(void)
{
	test_mail_index_sync_stop_at_offset_write(TRUE);
}

static void test_mail_index_sync_stop_at_offset_log_garbage(void)
{
	static const unsigned char garbage[8] = { 0 };
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const char *path;
	uint32_t log_seq, old_file_seq, uid;
	uoff_t log_offset;
	int fd;

	test_begin("mail index sync stop at offset log garbage");
	index = test_mail_index_sync_init();
	old_file_seq = index->log->head->hdr.file_seq;

	test_mail_index_sync_add_flag(index, 1, MAIL_SEEN);
	mail_transaction_log_get_head(index->log, &log_seq, &log_offset);
	test_mail_index_sync_add_flag(index, 2, MAIL_FLAGGED);

	/* Simulate a transaction that another process couldn't write fully */
	path = t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index.log", NULL);
	fd = open(path, O_RDWR | O_APPEND);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert(write_full(fd, garbage, sizeof(garbage)) == 0);
	i_close_fd(&fd);

	/* The log needs to be rotated, but the sync would stop in the old
	   log file. */
	test_assert(mail_index_sync_begin_to(index, &sync_ctx, &view, &trans,
			log_seq, log_offset,
			MAIL_INDEX_SYNC_FLAG_STOP_AT_OFFSET) == 0);
	test_assert(index->log->head->hdr.file_seq == old_file_seq);
	test_assert(!mail_index_is_locked(index));

	/* Syncing up to the head rotates the log */
	mail_transaction_log_get_head(index->log, &log_seq, &log_offset);
	test_assert(mail_index_sync_begin_to(index, &sync_ctx, &view, &trans,
			log_seq, log_offset,
			MAIL_INDEX_SYNC_FLAG_STOP_AT_OFFSET) == 1);
	test_assert(index->log->head->hdr.file_seq == old_file_seq + 1);
	test_assert(test_mail_index_sync_read(sync_ctx, &uid) == 2);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);

	/* nothing is left to sync */
	test_mail_index_sync_full(index, 0, 0);

	test_mail_index_deinit(&index);
	test_end();
}

static bool
test_mail_index_has_keyword(struct mail_index *index, uint32_t seq,
			    unsigned int idx)
{
	struct mail_index_view *view;
	ARRAY_TYPE(keyword_indexes) keywords;
	const unsigned int *kw_idx;
	bool found = FALSE;

	t_array_init(&keywords, 4);
	test_assert(mail_index_refresh(index) == 0);
	view = mail_index_view_open(index);
	mail_index_lookup_keywords(view, seq, &keywords);
	array_foreach(&keywords, kw_idx) {
		if (*kw_idx == idx)
			found = TRUE;
	}
	mail_index_view_close(&view);
	return found;
}

static void test_mail_index_keyword_update_avoid_after_replace(void)
{
	static const char *const kw_names[] = { "foo", NULL };
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_keywords *keywords, *no_keywords;

	test_begin("mail index keyword update after replace with AVOID_FLAG_UPDATES");
	index = test_mail_index_sync_init();
	keywords = mail_index_keywords_create(index, kw_names);
	no_keywords = mail_index_keywords_create(index, NULL);

	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_keywords(trans, 1, MODIFY_ADD, keywords);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	test_assert(test_mail_index_has_keyword(index, 1, keywords->idx[0]));

	/* Replacing the keywords removes "foo", but adding it back within
	   the same transaction must cancel the removal, even though the index
	   already has it. */
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
		MAIL_INDEX_TRANSACTION_FLAG_AVOID_FLAG_UPDATES);
	mail_index_update_keywords(trans, 1, MODIFY_REPLACE, no_keywords);
	mail_index_update_keywords(trans, 1, MODIFY_ADD, keywords);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	test_assert(test_mail_index_has_keyword(index, 1, keywords->idx[0]));

	/* The same with removing a keyword that the index doesn't have
	   after adding it within the same transaction. */
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
		MAIL_INDEX_TRANSACTION_FLAG_AVOID_FLAG_UPDATES);
	mail_index_update_keywords(trans, 2, MODIFY_REPLACE, keywords);
	mail_index_update_keywords(trans, 2, MODIFY_REMOVE, keywords);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	test_assert(!test_mail_index_has_keyword(index, 2, keywords->idx[0]));

	mail_index_keywords_unref(&keywords);
	mail_index_keywords_unref(&no_keywords);
	test_mail_index_deinit(&index);
	test_end();
}

/* Write value to the given offset in dovecot.index. If seq is 0, the offset
   is from the beginning of the file. Otherwise it's within the record.
   The last message is created with last_flags. */
static void
test_mail_index_verify_records_corrupt_at(enum mail_flags last_flags,
					  uint32_t seq, uoff_t offset,
					  uint32_t value,
					  uint32_t expected_messages_count,
					  unsigned int expected_errors)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_sync_ctx *sync_ctx;
	uint32_t seq2;

	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	for (uint32_t i = 1; i <= 3; i++)
		mail_index_append(trans, i * 10, &seq2);
	if (last_flags != 0) {
		mail_index_update_flags(trans, seq2, MODIFY_REPLACE,
					last_flags);
	}
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	/* write dovecot.index */
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view, &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	if (seq > 0) {
		/* offset is within the record */
		offset += index->map->hdr.header_size +
			(seq - 1) * index->map->hdr.record_size;
	}
	test_mail_index_close(&index);

	/* corrupt the value */
	const char *path = t_strconcat(test_mail_index_get_dir(),
				       "/test.dovecot.index", NULL);
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert(pwrite(fd, &value, sizeof(value), offset) ==
		    sizeof(value));
	i_close_fd(&fd);

	/* opening doesn't notice the corruption */
	index = test_mail_index_open(FALSE);
	test_assert(index->map->hdr.messages_count == 3);

	test_expect_errors(expected_errors);
	test_assert(mail_index_verify_records(index) == 0);
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));
	/* fsck marks the fixed records as verified */
	test_assert(index->map->records_verified);
	test_assert_ucmp(index->map->hdr.messages_count, ==,
			 expected_messages_count);

	/* verifying again finds no errors */
	test_assert(mail_index_verify_records(index) == 1);
	test_assert(!mail_index_reset_fscked(index));
	test_mail_index_deinit(&index);
}

static void
test_mail_index_verify_records_corrupt(uint32_t seq, uint32_t uid,
				       uint32_t expected_messages_count)
{
	/* the corruption error, fscking warning and 2 fsck errors */
	test_mail_index_verify_records_corrupt_at(0, seq,
		offsetof(struct mail_index_record, uid), uid,
		expected_messages_count, 4);
}

static void
test_mail_index_verify_records_corrupt_hdr(enum mail_flags last_flags,
					   size_t hdr_offset, uint32_t value)
{
	/* the corruption error, fscking warning and 1 fsck error */
	test_mail_index_verify_records_corrupt_at(last_flags, 0, hdr_offset,
						  value, 3, 3);
}

static void test_mail_index_verify_records(void)
{
	test_begin("mail index verify records");
	/* valid index */
	struct mail_index *index = test_mail_index_init(TRUE);
	test_assert(mail_index_verify_records(index) == 1);
	test_assert(!mail_index_reset_fscked(index));
	test_mail_index_deinit(&index);

	/* UID=0 */
	test_mail_index_verify_records_corrupt(1, 0, 2);
	/* UIDs 10, 5, 30 */
	test_mail_index_verify_records_corrupt(2, 5, 2);
	/* UIDs 10, 30, 30 */
	test_mail_index_verify_records_corrupt(2, 30, 2);
	/* no messages are seen or deleted */
	test_mail_index_verify_records_corrupt_hdr(0,
		offsetof(struct mail_index_header, seen_messages_count), 1);
	test_mail_index_verify_records_corrupt_hdr(0,
		offsetof(struct mail_index_header, deleted_messages_count), 1);
	/* UID 10 is unseen */
	test_mail_index_verify_records_corrupt_hdr(0,
		offsetof(struct mail_index_header, first_unseen_uid_lowwater),
		20);
	/* UID 30 is deleted */
	test_mail_index_verify_records_corrupt_hdr(MAIL_DELETED,
		offsetof(struct mail_index_header, first_deleted_uid_lowwater),
		31);
	test_end();
}

static void
test_mail_index_add_keyword(struct mail_index *index, const char *keyword)
{
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_keywords *keywords;
	const char *keywords_arr[] = { keyword, NULL };

	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	keywords = mail_index_keywords_create(index, keywords_arr);
	mail_index_update_keywords(trans, 1, MODIFY_ADD, keywords);
	mail_index_keywords_unref(&keywords);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
}

/* Create an index with one message having the given keywords and write it
   to dovecot.index. Returns the path to dovecot.index. */
static const char *
test_mail_index_keywords_init(const char *const *keywords,
			      uoff_t *ext_offset_r, uoff_t *hdr_offset_r,
			      uint32_t *hdr_size_r, bool *last_ext_r)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_sync_ctx *sync_ctx;
	const struct mail_index_ext *ext;
	uint32_t seq, ext_map_idx;

	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	for (; *keywords != NULL; keywords++)
		test_mail_index_add_keyword(index, *keywords);

	/* write dovecot.index */
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	test_assert(mail_index_map_lookup_ext(index->map,
					      MAIL_INDEX_EXT_KEYWORDS,
					      &ext_map_idx));
	ext = array_idx(&index->map->extensions, ext_map_idx);
	*ext_offset_r = ext->ext_offset;
	*hdr_offset_r = ext->hdr_offset;
	*hdr_size_r = ext->hdr_size;
	*last_ext_r = ext->hdr_offset +
		MAIL_INDEX_HEADER_SIZE_ALIGN(ext->hdr_size) ==
		index->map->hdr.header_size;
	test_mail_index_close(&index);

	return t_strconcat(test_mail_index_get_dir(),
			   "/test.dovecot.index", NULL);
}

static void test_mail_index_keywords_out_of_order(void)
{
	static const char *const keywords_arr[] = { "a", "b", NULL };
	struct mail_index *index;
	uoff_t ext_offset, hdr_offset;
	uint32_t hdr_size;
	bool last_ext;

	test_begin("mail index keywords out of order");
	const char *path =
		test_mail_index_keywords_init(keywords_arr, &ext_offset,
					      &hdr_offset, &hdr_size,
					      &last_ext);
	uoff_t kw_rec_offset = hdr_offset +
		sizeof(struct mail_index_keyword_header);

	/* swap the name_offsets, so the names are out of order */
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	struct mail_index_keyword_header_rec kw_rec[2];
	test_assert(pread(fd, kw_rec, sizeof(kw_rec), kw_rec_offset) ==
		    sizeof(kw_rec));
	test_assert(kw_rec[0].name_offset == 0 && kw_rec[1].name_offset == 2);
	kw_rec[0].name_offset = 2;
	kw_rec[1].name_offset = 0;
	test_assert(pwrite(fd, kw_rec, sizeof(kw_rec), kw_rec_offset) ==
		    sizeof(kw_rec));
	i_close_fd(&fd);

	/* the corruption error, fscking warning and fsck error */
	test_expect_errors(3);
	index = test_mail_index_open(FALSE);
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));

	/* adding a new keyword keeps the existing ones */
	test_mail_index_add_keyword(index, "c");
	const ARRAY_TYPE(keywords) *keywords = mail_index_get_keywords(index);
	test_assert(array_count(keywords) == 3);
	test_assert(array_count(&index->map->keyword_idx_map) == 3);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_keywords_hdr_too_small(void)
{
	static const char *const keywords_arr[] = { "a", "b", NULL };
	struct mail_index *index;
	uoff_t ext_offset, hdr_offset;
	uint32_t hdr_size;
	bool last_ext;

	test_begin("mail index keywords header too small");
	const char *path =
		test_mail_index_keywords_init(keywords_arr, &ext_offset,
					      &hdr_offset, &hdr_size,
					      &last_ext);
	test_assert(last_ext);

	/* drop the keywords header and set its hdr_size=0 */
	buffer_t *buf = t_buffer_create(1024);
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	struct stat st;
	if (fstat(fd, &st) < 0)
		i_fatal("fstat(%s) failed: %m", path);
	void *data = buffer_append_space_unsafe(buf, st.st_size);
	test_assert(pread(fd, data, st.st_size, 0) == st.st_size);

	struct mail_index_header *hdr = buffer_get_modifiable_data(buf, NULL);
	hdr->header_size = hdr_offset;
	struct mail_index_ext_header *ext_hdr =
		buffer_get_space_unsafe(buf, ext_offset, sizeof(*ext_hdr));
	ext_hdr->hdr_size = 0;
	buffer_delete(buf, hdr_offset, MAIL_INDEX_HEADER_SIZE_ALIGN(hdr_size));

	test_assert(ftruncate(fd, 0) == 0);
	test_assert(pwrite(fd, buf->data, buf->used, 0) == (ssize_t)buf->used);
	i_close_fd(&fd);

	/* the corruption error, fscking warning and fsck errors */
	test_expect_errors(4);
	index = test_mail_index_open(FALSE);
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));

	/* the keywords were renamed, and a new one can be added */
	test_mail_index_add_keyword(index, "c");
	test_assert(array_count(&index->map->keyword_idx_map) == 3);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_keywords_no_nul_end(void)
{
	static const char *const keywords_arr[] = { "a", "b", "c", NULL };
	static const char junk = 'x';
	struct mail_index *index;
	uoff_t ext_offset, hdr_offset;
	uint32_t hdr_size;
	bool last_ext;

	test_begin("mail index keywords header doesn't end with NUL");
	const char *path =
		test_mail_index_keywords_init(keywords_arr, &ext_offset,
					      &hdr_offset, &hdr_size,
					      &last_ext);
	/* keywords_count + 3 records + "a\0b\0c\0" */
	test_assert(hdr_size > 4 + 3*4 + 6);

	/* Replace the last byte of the unused space after the names with
	   a non-NUL. The names themselves are still valid. */
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	test_assert(pwrite(fd, &junk, 1, hdr_offset + hdr_size - 1) == 1);
	i_close_fd(&fd);

	/* the corruption error, fscking warning and fsck error */
	test_expect_errors(3);
	index = test_mail_index_open(FALSE);
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));
	test_assert(array_count(&index->map->keyword_idx_map) == 3);
	test_mail_index_close(&index);

	/* the fixed index can be opened without errors */
	index = test_mail_index_open(FALSE);
	test_assert(!mail_index_reset_fscked(index));
	test_assert(array_count(&index->map->keyword_idx_map) == 3);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_append_uid(struct mail_index *index, uint32_t uid)
{
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t seq;

	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, uid, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
}

static void test_mail_index_header_update_lowwaters(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	test_begin("mail index header update lowwaters");
	index = test_mail_index_init(TRUE);
	test_mail_index_append_uid(index, 1);
	const struct mail_index_header orig_hdr = index->map->hdr;
	test_assert(orig_hdr.next_uid == 2);

	/* The lowwaters are maintained internally. Header updates to them
	   are ignored, since they could raise a lowwater above an existing
	   unseen or deleted message. */
	uint32_t unseen_lowwater =
		orig_hdr.first_unseen_uid_lowwater == 1 ? 2 : 1;
	uint32_t deleted_lowwater =
		orig_hdr.first_deleted_uid_lowwater == 1 ? 2 : 1;
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, first_unseen_uid_lowwater),
		&unseen_lowwater, sizeof(unseen_lowwater), TRUE);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, first_deleted_uid_lowwater),
		&deleted_lowwater, sizeof(deleted_lowwater), TRUE);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	test_assert_ucmp(index->map->hdr.first_unseen_uid_lowwater, ==,
			 orig_hdr.first_unseen_uid_lowwater);
	test_assert_ucmp(index->map->hdr.first_deleted_uid_lowwater, ==,
			 orig_hdr.first_deleted_uid_lowwater);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_verify_records_cache(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_sync_ctx *sync_ctx;

	test_begin("mail index verify records cache");
	index = test_mail_index_init(TRUE);
	test_mail_index_append_uid(index, 1);
#ifndef DEBUG
	/* DEBUG builds verify the records of new and read maps */
	test_assert(!index->map->records_verified);
#endif
	test_assert(mail_index_verify_records(index) == 1);
	test_assert(index->map->records_verified);

	/* syncing new records keeps the map verified */
	test_mail_index_append_uid(index, 2);
	test_assert(index->map->hdr.messages_count == 2);
	test_assert(index->map->records_verified);

	/* re-reading dovecot.index requires verifying again */
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	test_mail_index_close(&index);
	index = test_mail_index_open(FALSE);
	test_assert(index->map->hdr.messages_count == 2);
#ifndef DEBUG
	test_assert(!index->map->records_verified);
#endif
	test_assert(mail_index_verify_records(index) == 1);
	test_assert(index->map->records_verified);
	test_mail_index_deinit(&index);
	test_end();
}

/* Create an index with 4 records and open it after changing the UIDs of the
   records to the given ones. Opening doesn't notice the corruption, except
   that the last record's UID must be non-zero and < next_uid (5). Otherwise
   the open fscks the index. */
static struct mail_index *
test_mail_index_open_with_uids(const uint32_t uids[4])
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_sync_ctx *sync_ctx;
	uint32_t seq;

	i_assert(uids[3] > 0 && uids[3] < 5);

	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	uint32_t uid_validity = 1234;
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	for (uint32_t uid = 1; uid <= 4; uid++)
		mail_index_append(trans, uid, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	/* write dovecot.index */
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	uoff_t hdr_size = index->map->hdr.header_size;
	uoff_t record_size = index->map->hdr.record_size;
	test_mail_index_close(&index);

	/* change the UIDs */
	const char *path = t_strconcat(test_mail_index_get_dir(),
				       "/test.dovecot.index", NULL);
	int fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	for (seq = 1; seq <= 4; seq++) {
		uoff_t offset = hdr_size + (seq - 1) * record_size +
			offsetof(struct mail_index_record, uid);
		if (uids[seq - 1] == seq)
			continue;
		test_assert(pwrite(fd, &uids[seq - 1], sizeof(uids[0]),
				   offset) == sizeof(uids[0]));
	}
	i_close_fd(&fd);

	/* opening doesn't notice the corruption */
	return test_mail_index_open(FALSE);
}

static struct mail_index *test_mail_index_open_zero_uids(void)
{
	/* set the UIDs of seqs 1 and 3 to 0 */
	static const uint32_t uids[4] = { 0, 2, 0, 4 };

	return test_mail_index_open_with_uids(uids);
}

static void test_mail_index_commit_zero_uids(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	test_begin("mail index commit updates to uid=0 records");
	/* flag update range covering uid=0 records and a valid record */
	index = test_mail_index_open_zero_uids();
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_flags_range(trans, 1, 3, MODIFY_ADD, MAIL_SEEN);
	/* the corruption error, fscking warning and 2 fsck errors */
	test_expect_errors(4);
	test_assert(mail_index_transaction_commit(&trans) < 0);
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));
	mail_index_view_close(&view);

	/* fsck dropped the uid=0 records */
	view = mail_index_view_open(index);
	test_assert(mail_index_view_get_messages_count(view) == 2);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_flags_range(trans, 1, 2, MODIFY_ADD, MAIL_SEEN);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);

	/* separate flag updates to two uid=0 records */
	index = test_mail_index_open_zero_uids();
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_flags(trans, 1, MODIFY_ADD, MAIL_SEEN);
	mail_index_update_flags(trans, 3, MODIFY_ADD, MAIL_SEEN);
	test_expect_errors(4);
	test_assert(mail_index_transaction_commit(&trans) < 0);
	test_expect_no_more_errors();
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

enum test_invalid_uids_update {
	/* the same flag update for seqs 2 and 3: one range */
	TEST_INVALID_UIDS_FLAGS,
	TEST_INVALID_UIDS_KEYWORDS,
	/* different flag updates for seqs 2 and 3: two ranges */
	TEST_INVALID_UIDS_TWO_RANGES,
	/* a flag update for seqs 1..3 */
	TEST_INVALID_UIDS_RANGE_1_3,
};

static void
test_mail_index_commit_invalid_uids_one(const uint32_t uids[4],
					enum test_invalid_uids_update update)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_keywords *keywords;
	const char *const keyword_names[] = { "kw", NULL };

	index = test_mail_index_open_with_uids(uids);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	switch (update) {
	case TEST_INVALID_UIDS_FLAGS:
		mail_index_update_flags(trans, 2, MODIFY_ADD, MAIL_DELETED);
		mail_index_update_flags(trans, 3, MODIFY_ADD, MAIL_DELETED);
		break;
	case TEST_INVALID_UIDS_KEYWORDS:
		keywords = mail_index_keywords_create(index, keyword_names);
		mail_index_update_keywords(trans, 2, MODIFY_ADD, keywords);
		mail_index_update_keywords(trans, 3, MODIFY_ADD, keywords);
		mail_index_keywords_unref(&keywords);
		break;
	case TEST_INVALID_UIDS_TWO_RANGES:
		mail_index_update_flags(trans, 2, MODIFY_ADD, MAIL_DELETED);
		mail_index_update_flags(trans, 3, MODIFY_ADD, MAIL_SEEN);
		break;
	case TEST_INVALID_UIDS_RANGE_1_3:
		mail_index_update_flags_range(trans, 1, 3, MODIFY_ADD,
					      MAIL_DELETED);
		break;
	}
	/* the corruption error, fscking warning and 2 fsck errors */
	test_expect_errors(4);
	test_assert_idx(mail_index_transaction_commit(&trans) < 0, update);
	test_expect_no_more_errors();
	test_assert_idx(mail_index_reset_fscked(index), update);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
}

static void test_mail_index_commit_invalid_uids(void)
{
	/* Duplicate UIDs and UIDs that aren't ascending. The last UID must be
	   valid for opening the index. */
	static const struct {
		uint32_t uids[4];
		enum test_invalid_uids_update update;
	} tests[] = {
		/* the range's last UID is the same as the first UID */
		{ { 1, 2, 2, 4 }, TEST_INVALID_UIDS_FLAGS },
		{ { 1, 2, 2, 4 }, TEST_INVALID_UIDS_KEYWORDS },
		/* the range's last UID is lower than the first UID */
		{ { 1, 3, 2, 4 }, TEST_INVALID_UIDS_FLAGS },
		{ { 1, 3, 2, 4 }, TEST_INVALID_UIDS_KEYWORDS },
		/* the second range's UID isn't higher than the first's */
		{ { 1, 3, 2, 4 }, TEST_INVALID_UIDS_TWO_RANGES },
		/* the range is split, and the rest starts with the same UID
		   that the first part ended with */
		{ { 1, 1, 4, 4 }, TEST_INVALID_UIDS_RANGE_1_3 },
	};

	test_begin("mail index commit updates to records with invalid uids");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_mail_index_commit_invalid_uids_one(tests[i].uids,
							tests[i].update);
	}
	test_end();
}

static void test_mail_index_view_verify_records(void)
{
	struct mail_index *index;
	struct mail_index_view *view;

	test_begin("mail index view verify records");
	index = test_mail_index_open_zero_uids();
	view = mail_index_view_open(index);
	test_assert(!mail_index_view_have_verified_records(view));
	/* the corruption error, fscking warning and 2 fsck errors */
	test_expect_errors(4);
	test_assert(!mail_index_view_verify_records(view));
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));
	test_assert(!mail_index_view_have_verified_records(view));

	/* the view still sees the old records, but the index was already
	   fixed, so it's not fsck'd again */
	test_expect_errors(1);
	test_assert(!mail_index_view_verify_records(view));
	test_expect_no_more_errors();
	test_assert(!mail_index_reset_fscked(index));
	mail_index_view_close(&view);

	/* a new view sees the fixed records */
	view = mail_index_view_open(index);
	test_assert(mail_index_view_verify_records(view));
	test_assert(mail_index_view_have_verified_records(view));
	test_assert(mail_index_view_get_messages_count(view) == 2);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_view_fix_inconsistent(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_view_sync_ctx *sync_ctx;
	struct mail_index_view_sync_rec sync_rec;
	struct mail_index_transaction *trans;
	const struct mail_index_record *rec;
	bool delayed_expunges;

	test_begin("mail index view fix inconsistent");
	index = test_mail_index_open_zero_uids();
	view = mail_index_view_open(index);
	test_assert(!mail_index_view_is_inconsistent(view));

	/* looking up a uid=0 record fscks the index and breaks the view:
	   the corruption error, fscking warning and 2 fsck errors */
	test_expect_errors(4);
	rec = mail_index_lookup(view, 1);
	test_assert(rec->uid == 0);
	test_expect_no_more_errors();
	test_assert(mail_index_reset_fscked(index));
	test_assert(mail_index_view_is_inconsistent(view));

	/* fixing the view makes it usable again */
	sync_ctx = mail_index_view_sync_begin(view,
		MAIL_INDEX_VIEW_SYNC_FLAG_FIX_INCONSISTENT);
	test_assert(!mail_index_view_sync_next(sync_ctx, &sync_rec));
	test_assert(mail_index_view_sync_commit(&sync_ctx,
						&delayed_expunges) == 0);
	test_assert(!mail_index_view_is_inconsistent(view));
	test_assert(mail_index_view_get_messages_count(view) == 2);

	sync_ctx = mail_index_view_sync_begin(view, 0);
	test_assert(!mail_index_view_sync_next(sync_ctx, &sync_rec));
	test_assert(mail_index_view_sync_commit(&sync_ctx,
						&delayed_expunges) == 0);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_flags(trans, 1, MODIFY_ADD, MAIL_SEEN);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	test_assert(!mail_index_view_is_inconsistent(view));
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_view_fix_inconsistent_corrupted(void)
{
	static const uint32_t uids[4] = { 1, 2, 3, 4 };
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_view_sync_ctx *sync_ctx;
	struct mail_index_view_sync_rec sync_rec;
	bool delayed_expunges;

	test_begin("mail index view fix inconsistent after marking corrupted");
	index = test_mail_index_open_with_uids(uids);
	view = mail_index_view_open(index);

	/* marking the index corrupted invalidates all views, so syncing
	   them can't fix them */
	mail_index_mark_corrupted(index);
	test_assert(mail_index_view_is_inconsistent(view));

	sync_ctx = mail_index_view_sync_begin(view,
		MAIL_INDEX_VIEW_SYNC_FLAG_FIX_INCONSISTENT);
	test_assert(!mail_index_view_sync_next(sync_ctx, &sync_rec));
	test_assert(mail_index_view_sync_commit(&sync_ctx,
						&delayed_expunges) == 0);
	test_assert(mail_index_view_is_inconsistent(view));

	test_expect_error_string("view is inconsistent");
	sync_ctx = mail_index_view_sync_begin(view, 0);
	test_assert(!mail_index_view_sync_next(sync_ctx, &sync_rec));
	test_assert(mail_index_view_sync_commit(&sync_ctx,
						&delayed_expunges) < 0);
	test_expect_no_more_errors();
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_open_fsck_with_short_log(void)
{
	struct {
		struct mail_index_header hdr;
		/* broken: record_offset is outside the record */
		struct mail_index_ext_header ext;
	} index_file = {
		.hdr = {
			.major_version = MAIL_INDEX_MAJOR_VERSION,
			.minor_version = MAIL_INDEX_MINOR_VERSION,
			.base_header_size = sizeof(index_file.hdr),
			.header_size = sizeof(index_file),
			.record_size = sizeof(struct mail_index_record),
			.indexid = 1000000,
			.uid_validity = 1,
			.next_uid = 1,
		},
		.ext = { .record_offset = 24 },
	};
	struct mail_transaction_log_header log_hdr = {
		.major_version = MAIL_TRANSACTION_LOG_MAJOR_VERSION,
		.minor_version = MAIL_TRANSACTION_LOG_MINOR_VERSION,
		.hdr_size = sizeof(log_hdr),
		.indexid = 1000000,
		.file_seq = 2,
		.prev_file_seq = 1,
		.create_stamp = 1000000,
		.initial_modseq = 1,
	};
	struct mail_index *index;
	struct mail_index_view *view;

#ifndef WORDS_BIGENDIAN
	index_file.hdr.compat_flags = MAIL_INDEX_COMPAT_LITTLE_ENDIAN;
	log_hdr.compat_flags = MAIL_INDEX_COMPAT_LITTLE_ENDIAN;
#endif
	test_begin("mail index open fsck with a short log");
	index = test_mail_index_init(TRUE);
	test_mail_index_close(&index);
	test_mail_index_write_file("test.dovecot.index",
				   &index_file, sizeof(index_file));
	/* the log file ends before its header does */
	test_mail_index_write_file("test.dovecot.index.log", &log_hdr,
		offsetof(struct mail_transaction_log_header, compat_flags) + 1);

	/* fscking fails without a usable log, so the index is moved to
	   memory, which fscks it again with a new log */
	test_expect_error_string_n_times("test.dovecot.index", 8);
	index = test_mail_index_open(FALSE);
	test_expect_no_more_errors();
	test_assert(MAIL_INDEX_IS_IN_MEMORY(index));
	test_mail_index_append_uid(index, 1);
	view = mail_index_view_open(index);
	test_assert(mail_index_view_get_messages_count(view) == 1);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

static void test_mail_index_open_readonly_broken_without_log(void)
{
	struct mail_index_header hdr = {
		.major_version = MAIL_INDEX_MAJOR_VERSION,
		.minor_version = MAIL_INDEX_MINOR_VERSION,
		.base_header_size = sizeof(hdr),
		.header_size = sizeof(hdr),
		.record_size = sizeof(struct mail_index_record),
		.indexid = 1,
		.uid_validity = 1,
		.next_uid = 2,
		/* there are no records */
		.messages_count = 1,
	};
	struct mail_index *index;

#ifndef WORDS_BIGENDIAN
	hdr.compat_flags = MAIL_INDEX_COMPAT_LITTLE_ENDIAN;
#endif
	test_begin("mail index open read-only broken index without log");
	index = test_mail_index_init(TRUE);
	test_mail_index_close(&index);
	i_unlink(t_strconcat(test_mail_index_get_dir(),
			     "/test.dovecot.index.log", NULL));
	test_mail_index_write_file("test.dovecot.index", &hdr, sizeof(hdr));

	index = mail_index_alloc(NULL, test_mail_index_get_dir(),
				 "test.dovecot.index");
	/* fsck can't create a log, so the in-memory log can't be created */
	test_expect_error_string_n_times("test.dovecot.index", 7);
	test_assert(mail_index_open(index, MAIL_INDEX_OPEN_FLAG_CREATE |
				    MAIL_INDEX_OPEN_FLAG_READONLY) < 0);
	test_expect_no_more_errors();
	mail_index_free(&index);
	test_mail_index_delete();
	test_end();
}

static void test_mail_index_write_index_file(struct mail_index *index)
{
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
}

static void test_mail_index_open_zero_indexid(void)
{
	static const struct {
		uint32_t messages_count;
		bool keep_log;
		bool readonly;
	} tests[] = {
		{ 10, FALSE, FALSE },
		/* large enough for dovecot.index to be mmap()ed */
		{ 10000, FALSE, FALSE },
		{ 10, TRUE, FALSE },
		{ 10, FALSE, TRUE },
	};
	const char *path = t_strconcat(test_mail_index_get_dir(),
				       "/test.dovecot.index", NULL);
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct stat st;
	uint32_t seq, uid, count, zero = 0, uid_validity = 1234;
	int fd;

	test_begin("mail index open with zero indexid");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		count = tests[i].messages_count;
		index = test_mail_index_init(TRUE);
		view = mail_index_view_open(index);
		trans = mail_index_transaction_begin(view,
				MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
		mail_index_update_header(trans,
			offsetof(struct mail_index_header, uid_validity),
			&uid_validity, sizeof(uid_validity), TRUE);
		for (uid = 1; uid <= count; uid++)
			mail_index_append(trans, uid, &seq);
		test_assert_idx(mail_index_transaction_commit(&trans) == 0, i);
		mail_index_view_close(&view);
		test_mail_index_write_index_file(index);
		test_mail_index_close(&index);

		/* indexid=0 and a messages_count that needs fsck */
		fd = open(path, O_RDWR);
		if (fd == -1)
			i_fatal("open(%s) failed: %m", path);
		count++;
		test_assert_idx(pwrite(fd, &zero, sizeof(zero),
			offsetof(struct mail_index_header, indexid)) ==
			sizeof(zero), i);
		test_assert_idx(pwrite(fd, &count, sizeof(count),
			offsetof(struct mail_index_header, messages_count)) ==
			sizeof(count), i);
		i_close_fd(&fd);
		if (!tests[i].keep_log)
			i_unlink(t_strconcat(path, ".log", NULL));

		if (tests[i].readonly) {
			/* the open fails, and the file isn't deleted */
			test_expect_error_string_n_times(
				"test.dovecot.index", 5);
			index = mail_index_alloc(NULL,
				test_mail_index_get_dir(), "test.dovecot.index");
			test_assert_idx(mail_index_open(index,
				MAIL_INDEX_OPEN_FLAG_CREATE |
				MAIL_INDEX_OPEN_FLAG_READONLY) < 0, i);
			test_expect_no_more_errors();
			test_assert_idx(stat(path, &st) == 0, i);
			mail_index_free(&index);
			test_mail_index_delete();
			continue;
		}

		/* the index file is deleted, the log is kept */
		if (tests[i].keep_log)
			test_expect_error_string("indexid changed: 1 -> 0 - deleting");
		else {
			test_expect_error_string_n_times(
				"test.dovecot.index", 4);
		}
		index = test_mail_index_open(!tests[i].keep_log);
		test_expect_no_more_errors();
		test_assert_idx(stat(path, &st) < 0 && errno == ENOENT, i);
		test_mail_index_append_uid(index, count);
		view = mail_index_view_open(index);
		test_assert_idx(mail_index_view_get_messages_count(view) ==
				(tests[i].keep_log ? count : 1), i);
		mail_index_view_close(&view);
		test_mail_index_deinit(&index);
	}
	test_end();
}

static void test_mail_index_indexid_changed_without_log(void)
{
	const char *path = t_strconcat(test_mail_index_get_dir(),
				       "/test.dovecot.index", NULL);
	struct mail_index *index, *index2;
	struct mail_index_view *view;
	struct stat st;

	test_begin("mail index indexid changed without log");
	index = test_mail_index_init(TRUE);
	test_mail_index_append_uid(index, 1);
	test_mail_index_write_index_file(index);
	/* the index has no log, as while opening it. Getting the mismatch
	   inside the log creation needs a race, so this reads the index. */
	mail_transaction_log_close(index->log);

	/* another process recreates the index with a new indexid */
	i_unlink(path);
	i_unlink(t_strconcat(path, ".log", NULL));
	ioloop_time = 2;
	index2 = test_mail_index_open(TRUE);
	test_mail_index_append_uid(index2, 1);
	test_mail_index_write_index_file(index2);
	test_mail_index_close(&index2);

	/* the new index isn't deleted */
	test_expect_error_string("indexid changed: 1 -> 2");
	test_assert(mail_index_map(index, MAIL_INDEX_SYNC_HANDLER_HEAD) < 0);
	test_expect_no_more_errors();
	test_assert(stat(path, &st) == 0);
	test_mail_index_close(&index);

	/* the next open uses it */
	index = test_mail_index_open(FALSE);
	test_assert(index->indexid == 2);
	view = mail_index_view_open(index);
	test_assert(mail_index_view_get_messages_count(view) == 1);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

/* An index that was moved to memory has no directory, and its record in the
   cache must not be taken for the index of the directory that it was in. */
static void test_mail_index_alloc_cache_in_memory(void)
{
	struct ioloop *ioloop;
	struct mail_index *index, *index2;
	const char *dir = test_mail_index_get_dir(), *error;

	test_begin("mail index alloc cache with an index in memory");
	(void)unlink_directory(dir, UNLINK_DIRECTORY_FLAG_RMDIR, &error);
	test_assert(mkdir(dir, 0700) == 0);
	/* the cache has a timeout */
	ioloop = io_loop_create();

	index = mail_index_alloc_cache_get(NULL, NULL, dir,
					   "test.dovecot.index");
	test_assert(mail_index_open_or_create(index,
		MAIL_INDEX_OPEN_FLAG_CREATE) >= 0);
	test_assert(mail_index_move_to_memory(index) == 0);

	index2 = mail_index_alloc_cache_get(NULL, NULL, dir,
					    "test.dovecot.index");
	test_assert(index2 != index);
	mail_index_alloc_cache_unref(&index2);
	mail_index_close(index);
	mail_index_alloc_cache_unref(&index);
	mail_index_alloc_cache_destroy_unrefed();
	io_loop_destroy(&ioloop);
	test_mail_index_delete();
	test_end();
}

static bool
test_strmap_key_cmp(const char *key ATTR_UNUSED,
		    const struct mail_index_strmap_rec *rec ATTR_UNUSED,
		    void *context ATTR_UNUSED)
{
	return FALSE;
}

static int
test_strmap_rec_cmp(const struct mail_index_strmap_rec *rec1 ATTR_UNUSED,
		    const struct mail_index_strmap_rec *rec2 ATTR_UNUSED,
		    void *context ATTR_UNUSED)
{
	return 0;
}

static void
test_strmap_remap(const uint32_t *idx_map ATTR_UNUSED,
		  unsigned int old_count ATTR_UNUSED,
		  unsigned int new_count ATTR_UNUSED,
		  void *context ATTR_UNUSED)
{
}

static void test_mail_index_strmap_corruption(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_strmap *strmap;
	struct mail_index_strmap_view *sview;
	struct mail_index_strmap_view_sync *ssync;
	const ARRAY_TYPE(mail_index_strmap_rec) *recs;
	const struct hash2_table *hash;
	struct mail_index_strmap_header hdr;
	buffer_t *buf;
	uint32_t seq, uid_validity = 12345, last_uid = 0;

	test_begin("mail index strmap corruption");

	index = test_mail_index_init(TRUE);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	mail_index_append(trans, 2, &seq);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	view = mail_index_view_open(index);

	/* 1) Record payload (rec_size = 16) extends past block_size (10) while
	   additional bytes follow in the file. Without block boundary checks,
	   v_offset advances past end_offset and mail_index_strmap_read_packed()
	   underflows end_offset - v_offset into pointer wraparound / OOB read. */
	buf = t_buffer_create(128);
	i_zero(&hdr);
	hdr.version = MAIL_INDEX_STRMAP_VERSION_V1;
	hdr.uid_validity = uid_validity;
	buffer_append(buf, &hdr, MAIL_INDEX_STRMAP_HEADER_V1_SIZE);

	uint32_t block_size = mail_index_uint32_to_offset(10U << 2);
	buffer_append(buf, &block_size, sizeof(block_size));
	/* uid_diff = 0 (uid=1), n = 2 -> count = 2, rec_size = 16 > remaining 8 */
	uint8_t packed[MAIL_INDEX_PACK_MAX_SIZE * 2];
	uint8_t *p = packed;
	mail_index_pack_num(&p, 0);
	mail_index_pack_num(&p, 2);
	buffer_append(buf, packed, p - packed);
	uint32_t hashes[2] = { 1, 2 };
	uint32_t str_idxs[2] = { 1, 2 };
	buffer_append(buf, hashes, sizeof(hashes));
	buffer_append(buf, str_idxs, sizeof(str_idxs));
	/* Trailing bytes so i_stream_read_bytes() succeeds past end_offset */
	uint8_t trailer[16];
	memset(trailer, 0xff, sizeof(trailer));
	buffer_append(buf, trailer, sizeof(trailer));

	test_mail_index_write_file("test.dovecot.index.thread",
				   buf->data, buf->used);

	strmap = mail_index_strmap_init(index, ".thread", FALSE);
	sview = mail_index_strmap_view_open(strmap, view,
					    test_strmap_key_cmp,
					    test_strmap_rec_cmp,
					    test_strmap_remap, NULL,
					    &recs, &hash);
	test_expect_error_string("Corrupted strmap index file");
	ssync = mail_index_strmap_view_sync_init(sview, &last_uid);
	test_expect_no_more_errors();
	test_assert(last_uid == 0);
	mail_index_strmap_view_sync_rollback(&ssync);
	mail_index_strmap_view_close(&sview);
	mail_index_strmap_deinit(&strmap);

	/* 2) uid_diff that wraps ctx->rec.uid around UINT32_MAX must be
	   rejected as corruption. */
	buffer_set_used_size(buf, 0);
	buffer_append(buf, &hdr, MAIL_INDEX_STRMAP_HEADER_V1_SIZE);

	buffer_t *body = t_buffer_create(64);
	p = packed;
	mail_index_pack_num(&p, UINT32_MAX); /* 1 + UINT32_MAX wraps to 0 */
	mail_index_pack_num(&p, 0);          /* count = 1 */
	buffer_append(body, packed, p - packed);
	uint32_t h1 = 1, s1 = 1;
	buffer_append(body, &h1, sizeof(h1));
	buffer_append(body, &s1, sizeof(s1));

	block_size = mail_index_uint32_to_offset((uint32_t)body->used << 2);
	buffer_append(buf, &block_size, sizeof(block_size));
	buffer_append(buf, body->data, body->used);

	test_mail_index_write_file("test.dovecot.index.thread",
				   buf->data, buf->used);

	strmap = mail_index_strmap_init(index, ".thread", FALSE);
	sview = mail_index_strmap_view_open(strmap, view,
					    test_strmap_key_cmp,
					    test_strmap_rec_cmp,
					    test_strmap_remap, NULL,
					    &recs, &hash);
	test_expect_error_string("Corrupted strmap index file");
	ssync = mail_index_strmap_view_sync_init(sview, &last_uid);
	test_expect_no_more_errors();
	test_assert(last_uid == 0);
	mail_index_strmap_view_sync_rollback(&ssync);
	mail_index_strmap_view_close(&sview);
	mail_index_strmap_deinit(&strmap);

	/* 3) Valid multi-UID strmap writes and reloads cleanly. */
	strmap = mail_index_strmap_init(index, ".thread", TRUE);
	sview = mail_index_strmap_view_open(strmap, view,
					    test_strmap_key_cmp,
					    test_strmap_rec_cmp,
					    test_strmap_remap, NULL,
					    &recs, &hash);
	ssync = mail_index_strmap_view_sync_init(sview, &last_uid);
	test_assert(last_uid == 0);
	mail_index_strmap_view_sync_add(ssync, 1, 0, "msgid-1");
	mail_index_strmap_view_sync_add(ssync, 2, 0, "msgid-2");
	mail_index_strmap_view_sync_commit(&ssync);
	mail_index_strmap_view_close(&sview);
	mail_index_strmap_deinit(&strmap);

	strmap = mail_index_strmap_init(index, ".thread", TRUE);
	sview = mail_index_strmap_view_open(strmap, view,
					    test_strmap_key_cmp,
					    test_strmap_rec_cmp,
					    test_strmap_remap, NULL,
					    &recs, &hash);
	ssync = mail_index_strmap_view_sync_init(sview, &last_uid);
	test_assert(last_uid == 2);
	test_assert(array_count(recs) == 2);
	mail_index_strmap_view_sync_commit(&ssync);
	mail_index_strmap_view_close(&sview);
	mail_index_strmap_deinit(&strmap);

	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_index_rotate,
		test_mail_index_log_refresh_rotation_race,
		test_mail_index_log_rotate_max_file_seq,
		test_mail_index_new_extension,
		test_mail_index_corruption_message_count,
		test_mail_index_corruption_record_size_zero,
		test_mail_index_open_fsck_with_short_log,
		test_mail_index_open_readonly_broken_without_log,
		test_mail_index_open_zero_indexid,
		test_mail_index_indexid_changed_without_log,
		test_mail_index_log_garbage_at_eof,
		test_mail_index_log_rotate_at_close,
		test_mail_index_map_fsck_fail_restores_map,
		test_mail_index_sync_read_only,
		test_mail_index_sync_read_only_fsck,
		test_mail_index_sync_stop_at_offset,
		test_mail_index_sync_stop_at_offset_index_write,
		test_mail_index_sync_stop_at_offset_rotate,
		test_mail_index_sync_stop_at_offset_log_garbage,
		test_mail_index_keyword_update_avoid_after_replace,
		test_mail_index_verify_records,
		test_mail_index_commit_zero_uids,
		test_mail_index_commit_invalid_uids,
		test_mail_index_view_verify_records,
		test_mail_index_view_fix_inconsistent,
		test_mail_index_view_fix_inconsistent_corrupted,
		test_mail_index_header_update_lowwaters,
		test_mail_index_verify_records_cache,
		test_mail_index_keywords_out_of_order,
		test_mail_index_keywords_hdr_too_small,
		test_mail_index_keywords_no_nul_end,
		test_mail_index_alloc_cache_in_memory,
		test_mail_index_strmap_corruption,
		NULL
	};
	test_dir_init("mail-index");
	return test_run(test_functions);
}
