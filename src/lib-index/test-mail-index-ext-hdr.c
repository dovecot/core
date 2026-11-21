/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "test-common.h"
#include "test-mail-index.h"
#include "mail-transaction-log-private.h"

#include <fcntl.h>
#include <unistd.h>

static void test_mail_index_ext_hdr_updates(void)
{
	static const unsigned int sizes[][2] = {
		{ 3, 4 }, { 1, 1 }, { 2, 6 }, { 4, 3 }, { 5, 7 }, { 8, 8 },
	};
	struct mail_index *index, *index2;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	unsigned char expected[64], data[16];
	const void *data_r;
	size_t size_r;
	unsigned int i, j;
	uint32_t ext_id;

	test_begin("mail index ext header updates of unaligned sizes");
	for (i = 0; i < N_ELEMENTS(sizes); i++) {
		index = test_mail_index_init(TRUE);
		ext_id = mail_index_ext_register(index, "hdr", sizeof(expected),
						 0, 0);
		view = mail_index_view_open(index);
		/* two updates at separate offsets in one transaction. The
		   second one must not be read from the padding of the first. */
		memset(expected, 0, sizeof(expected));
		for (j = 0; j < sizeof(data); j++)
			data[j] = 'a' + j;
		trans = mail_index_transaction_begin(view, 0);
		mail_index_update_header_ext(trans, ext_id, 0, data, sizes[i][0]);
		memcpy(expected, data, sizes[i][0]);
		mail_index_update_header_ext(trans, ext_id, 16, data + 8,
					     sizes[i][1]);
		memcpy(expected + 16, data + 8, sizes[i][1]);
		test_assert_idx(mail_index_transaction_commit(&trans) == 0, i);
		mail_index_view_close(&view);

		/* another instance reads the log */
		index2 = test_mail_index_open(FALSE);
		ext_id = mail_index_ext_register(index2, "hdr", sizeof(expected),
						 0, 0);
		view = mail_index_view_open(index2);
		mail_index_get_header_ext(view, ext_id, &data_r, &size_r);
		test_assert_idx(size_r == sizeof(expected) &&
				memcmp(data_r, expected, sizeof(expected)) == 0, i);
		mail_index_view_close(&view);
		test_mail_index_close(&index2);
		test_mail_index_deinit(&index);
	}
	test_end();
}

/* Create an index with one message and the extension "ext" registered.
   Unless new_ext, the extension is written and then reset to reset id 1. */
static struct mail_index *
test_mail_index_ext_init(uint32_t hdr_size, uint16_t record_size,
			 bool new_ext, uint32_t *ext_id_r)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	uint32_t seq, uid_validity = 1234;

	index = test_mail_index_init(TRUE);
	*ext_id_r = mail_index_ext_register(index, "ext", hdr_size, record_size,
					    record_size == 0 ? 0 : 8);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, uid_validity),
		&uid_validity, sizeof(uid_validity), TRUE);
	mail_index_append(trans, 1, &seq);
	if (!new_ext && hdr_size > 0)
		mail_index_update_header_ext(trans, *ext_id_r, 0, "abcd", 4);
	if (!new_ext && record_size > 0)
		mail_index_update_ext(trans, seq, *ext_id_r, "12345678", NULL);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	if (!new_ext) {
		trans = mail_index_transaction_begin(view, 0);
		mail_index_ext_reset(trans, *ext_id_r, 1, TRUE);
		test_assert(mail_index_transaction_commit(&trans) == 0);
	}
	mail_index_view_close(&view);
	return index;
}

static void test_mail_index_ext_resize_hdr_update(bool reset_in_trans)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	unsigned char expected[32];
	const void *data;
	size_t size;
	uint32_t ext_id, reset_id;

	index = test_mail_index_ext_init(16, 0, FALSE, &ext_id);

	/* resize and update the header inside and beyond the old size */
	memset(expected, 0, sizeof(expected));
	memcpy(expected + 4, "efgh", 4);
	memcpy(expected + 20, "wxyz", 4);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	if (reset_in_trans)
		mail_index_ext_reset(trans, ext_id, 2, TRUE);
	mail_index_ext_resize_hdr(trans, ext_id, sizeof(expected));
	mail_index_update_header_ext(trans, ext_id, 4, "efgh", 4);
	mail_index_update_header_ext(trans, ext_id, 20, "wxyz", 4);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	view = mail_index_view_open(index);
	mail_index_get_header_ext(view, ext_id, &data, &size);
	test_assert_ucmp(size, ==, sizeof(expected));
	test_assert(size == sizeof(expected) &&
		    memcmp(data, expected, sizeof(expected)) == 0);
	test_assert(mail_index_ext_get_reset_id(view, index->map, ext_id,
						&reset_id));
	test_assert_ucmp(reset_id, ==, reset_in_trans ? 2 : 1);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
}

static void test_mail_index_ext_resize_hdr_update_after_reset(void)
{
	test_begin("mail index ext resize and header update after a reset");
	test_mail_index_ext_resize_hdr_update(FALSE);
	test_end();
}

static void test_mail_index_ext_reset_resize_hdr_update_after_reset(void)
{
	test_begin("mail index ext reset, resize and header update after a reset");
	test_mail_index_ext_resize_hdr_update(TRUE);
	test_end();
}

static void
test_mail_index_ext_resize_rec_update(bool new_ext, bool reset_in_trans)
{
	static const char rec[] = "abcdefghijklmno";
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const void *data;
	bool expunged;
	uint32_t ext_id, hdr_size, reset_id;
	uint16_t record_size, record_align;

	index = test_mail_index_ext_init(0, 8, new_ext, &ext_id);

	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	if (reset_in_trans)
		mail_index_ext_reset(trans, ext_id, 2, TRUE);
	mail_index_ext_resize(trans, ext_id, 0, sizeof(rec), 8);
	mail_index_update_ext(trans, 1, ext_id, rec, NULL);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);

	view = mail_index_view_open(index);
	mail_index_ext_get_size(index->map, ext_id, &hdr_size, &record_size,
				&record_align);
	test_assert_ucmp(record_size, ==, sizeof(rec));
	mail_index_lookup_ext(view, 1, ext_id, &data, &expunged);
	test_assert(data != NULL && record_size == sizeof(rec) &&
		    memcmp(data, rec, sizeof(rec)) == 0);
	test_assert(mail_index_ext_get_reset_id(view, index->map, ext_id,
						&reset_id));
	test_assert_ucmp(reset_id, ==, reset_in_trans ? 2 : (new_ext ? 0 : 1));
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
}

static void test_mail_index_ext_resize_rec_update_new(void)
{
	test_begin("mail index ext resize and record update of a new extension");
	test_mail_index_ext_resize_rec_update(TRUE, FALSE);
	test_end();
}

static void test_mail_index_ext_reset_resize_rec_update_new(void)
{
	test_begin("mail index ext reset, resize and record update of a new extension");
	test_mail_index_ext_resize_rec_update(TRUE, TRUE);
	test_end();
}

static void test_mail_index_ext_resize_rec_update_after_reset(void)
{
	test_begin("mail index ext resize and record update after a reset");
	test_mail_index_ext_resize_rec_update(FALSE, FALSE);
	test_end();
}

static void test_mail_index_ext_resize_lookup_in_trans(void)
{
	static const unsigned int resized_idx[] = { 1, 3, 7 };
	struct mail_index *index;
	struct mail_index_view *view, *tview;
	struct mail_index_transaction *trans;
	unsigned char data[16];
	const void *data_r;
	bool expunged;
	uint32_t ext_ids[8], uid, uid_validity = 1234;
	unsigned int i, n;

	test_begin("mail index ext record lookup after a resize in the transaction");
	for (n = 0; n < N_ELEMENTS(resized_idx); n++) {
		index = test_mail_index_init(TRUE);
		for (i = 0; i < N_ELEMENTS(ext_ids); i++) {
			ext_ids[i] = mail_index_ext_register(index,
				t_strdup_printf("ext%u", i), 0, 8, 8);
		}
		view = mail_index_view_open(index);
		trans = mail_index_transaction_begin(view, 0);
		mail_index_update_header(trans,
			offsetof(struct mail_index_header, uid_validity),
			&uid_validity, sizeof(uid_validity), TRUE);
		mail_index_append(trans, 1, &uid);
		mail_index_update_ext(trans, 1, ext_ids[resized_idx[n]],
				      "abcdefgh", NULL);
		test_assert_idx(mail_index_transaction_commit(&trans) == 0, n);
		mail_index_view_close(&view);

		/* the extension exists in the index with the old record size */
		view = mail_index_view_open(index);
		trans = mail_index_transaction_begin(view, 0);
		mail_index_ext_resize(trans, ext_ids[resized_idx[n]], 0,
				      sizeof(data), 8);
		for (i = 0; i < sizeof(data); i++)
			data[i] = 'a' + i;
		mail_index_update_ext(trans, 1, ext_ids[resized_idx[n]], data,
				      NULL);
		tview = mail_index_transaction_open_updated_view(trans);
		mail_index_lookup_ext(tview, 1, ext_ids[resized_idx[n]],
				      &data_r, &expunged);
		test_assert_idx(data_r != NULL &&
				memcmp(data_r, data, sizeof(data)) == 0, n);
		mail_index_view_close(&tview);
		mail_index_transaction_rollback(&trans);
		mail_index_view_close(&view);
		test_mail_index_deinit(&index);
	}
	test_end();
}

static void test_mail_index_open_lost_log_broken_ext(void)
{
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_sync_rec sync_rec;
	struct mail_index_transaction *sync_trans;
	struct mail_index_view *sync_view;
	struct mail_index_header hdr;
	struct mail_index_ext_header ext_hdr;
	const char *index_path, *log_path;
	uint32_t ext_id, indexid = 0;
	uint16_t name_size = 0;
	int fd;

	test_begin("mail index open with a lost log and a broken extension header");
	index = test_mail_index_init(TRUE);
	ext_id = mail_index_ext_register(index, "hdr", 16, 0, 0);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	mail_index_update_header_ext(trans, ext_id, 0, "abcd", 4);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	/* write the index file */
	index->optimization_set.index.rewrite_max_log_bytes = 1;
	test_assert(mail_index_sync_begin(index, &sync_ctx, &sync_view,
					  &sync_trans, 0) == 1);
	while (mail_index_sync_next(sync_ctx, &sync_rec)) ;
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	index_path = t_strdup(index->filepath);
	log_path = t_strconcat(index_path, ".log", NULL);
	test_mail_index_close(&index);

	/* the log has no index id, so it is lost */
	fd = open(log_path, O_RDWR);
	test_assert(fd != -1);
	test_assert(pwrite(fd, &indexid, sizeof(indexid),
		offsetof(struct mail_transaction_log_header, indexid)) ==
		    sizeof(indexid));
	i_close_fd(&fd);
	/* and the name of the extension is empty */
	fd = open(index_path, O_RDWR);
	test_assert(fd != -1);
	test_assert(pread(fd, &hdr, sizeof(hdr), 0) == sizeof(hdr));
	test_assert(pread(fd, &ext_hdr, sizeof(ext_hdr), hdr.base_header_size) ==
		    sizeof(ext_hdr));
	test_assert(pwrite(fd, &name_size, sizeof(name_size), hdr.base_header_size +
		offsetof(struct mail_index_ext_header, name_size)) ==
		    sizeof(name_size));
	i_close_fd(&fd);

	/* The index is opened, which fscks it because of the extension and
	   creates the log, and closed. The log was created twice, and the
	   first one stayed referenced. */
	test_expect_errors(5);
	index = test_mail_index_open(TRUE);
	test_expect_no_more_errors();
	view = mail_index_view_open(index);
	test_assert(mail_index_get_header(view)->indexid != 0);
	mail_index_view_close(&view);
	test_mail_index_deinit(&index);
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_index_ext_hdr_updates,
		test_mail_index_ext_resize_hdr_update_after_reset,
		test_mail_index_ext_reset_resize_hdr_update_after_reset,
		test_mail_index_ext_resize_rec_update_new,
		test_mail_index_ext_reset_resize_rec_update_new,
		test_mail_index_ext_resize_rec_update_after_reset,
		test_mail_index_ext_resize_lookup_in_trans,
		test_mail_index_open_lost_log_broken_ext,
		NULL
	};

	test_dir_init("mail-index-ext-hdr");
	return test_run(test_functions);
}
