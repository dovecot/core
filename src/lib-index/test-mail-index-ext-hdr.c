/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "test-common.h"
#include "test-mail-index.h"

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

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_index_ext_hdr_updates,
		NULL
	};

	test_dir_init("mail-index-ext-hdr");
	return test_run(test_functions);
}
