/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "array.h"
#include "ostream.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "sdbox-storage.h"
#include "sdbox-file.h"
#include "test-mail-storage-common.h"

#include <fcntl.h>
#include <unistd.h>

#define TEST_USERNAME "testuser"

static void test_dbox_file_append_commit_truncate_fails(void)
{
	static const char *const extra[] = {
		"mail_uid=", "mail_gid=", NULL
	};
	struct test_mail_storage_ctx *storage_ctx = test_mail_storage_init();
	struct dbox_file_append_context *ctx;
	struct dbox_file *file;
	struct mailbox *box;
	int null_fd;

	test_begin("dbox file append commit when ftruncate() fails");
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = extra,
	};
	test_mail_storage_init_user(storage_ctx, &set);
	box = mailbox_alloc(storage_ctx->user->namespaces->list, "box", 0);
	test_assert(mailbox_create(box, NULL, FALSE) == 0);
	test_assert(mailbox_open(box) == 0);

	file = sdbox_file_create(SDBOX_MAILBOX(box));
	test_assert(file->fd != -1);
	ctx = dbox_file_append_init(file);
	test_assert(file->appending);
	/* the data that isn't checkpointed is truncated at commit */
	o_stream_nsend_str(ctx->output, "data");
	/* ftruncate() fails with EINVAL for a character device */
	null_fd = open("/dev/null", O_RDWR);
	test_assert(null_fd != -1);
	test_assert(dup2(null_fd, file->fd) == file->fd);
	i_close_fd(&null_fd);

	test_expect_errors(2);
	test_assert(dbox_file_append_commit(&ctx) < 0);
	test_expect_no_more_errors();
	test_assert(ctx == NULL);
	/* the context and its output stream were freed (valgrind checks) */
	test_assert(!file->appending);

	i_unlink_if_exists(file->primary_path);
	dbox_file_unref(&file);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

int main(int argc, char *argv[])
{
	void (*const tests[])(void) = {
		test_dbox_file_append_commit_truncate_fails,
		NULL
	};
	int ret;

	master_service = master_service_init("test-dbox-file-append",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");

	test_dir_init("test-dbox-file-append");
	ret = test_run(tests);
	master_service_deinit(&master_service);
	return ret;
}
