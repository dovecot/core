/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "mail-storage-private.h"
#include "mailbox-list-notify.h"
#include "test-mail-storage-common.h"

#include <fcntl.h>

#define TEST_USERNAME "testuser"

/* The directory of the mailbox list index can't be created, so the index
   can't be opened. Creating a mailbox must still work. */
static void test_mailbox_list_index_unusable_directory(void)
{
	struct test_mail_storage_ctx *storage_ctx;
	struct mailbox_list *list;
	struct mailbox_list_notify *notify;
	struct mailbox *box;
	const char *blocker;
	int fd;

	test_begin("mailbox list index: directory can't be created");
	storage_ctx = test_mail_storage_init();
	/* a file where the directory should be */
	blocker = t_strdup_printf("%s%s-blocker", storage_ctx->home_root,
				  TEST_USERNAME);
	const char *const extra[] = {
		/* don't depend on the vmail user existing in Pro builds */
		"mail_uid=", "mail_gid=",
		t_strdup_printf("mailbox_list_index_prefix=%s/dovecot.list.index",
				blocker),
		NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = extra,
	};
	test_mail_storage_init_user(storage_ctx, &set);
	fd = open(blocker, O_CREAT | O_WRONLY, 0600);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", blocker);
	i_close_fd(&fd);

	list = storage_ctx->user->namespaces->list;
	box = mailbox_alloc(list, "foo", 0);
	/* The refresh before the create also tries to open the index, which
	   logs one more error. */
	test_expect_errors(3);
	test_assert(mailbox_create(box, NULL, FALSE) == 0);
	mailbox_free(&box);
	test_expect_no_more_errors();
	/* watching the mailbox list isn't possible either */
	test_expect_errors(1);
	test_assert(mailbox_list_notify_init(list, MAILBOX_LIST_NOTIFY_CREATE,
					     &notify) < 0);
	test_expect_no_more_errors();
	test_mail_storage_deinit_user(storage_ctx);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

int main(int argc, char **argv)
{
	void (*const tests[])(void) = {
		test_mailbox_list_index_unusable_directory,
		NULL
	};
	int ret;

	master_service = master_service_init("test-mailbox-list-index",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");

	test_dir_init("test-mailbox-list-index");
	ret = test_run(tests);
	master_service_deinit(&master_service);
	return ret;
}
