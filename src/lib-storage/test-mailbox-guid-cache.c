/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "array.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "mail-storage.h"
#include "test-mail-storage-common.h"

#define TEST_USERNAME "testuser"

/* the same name composed (NFC) and decomposed (NFD) */
#define TEST_NAME_NFC "\xc3\xa9"
#define TEST_NAME_NFD "e\xcc\x81"

static struct test_mail_storage_ctx *test_user_init(const char *const *extra)
{
	/* don't depend on the vmail user existing in Pro builds */
	static const char *const mail_ids[] = { "mail_uid=", "mail_gid=" };
	struct test_mail_storage_ctx *storage_ctx = test_mail_storage_init();
	ARRAY_TYPE(const_string) input;

	t_array_init(&input, 8);
	array_append(&input, mail_ids, N_ELEMENTS(mail_ids));
	for (unsigned int i = 0; extra != NULL && extra[i] != NULL; i++)
		array_push_back(&input, &extra[i]);
	array_append_zero(&input);
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = array_front(&input),
	};
	test_mail_storage_init_user(storage_ctx, &set);
	return storage_ctx;
}

static void test_user_deinit(struct test_mail_storage_ctx **storage_ctx)
{
	test_mail_storage_deinit_user(*storage_ctx);
	test_mail_storage_deinit(storage_ctx);
}

static void
test_create_box(struct mailbox_list *list, const char *name,
		enum mailbox_flags flags, guid_128_t guid_r)
{
	struct mailbox *box = mailbox_alloc(list, name, flags);
	struct mailbox_metadata metadata;

	if (mailbox_create(box, NULL, FALSE) < 0) {
		i_fatal("mailbox_create(%s) failed: %s", name,
			mailbox_get_last_internal_error(box, NULL));
	}
	test_assert(mailbox_get_metadata(box, MAILBOX_METADATA_GUID,
					 &metadata) == 0);
	guid_128_copy(guid_r, metadata.guid);
	mailbox_free(&box);
}

static void test_mailbox_alloc_guid_nfc_names(void)
{
	static const char *const extra[] = {
		"mailbox_list_normalize_names_to_nfc=yes", NULL
	};
	struct test_mail_storage_ctx *storage_ctx;
	struct mailbox_list *list;
	struct mailbox *box;
	guid_128_t guid_nfc, guid_nfd;

	test_begin("mailbox_alloc_guid() with NFC and NFD names");
	storage_ctx = test_user_init(extra);
	list = storage_ctx->user->namespaces->list;
	/* The raw name makes the second mailbox a different one. It can only
	   be found with its raw name, since without it the name is normalized
	   to the name of the first. */
	test_create_box(list, TEST_NAME_NFC, 0, guid_nfc);
	test_create_box(list, TEST_NAME_NFD, MAILBOX_FLAG_RAW_NAME, guid_nfd);
	test_assert(!guid_128_equals(guid_nfc, guid_nfd));

	box = mailbox_alloc_guid(list, guid_nfc, 0);
	test_assert(mailbox_open(box) == 0);
	mailbox_free(&box);

	/* The GUID cache maps this GUID to a name that opens the other
	   mailbox, so it can't be verified. That used to retry without a
	   limit and overflow the stack. Now the mailbox doesn't open. */
	test_expect_errors(1);
	box = mailbox_alloc_guid(list, guid_nfd, 0);
	test_assert(mailbox_open(box) < 0);
	mailbox_free(&box);
	test_expect_no_more_errors();
	test_user_deinit(&storage_ctx);
	test_end();
}

int main(int argc, char **argv)
{
	void (*const tests[])(void) = {
		test_mailbox_alloc_guid_nfc_names,
		NULL
	};
	int ret;

	master_service = master_service_init("test-mailbox-guid-cache",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");

	test_dir_init("test-mailbox-guid-cache");
	ret = test_run(tests);
	master_service_deinit(&master_service);
	return ret;
}
