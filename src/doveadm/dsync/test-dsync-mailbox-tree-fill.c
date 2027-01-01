/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "guid.h"
#include "test-common.h"
#include "test-dir.h"
#include "settings.h"
#include "master-service.h"
#include "mail-namespace.h"
#include "mail-storage-settings.h"
#include "test-mail-storage-common.h"
#include "dsync-mailbox-tree.h"

static const char *const test_extra_input[] = {
	/* don't depend on the vmail user existing */
	"mail_uid=", "mail_gid=", NULL
};

static void test_create_box(struct mail_namespace *ns, const char *name)
{
	struct mailbox *box = mailbox_alloc(ns->list, name, 0);

	if (mailbox_create(box, NULL, FALSE) < 0) {
		i_fatal("mailbox_create(%s) failed: %s", name,
			mailbox_get_last_internal_error(box, NULL));
	}
	mailbox_free(&box);
}

static void test_dsync_mailbox_tree_fill_special_use(void)
{
	static const struct {
		const char *box_name;
		const char *exclude;
		bool have_junk, have_other;
	} tests[] = {
		{ NULL, NULL, TRUE, TRUE },
		{ NULL, "Junk", FALSE, TRUE },
		{ NULL, "\\Junk", FALSE, TRUE },
		{ NULL, "\\junk", FALSE, TRUE },
		{ NULL, "\\Trash", TRUE, TRUE },
		{ "Junk", NULL, TRUE, FALSE },
		{ "\\Junk", NULL, TRUE, FALSE },
		{ "\\Trash", NULL, FALSE, FALSE },
	};
	const struct test_mail_storage_settings set = {
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = test_extra_input,
	};
	struct settings_root *set_root =
		master_service_get_settings_root(master_service);
	struct test_mail_storage_ctx *ctx;
	struct mail_namespace *ns;
	guid_128_t empty_guid;

	test_begin("dsync mailbox tree fill special-use");

	/* mailbox filters can't be set via userdb */
	settings_root_override(set_root, "namespace/inbox/mailbox", "Junk",
			       SETTINGS_OVERRIDE_TYPE_CLI_PARAM);
	settings_root_override(set_root,
			       "namespace/inbox/mailbox/Junk/special_use",
			       "\\Junk", SETTINGS_OVERRIDE_TYPE_CLI_PARAM);

	ctx = test_mail_storage_init();
	test_mail_storage_init_user(ctx, &set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);
	guid_128_empty(empty_guid);
	test_create_box(ns, "Junk");
	test_create_box(ns, "Other");

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		const char *const exclude[] = { tests[i].exclude, NULL };
		struct dsync_mailbox_tree *tree =
			dsync_mailbox_tree_init('/', '\0', '_');
		enum mail_error error;

		test_assert_idx(dsync_mailbox_tree_fill(
			tree, ns, tests[i].box_name, empty_guid,
			tests[i].exclude == NULL ? NULL : exclude,
			'_', test_event, &error) == 0, i);
		test_assert_idx((dsync_mailbox_tree_lookup(tree, "Junk") != NULL) ==
				tests[i].have_junk, i);
		test_assert_idx((dsync_mailbox_tree_lookup(tree, "Other") != NULL) ==
				tests[i].have_other, i);
		dsync_mailbox_tree_deinit(&tree);
	}

	test_mail_storage_deinit_user(ctx);
	test_mail_storage_deinit(&ctx);
	test_end();
}

int main(int argc, char **argv)
{
	static void (*const test_functions[])(void) = {
		test_dsync_mailbox_tree_fill_special_use,
		NULL
	};
	int ret;

	master_service = master_service_init("test-dsync-mailbox-tree-fill",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");

	/* needed for overriding the mailbox settings */
	settings_info_register(&mail_namespace_setting_parser_info);
	settings_info_register(&mailbox_setting_parser_info);

	test_dir_init("test-dsync-mailbox-tree-fill");
	ret = test_run(test_functions);
	master_service_deinit(&master_service);
	return ret;
}
