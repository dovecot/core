/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "guid.h"
#include "istream.h"
#include "read-full.h"
#include "write-full.h"
#include "unlink-directory.h"
#include "test-common.h"
#include "test-dir.h"
#include "test-corruption.h"
#include "master-service.h"
#include "mail-search-build.h"
#include "mailbox-list-iter.h"
#include "mail-index.h"
#include "mail-thread.h"
#include "list/mailbox-list-index.h"
#include "index/dbox-multi/mdbox-map.h"
#include "test-mail-storage-common.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

#define TEST_USERNAME "testuser"
/* Accessing the storage is slow, so keep the number of corruptions small by
   default. Use TEST_CORRUPTION_* environment variables for more thorough
   testing. */
#define TEST_RANDOM_COUNT 30
#define TEST_MAX_DETERMINISTIC_COUNT 30
/* next_uid of a mailbox where 11 mails were saved */
#define TEST_NEXT_UID 12

struct test_storage_file {
	/* relative to home */
	char *path;
	unsigned char *data;
	size_t size;
	bool dir;
};

struct test_storage_corruption_ctx {
	struct test_mail_storage_ctx *storage_ctx;
	const struct test_mail_storage_settings *set;
	const struct test_storage_file *file;
	const char *home;
};

static ARRAY(struct test_storage_file) test_files;
static failure_callback_t *orig_error_callback;
static char *test_ignored_error;
static char *test_ignored_warning;

static const char *const test_mailboxes[] = {
	"Foo", "Foo/Bar", "Foo/Bar/Baz", "Trash", "Archive"
};

static void ATTR_FORMAT(2, 0)
test_ignore_errors_handler(const struct failure_context *ctx,
			   const char *format, va_list args)
{
	/* Corruption is expected to be logged as errors and warnings */
	if (ctx->type == LOG_TYPE_ERROR) {
		i_free(test_ignored_error);
		test_ignored_error = i_strdup_vprintf(format, args);
		return;
	}
	if (ctx->type == LOG_TYPE_WARNING) {
		i_free(test_ignored_warning);
		test_ignored_warning = i_strdup_vprintf(format, args);
		return;
	}
	orig_error_callback(ctx, format, args);
}

static int test_mail_save(struct mailbox *box, unsigned int n)
{
	struct mailbox_transaction_context *trans;
	struct mail_save_context *save_ctx;
	struct istream *input;
	int ret = -1;
	const char *mail_input = t_strdup_printf(
		"From: user@example.com\n"
		"Subject: %stest %u\n"
		"Message-ID: <%u@example.com>\n"
		"In-Reply-To: <%u@example.com>\n"
		"References: <%u@example.com> <%u@example.com>\n"
		"\n"
		"body %u\n", n % 2 == 0 ? "" : "Re: ", n / 2, n,
		n / 2, n / 4, n / 2, n);

	input = i_stream_create_from_data(mail_input, strlen(mail_input));
	trans = mailbox_transaction_begin(box,
			MAILBOX_TRANSACTION_FLAG_EXTERNAL, __func__);
	save_ctx = mailbox_save_alloc(trans);
	if (mailbox_save_begin(&save_ctx, input) < 0)
		mailbox_transaction_rollback(&trans);
	else {
		while (i_stream_read(input) > 0) ;
		if (mailbox_save_finish(&save_ctx) < 0)
			mailbox_transaction_rollback(&trans);
		else
			ret = mailbox_transaction_commit(&trans);
	}
	i_stream_unref(&input);
	return ret;
}

static void test_mailbox_read_mails(struct mailbox *box, bool expunge)
{
	struct mailbox_transaction_context *trans;
	struct mail_search_args *search_args;
	struct mail_search_context *search_ctx;
	struct mail *mail;
	struct istream *input;
	const char *value;
	uoff_t size;

	trans = mailbox_transaction_begin(box, 0, __func__);
	search_args = mail_search_build_init();
	mail_search_build_add_all(search_args);
	search_ctx = mailbox_search_init(trans, search_args, NULL,
					 MAIL_FETCH_STREAM_BODY, NULL);
	mail_search_args_unref(&search_args);
	while (mailbox_search_next(search_ctx, &mail)) {
		(void)mail_get_first_header(mail, "Subject", &value);
		(void)mail_get_virtual_size(mail, &size);
		if (mail_get_stream(mail, NULL, NULL, &input) == 0) {
			while (i_stream_read(input) > 0)
				i_stream_skip(input, i_stream_get_data_size(input));
		}
		if (expunge && mail->seq == 1)
			mail_expunge(mail);
	}
	(void)mailbox_search_deinit(&search_ctx);
	(void)mailbox_transaction_commit(&trans);
}

static void
test_mail_thread_iterate(struct mail_thread_iterate_context *iter)
{
	struct mail_thread_iterate_context *child_iter;

	while (mail_thread_iterate_next(iter, &child_iter) != NULL) {
		if (child_iter != NULL)
			test_mail_thread_iterate(child_iter);
	}
	(void)mail_thread_iterate_deinit(&iter);
}

static void test_mailbox_thread(struct mailbox *box)
{
	static const enum mail_thread_type types[] = {
		MAIL_THREAD_REFERENCES, MAIL_THREAD_REFS,
	};
	struct mail_thread_context *ctx;

	if (mail_thread_init(box, NULL, &ctx) < 0)
		return;
	for (unsigned int i = 0; i < N_ELEMENTS(types); i++) {
		test_mail_thread_iterate(
			mail_thread_iterate_init(ctx, types[i], FALSE));
	}
	mail_thread_deinit(&ctx);
}

static void test_storage_access(struct mail_user *user, bool modify)
{
	struct mail_namespace *ns = mail_namespace_find_inbox(user->namespaces);
	struct mailbox_list_iterate_context *iter;
	const struct mailbox_info *info;
	struct mailbox_status status;
	struct mailbox *box;
	ARRAY_TYPE(const_string) names;

	/* list all mailboxes with their status */
	t_array_init(&names, 8);
	iter = mailbox_list_iter_init(ns->list, "*",
				      MAILBOX_LIST_ITER_RETURN_SUBSCRIBED |
				      MAILBOX_LIST_ITER_RETURN_CHILDREN);
	while ((info = mailbox_list_iter_next(iter)) != NULL) {
		const char *name = t_strdup(info->vname);
		array_push_back(&names, &name);
	}
	(void)mailbox_list_iter_deinit(&iter);
	if (array_count(&names) == 0) {
		const char *inbox = "INBOX";
		array_push_back(&names, &inbox);
	}

	const char *name;
	array_foreach_elem(&names, name) {
		box = mailbox_alloc(ns->list, name, 0);
		(void)mailbox_get_status(box, STATUS_MESSAGES | STATUS_UNSEEN |
					 STATUS_UIDNEXT | STATUS_UIDVALIDITY |
					 STATUS_HIGHESTMODSEQ, &status);
		if (mailbox_open(box) == 0 &&
		    mailbox_sync(box, 0) == 0) {
			test_mailbox_thread(box);
			test_mailbox_read_mails(box, modify);
			if (modify) {
				(void)test_mail_save(box, 100);
				(void)mailbox_sync(box, 0);
				test_mailbox_thread(box);
			}
		}
		mailbox_free(&box);
	}
	if (!modify)
		return;

	/* modify the mailbox list */
	box = mailbox_alloc(ns->list, "NewBox", 0);
	(void)mailbox_create(box, NULL, FALSE);
	(void)mailbox_set_subscribed(box, TRUE);
	mailbox_free(&box);

	struct mailbox *src = mailbox_alloc(ns->list, "Archive", 0);
	struct mailbox *dest = mailbox_alloc(ns->list, "Archive2", 0);
	(void)mailbox_rename(src, dest);
	mailbox_free(&src);
	mailbox_free(&dest);

	box = mailbox_alloc(ns->list, "Trash", 0);
	(void)mailbox_delete(box);
	mailbox_free(&box);

	(void)mail_storage_purge(ns->storage);
}

static void
test_storage_create(struct test_mail_storage_ctx *ctx,
		    const struct test_mail_storage_settings *set)
{
	struct mail_namespace *ns;
	struct mailbox *box;

	test_mail_storage_init_user(ctx, set);
	ns = mail_namespace_find_inbox(ctx->user->namespaces);

	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	for (unsigned int i = 0; i < 10; i++)
		test_assert(test_mail_save(box, i) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
	mailbox_free(&box);

	for (unsigned int i = 0; i < N_ELEMENTS(test_mailboxes); i++) {
		box = mailbox_alloc(ns->list, test_mailboxes[i], 0);
		test_assert(mailbox_create(box, NULL, FALSE) == 0);
		test_assert(mailbox_set_subscribed(box, TRUE) == 0);
		test_assert(mailbox_open(box) == 0);
		test_assert(test_mail_save(box, i) == 0);
		test_assert(mailbox_sync(box, 0) == 0);
		mailbox_free(&box);
	}
	/* expunge a mail and update the list index status */
	test_storage_access(ctx->user, FALSE);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_mailbox_read_mails(box, TRUE);
	test_assert(mailbox_sync(box, 0) == 0);
	mailbox_free(&box);
	test_storage_access(ctx->user, FALSE);

	test_mail_storage_deinit_user(ctx);
}

static const char *test_storage_find_file(const char *dir, const char *fname)
{
	const char *path, *found = NULL;
	struct dirent *d;
	struct stat st;
	DIR *dirp;

	dirp = opendir(dir);
	if (dirp == NULL)
		i_fatal("opendir(%s) failed: %m", dir);
	while (found == NULL && (d = readdir(dirp)) != NULL) {
		if (strcmp(d->d_name, ".") == 0 || strcmp(d->d_name, "..") == 0)
			continue;
		path = t_strdup_printf("%s/%s", dir, d->d_name);
		if (lstat(path, &st) < 0)
			i_fatal("lstat(%s) failed: %m", path);
		if (S_ISDIR(st.st_mode))
			found = test_storage_find_file(path, fname);
		else if (strcmp(d->d_name, fname) == 0)
			found = dir;
	}
	if (closedir(dirp) < 0)
		i_fatal("closedir(%s) failed: %m", dir);
	return found;
}

/* Make sure the index file is written, not just the transaction log. The
   prefix is either a path relative to home or a filename that is searched
   from home. */
static void test_storage_index_write(const char *home, const char *prefix)
{
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const char *dir, *p;

	p = strrchr(prefix, '/');
	if (p != NULL) {
		dir = t_strdup_printf("%s/%s", home,
				      t_strdup_until(prefix, p));
		prefix = p + 1;
	} else {
		dir = test_storage_find_file(home,
					     t_strconcat(prefix, ".log", NULL));
		if (dir == NULL)
			i_fatal("%s.log not found", prefix);
	}

	index = mail_index_alloc(NULL, dir, prefix);
	test_assert(mail_index_open(index, 0) > 0);
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_write(index, FALSE, "test");
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	mail_index_close(index);
	mail_index_free(&index);
}

static void
test_storage_files_read_dir(const char *home, const char *relpath)
{
	const char *dir = relpath[0] == '\0' ? home :
		t_strdup_printf("%s/%s", home, relpath);
	struct test_storage_file *file;
	struct dirent *d;
	struct stat st;
	DIR *dirp;

	dirp = opendir(dir);
	if (dirp == NULL)
		i_fatal("opendir(%s) failed: %m", dir);
	while ((d = readdir(dirp)) != NULL) {
		if (strcmp(d->d_name, ".") == 0 || strcmp(d->d_name, "..") == 0)
			continue;
		const char *file_relpath = relpath[0] == '\0' ? d->d_name :
			t_strdup_printf("%s/%s", relpath, d->d_name);
		const char *path = t_strdup_printf("%s/%s", home, file_relpath);
		if (lstat(path, &st) < 0)
			i_fatal("lstat(%s) failed: %m", path);

		file = array_append_space(&test_files);
		file->path = i_strdup(file_relpath);
		if (S_ISDIR(st.st_mode)) {
			file->dir = TRUE;
			test_storage_files_read_dir(home, file_relpath);
			continue;
		}
		int fd = open(path, O_RDONLY);
		if (fd == -1)
			i_fatal("open(%s) failed: %m", path);
		file->size = st.st_size;
		file->data = i_malloc(file->size + 1);
		if (file->size > 0 &&
		    pread_full(fd, file->data, file->size, 0) <= 0)
			i_fatal("pread(%s) failed: %m", path);
		i_close_fd(&fd);
	}
	if (closedir(dirp) < 0)
		i_fatal("closedir(%s) failed: %m", dir);
}

static void test_storage_files_free(void)
{
	struct test_storage_file *file;

	array_foreach_modifiable(&test_files, file) {
		i_free(file->path);
		i_free(file->data);
	}
	array_free(&test_files);
}

/* Restore the home directory, with the given file replaced by data. */
static void
test_storage_files_write(const char *home,
			 const struct test_storage_file *corrupted_file,
			 const unsigned char *data, size_t size)
{
	const struct test_storage_file *file;
	const char *error;

	(void)unlink_directory(home, UNLINK_DIRECTORY_FLAG_RMDIR, &error);
	if (mkdir(home, 0700) < 0)
		i_fatal("mkdir(%s) failed: %m", home);

	/* directories are always before their contents */
	array_foreach(&test_files, file) {
		const char *path = t_strdup_printf("%s/%s", home, file->path);
		if (file->dir) {
			if (mkdir(path, 0700) < 0)
				i_fatal("mkdir(%s) failed: %m", path);
			continue;
		}
		int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd == -1)
			i_fatal("open(%s) failed: %m", path);
		if (file == corrupted_file) {
			if (write_full(fd, data, size) < 0)
				i_fatal("write(%s) failed: %m", path);
		} else {
			if (write_full(fd, file->data, file->size) < 0)
				i_fatal("write(%s) failed: %m", path);
		}
		i_close_fd(&fd);
	}
}

static void
test_storage_corrupted_access(const unsigned char *data, size_t size,
			      struct test_storage_corruption_ctx *ctx)
{
	struct test_mail_storage_settings set = *ctx->set;

	set.keep_home = TRUE;
	test_storage_files_write(ctx->home, ctx->file, data, size);
	test_mail_storage_init_user(ctx->storage_ctx, &set);
	T_BEGIN {
		/* Access twice, since the first access may fix the
		   corruption */
		test_storage_access(ctx->storage_ctx->user, TRUE);
		test_storage_access(ctx->storage_ctx->user, TRUE);
	} T_END;
	test_mail_storage_deinit_user(ctx->storage_ctx);
}

/* Names containing '/' match the path relative to home. Other names match
   the filename in any directory. */
static bool
test_storage_file_match(const char *const *fnames, const char *path)
{
	const char *fname = strrchr(path, '/');

	fname = fname == NULL ? path : fname + 1;
	for (; *fnames != NULL; fnames++) {
		if (strcmp(strchr(*fnames, '/') != NULL ? path : fname,
			   *fnames) == 0)
			return TRUE;
	}
	return FALSE;
}

static void
test_storage_corruption(const char *test_name,
			const struct test_mail_storage_settings *set,
			const char *const *fnames)
{
	struct test_storage_corruption_ctx ctx;
	const struct test_storage_file *file;
	failure_callback_t *fatal_callback, *info_callback, *debug_callback;
	unsigned int corrupted_count = 0;

	/* fsyncing would only make the test slower */
	struct test_mail_storage_settings fsync_set = *set;
	ARRAY_TYPE(const_string) extra_input;
	const char *fsync_never = "mail_fsync=never";

	t_array_init(&extra_input, 4);
	if (set->extra_input != NULL) {
		array_append(&extra_input, set->extra_input,
			     str_array_length(set->extra_input));
	}
	array_push_back(&extra_input, &fsync_never);
	array_append_zero(&extra_input);
	fsync_set.extra_input = array_front(&extra_input);
	set = &fsync_set;

	test_begin(test_name);
	i_zero(&ctx);
	ctx.storage_ctx = test_mail_storage_init();
	ctx.set = set;
	ctx.home = t_strconcat(ctx.storage_ctx->home_root, TEST_USERNAME, NULL);

	test_storage_create(ctx.storage_ctx, set);
	for (unsigned int i = 0; fnames[i] != NULL; i++) {
		if (str_ends_with(fnames[i], ".index"))
			test_storage_index_write(ctx.home, fnames[i]);
	}
	i_array_init(&test_files, 64);
	test_storage_files_read_dir(ctx.home, "");

	/* The original must be accessible without errors */
	test_storage_corrupted_access(NULL, 0, &ctx);

	i_get_failure_handlers(&fatal_callback, &orig_error_callback,
			       &info_callback, &debug_callback);
	i_set_error_handler(test_ignore_errors_handler);
	array_foreach(&test_files, file) {
		if (file->dir || !test_storage_file_match(fnames, file->path))
			continue;

		const struct test_corruption_settings corruption_set = {
			.name = t_strdup_printf("%s %s", test_name, file->path),
			.random_count = TEST_RANDOM_COUNT,
			.max_deterministic_count = TEST_MAX_DETERMINISTIC_COUNT,
		};
		ctx.file = file;
		test_corruption_run(&corruption_set, file->data, file->size,
				    test_storage_corrupted_access, &ctx);
		corrupted_count++;
	}
	i_set_error_handler(orig_error_callback);
	/* there may be multiple files with the same name */
	test_assert(corrupted_count >= str_array_length(fnames));

	test_storage_files_free();
	test_mail_storage_deinit(&ctx.storage_ctx);
	test_end();
}

static void test_mailbox_list_index_corruption(void)
{
	static const char *const fnames[] = {
		"dovecot.list.index", "dovecot.list.index.log", NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
	};
	test_storage_corruption("mailbox list index corruption",
				&set, fnames);
}

static void test_mailbox_list_index_layout_index_corruption(void)
{
	static const char *const fnames[] = {
		"dovecot.list.index", "dovecot.list.index.log", NULL
	};
	static const char *const extra_input[] = {
		"mailbox_list_layout=index",
		NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = extra_input,
	};
	test_storage_corruption(
		"mailbox list index corruption (mailbox_list_layout=index)",
		&set, fnames);
}

static void test_mdbox_map_index_corruption(void)
{
	static const char *const fnames[] = {
		"dovecot.map.index", "dovecot.map.index.log", NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "mdbox",
		.hierarchy_sep = "/",
	};
	test_storage_corruption("mdbox map index corruption", &set, fnames);
}

static void test_mdbox_storage_file_corruption(void)
{
	static const char *const fnames[] = {
		"m.1", NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "mdbox",
		.hierarchy_sep = "/",
	};
	test_storage_corruption("mdbox storage file corruption", &set, fnames);
}

static void test_mdbox_mailbox_index_corruption(void)
{
	/* the other mailboxes' indexes are similar, so corrupting them
	   wouldn't add much */
	static const char *const fnames[] = {
		"mailboxes/INBOX/dbox-Mails/dovecot.index",
		"mailboxes/INBOX/dbox-Mails/dovecot.index.log",
		NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "mdbox",
		.hierarchy_sep = "/",
	};
	test_storage_corruption("mdbox mailbox index corruption",
				&set, fnames);
}

static void test_set_ignore_errors(bool ignore)
{
	failure_callback_t *fatal_callback, *info_callback, *debug_callback;

	if (ignore) {
		i_free(test_ignored_error);
		i_free(test_ignored_warning);
		i_get_failure_handlers(&fatal_callback, &orig_error_callback,
				       &info_callback, &debug_callback);
		i_set_error_handler(test_ignore_errors_handler);
	} else {
		i_set_error_handler(orig_error_callback);
		i_free(test_ignored_error);
		i_free(test_ignored_warning);
	}
}

static void test_mailbox_list_index_name_id_too_large(void)
{
	static const char *const extra_input[] = {
		"mailbox_list_layout=index",
		NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = extra_input,
	};
	struct test_mail_storage_settings set2 = set;
	struct test_mail_storage_ctx *storage_ctx;
	struct mailbox_list_index_record rec;
	struct mail_namespace *ns;
	struct mail_index *index;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	struct mailbox_list_iterate_context *iter;
	struct mailbox *box;
	const void *data;
	const char *home, *dir;
	uint32_t ext_id, seq, count;
	bool expunged;

	test_begin("mailbox list index name_id too large");
	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	for (unsigned int i = 0; i < 3; i++) {
		box = mailbox_alloc(ns->list, t_strdup_printf("box%u", i), 0);
		test_assert(mailbox_create(box, NULL, FALSE) == 0);
		mailbox_free(&box);
	}
	test_mail_storage_deinit_user(storage_ctx);

	/* Set the first record's name_id to a large value that isn't in
	   the header and the rest to 0, so new name_ids are allocated for
	   them after the large one. */
	home = t_strconcat(storage_ctx->home_root, TEST_USERNAME, NULL);
	dir = test_storage_find_file(home, "dovecot.list.index.log");
	index = mail_index_alloc(NULL, dir, "dovecot.list.index");
	ext_id = mail_index_ext_register(index, "list",
		sizeof(struct mailbox_list_index_header),
		sizeof(struct mailbox_list_index_record), sizeof(uint32_t));
	test_assert(mail_index_open(index, 0) > 0);
	view = mail_index_view_open(index);
	trans = mail_index_transaction_begin(view, 0);
	count = mail_index_view_get_messages_count(view);
	test_assert(count >= 3);
	for (seq = 1; seq <= count; seq++) {
		mail_index_lookup_ext(view, seq, ext_id, &data, &expunged);
		i_assert(data != NULL);
		memcpy(&rec, data, sizeof(rec));
		rec.name_id = seq == 1 ? (uint32_t)-2 : 0;
		mail_index_update_ext(trans, seq, ext_id, &rec, NULL);
	}
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_index_view_close(&view);
	mail_index_close(index);
	mail_index_free(&index);

	/* The mailbox names can't be found anymore, so the mailboxes are
	   renamed to unknown-*. New mailboxes can still be created. */
	set2.keep_home = TRUE;
	test_mail_storage_init_user(storage_ctx, &set2);
	test_set_ignore_errors(TRUE);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	iter = mailbox_list_iter_init(ns->list, "unknown-*", 0);
	count = 0;
	while (mailbox_list_iter_next(iter) != NULL)
		count++;
	test_assert(mailbox_list_iter_deinit(&iter) == 0);
	test_assert_ucmp(count, ==, 3);
	box = mailbox_alloc(ns->list, "newbox", 0);
	test_assert(mailbox_create(box, NULL, FALSE) == 0);
	mailbox_free(&box);
	test_set_ignore_errors(FALSE);

	iter = mailbox_list_iter_init(ns->list, "*", 0);
	count = 0;
	while (mailbox_list_iter_next(iter) != NULL)
		count++;
	test_assert(mailbox_list_iter_deinit(&iter) == 0);
	/* unknown-* and newbox */
	test_assert_ucmp(count, ==, 4);
	test_mail_storage_deinit_user(storage_ctx);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

static void test_mdbox_map_next_uid_too_large(void)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "mdbox",
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const uint32_t next_uid = (uint32_t)-2;
	const char *dir;

	test_begin("mdbox map next_uid too large");
	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(test_mail_save(box, 0) == 0);

	dir = t_strconcat(storage_ctx->home_root, TEST_USERNAME"/storage",
			  NULL);
	index = mail_index_alloc(NULL, dir, "dovecot.map.index");
	test_assert(mail_index_open(index, 0) > 0);
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, next_uid),
		&next_uid, sizeof(next_uid), FALSE);
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	mail_index_close(index);
	mail_index_free(&index);

	/* saving must fail without crashing */
	test_set_ignore_errors(TRUE);
	test_assert(test_mail_save(box, 1) < 0);
	test_assert(test_mail_save(box, 2) < 0);
	(void)mailbox_sync(box, 0);
	test_assert(mail_index_view_get_messages_count(box->view) == 1);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);
	test_set_ignore_errors(FALSE);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

static void test_mdbox_map_highest_file_id_too_large(void)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "mdbox",
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mail_index *index;
	struct mail_index_sync_ctx *sync_ctx;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const uint32_t highest_file_id = (uint32_t)-2;
	const char *dir;
	uint32_t ext_id;

	test_begin("mdbox map highest_file_id too large");
	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(test_mail_save(box, 0) == 0);

	dir = t_strconcat(storage_ctx->home_root, TEST_USERNAME"/storage",
			  NULL);
	index = mail_index_alloc(NULL, dir, "dovecot.map.index");
	ext_id = mail_index_ext_register(index, "map",
		sizeof(struct mdbox_map_mail_index_header),
		sizeof(struct mdbox_map_mail_index_record), sizeof(uint32_t));
	test_assert(mail_index_open(index, 0) > 0);
	test_assert(mail_index_sync_begin(index, &sync_ctx, &view,
					  &trans, 0) > 0);
	mail_index_update_header_ext(trans, ext_id,
		offsetof(struct mdbox_map_mail_index_header, highest_file_id),
		&highest_file_id, sizeof(highest_file_id));
	test_assert(mail_index_sync_commit(&sync_ctx) == 0);
	mail_index_close(index);
	mail_index_free(&index);

	/* saving fails and marks the storage corrupted */
	test_set_ignore_errors(TRUE);
	test_assert(test_mail_save(box, 1) < 0);
	/* the storage rebuild fixes highest_file_id */
	(void)mailbox_sync(box, 0);
	test_assert(test_mail_save(box, 2) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
	test_set_ignore_errors(FALSE);
	test_assert(mail_index_view_get_messages_count(box->view) == 2);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

static void
test_mailbox_next_uid_too_large_driver(const char *driver, bool renumbers)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = driver,
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mail_index_transaction *trans;
	const uint32_t next_uid = UINT32_MAX;
	uint32_t seq, count, uid, prev_uid = 0;

	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(test_mail_save(box, 0) == 0);
	test_assert(mailbox_sync(box, 0) == 0);

	trans = mail_index_transaction_begin(box->view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header(trans,
		offsetof(struct mail_index_header, next_uid),
		&next_uid, sizeof(next_uid), FALSE);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	test_assert(mailbox_sync(box, 0) == 0);

	/* saving must not crash: it fails, unless the driver renumbers the
	   mails to get free UIDs */
	test_set_ignore_errors(TRUE);
	if (renumbers)
		test_assert(test_mail_save(box, 1) == 0);
	else
		test_assert(test_mail_save(box, 1) < 0);
	(void)mailbox_sync(box, 0);
	count = mail_index_view_get_messages_count(box->view);
	test_assert(count == (renumbers ? 2 : 1));
	if (renumbers) {
		for (seq = 1; seq <= count; seq++) {
			mail_index_lookup_uid(box->view, seq, &uid);
			test_assert_idx(uid > prev_uid && uid < next_uid, seq);
			prev_uid = uid;
		}
	}
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);
	test_set_ignore_errors(FALSE);
	test_mail_storage_deinit(&storage_ctx);
}

static void test_mailbox_next_uid_too_large(void)
{
	test_begin("mailbox next_uid too large");
	test_mailbox_next_uid_too_large_driver("sdbox", FALSE);
	test_mailbox_next_uid_too_large_driver("mdbox", FALSE);
	test_mailbox_next_uid_too_large_driver("maildir", FALSE);
	test_mailbox_next_uid_too_large_driver("mbox", TRUE);
	test_end();
}

static void test_mailbox_read_seq(struct mailbox *box, uint32_t seq)
{
	struct mailbox_transaction_context *trans;
	struct mail *mail;
	struct istream *input;
	const char *value;

	trans = mailbox_transaction_begin(box, 0, __func__);
	mail = mail_alloc(trans, 0, NULL);
	/* fsck may have already dropped the record */
	if (seq <= mail_index_view_get_messages_count(box->view)) {
		mail_set_seq(mail, seq);
		(void)mail_get_first_header(mail, "Subject", &value);
		(void)mail_get_stream(mail, NULL, NULL, &input);
	}
	mail_free(&mail);
	(void)mailbox_transaction_commit(&trans);
}

static void test_mailbox_valid_mails_recent(struct mailbox *box,
					    uint32_t corrupted_seq)
{
	struct mailbox_transaction_context *trans;
	struct mail *mail;
	uint32_t seq, count;

	trans = mailbox_transaction_begin(box, 0, __func__);
	mail = mail_alloc(trans, 0, NULL);
	count = mail_index_view_get_messages_count(box->view);
	for (seq = 1; seq <= count; seq++) {
		/* The record with the invalid UID isn't recent, because UID 0
		   and UIDs >= next_uid aren't added to the recent flags.
		   Reading a record with UID 0 would also fsck the index. */
		if (seq == corrupted_seq)
			continue;
		mail_set_seq(mail, seq);
		test_assert_idx((mail_get_flags(mail) & MAIL_RECENT) != 0, seq);
	}
	mail_free(&mail);
	(void)mailbox_transaction_commit(&trans);
}

static void test_mailbox_sync_no_fix(struct mailbox *box)
{
	struct mailbox_sync_context *ctx;
	struct mailbox_sync_rec sync_rec;
	struct mailbox_sync_status status;

	ctx = mailbox_sync_init(box, 0);
	while (mailbox_sync_next(ctx, &sync_rec)) ;
	test_assert(mailbox_sync_deinit(&ctx, &status) == 0);
}

static void
test_mailbox_sync_recent(struct mailbox *box, uint32_t corrupted_seq)
{
	/* The first sync sets the recent flags of the records. */
	test_assert(mailbox_sync(box, 0) == 0);
	test_mailbox_valid_mails_recent(box, corrupted_seq);
	/* A sync that doesn't fix the inconsistency, as imap does, keeps the
	   recent flags and compares them to the records. */
	test_mailbox_sync_no_fix(box);
	test_mailbox_valid_mails_recent(box, corrupted_seq);
	/* A sync that fixes the inconsistency goes through all records. */
	test_assert(mailbox_sync(box, 0) == 0);
	test_mailbox_valid_mails_recent(box, corrupted_seq);
}

static void test_mailbox_search_result(struct mailbox *box)
{
	struct mailbox_transaction_context *trans;
	struct mail_search_args *search_args;
	struct mail_search_context *search_ctx;
	struct mail_search_result *result;
	struct mail *mail;

	trans = mailbox_transaction_begin(box, 0, __func__);
	search_args = mail_search_build_init();
	mail_search_build_add_all(search_args);
	search_ctx = mailbox_search_init(trans, search_args, NULL, 0, NULL);
	result = mailbox_search_result_save(search_ctx,
					    MAILBOX_SEARCH_RESULT_FLAG_UPDATE);
	while (mailbox_search_next(search_ctx, &mail)) ;
	(void)mailbox_search_deinit(&search_ctx);
	mailbox_search_result_free(&result);
	mail_search_args_unref(&search_args);
	(void)mailbox_transaction_commit(&trans);
}

static void
test_mailbox_index_invalid_uid_at(unsigned int invalid_idx, uint32_t uid,
				  bool sync_recent)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_settings set2 = set;
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_index_header hdr;
	struct mail_namespace *ns;
	struct mailbox *box;
	const char *home, *dir, *path;
	int fd;

	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	for (unsigned int i = 0; i < 11; i++)
		test_assert(test_mail_save(box, i) == 0);
	/* expunge the first mail */
	test_assert(mailbox_sync(box, 0) == 0);
	test_mailbox_read_mails(box, TRUE);
	test_assert(mailbox_sync(box, 0) == 0);
	mailbox_free(&box);
	/* create the thread index */
	test_storage_access(storage_ctx->user, FALSE);
	test_mail_storage_deinit_user(storage_ctx);

	/* set the record's UID */
	home = t_strconcat(storage_ctx->home_root, TEST_USERNAME, NULL);
	test_storage_index_write(home, "dovecot.index");
	dir = test_storage_find_file(home, "dovecot.index");
	path = t_strconcat(dir, "/dovecot.index", NULL);
	fd = open(path, O_RDWR);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	if (pread_full(fd, &hdr, sizeof(hdr), 0) <= 0)
		i_fatal("pread(%s) failed: %m", path);
	test_assert_ucmp(hdr.messages_count, ==, 10);
	test_assert_ucmp(hdr.next_uid, ==, TEST_NEXT_UID);
	if (pwrite_full(fd, &uid, sizeof(uid),
			hdr.header_size + invalid_idx * hdr.record_size) < 0)
		i_fatal("pwrite(%s) failed: %m", path);
	i_close_fd(&fd);

	/* accessing must not crash */
	set2.keep_home = TRUE;
	test_mail_storage_init_user(storage_ctx, &set2);
	test_set_ignore_errors(TRUE);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	if (sync_recent)
		test_mailbox_sync_recent(box, invalid_idx + 1);
	test_mailbox_read_seq(box, invalid_idx + 1);
	/* Reading a record with UID 0 fscks the index. Syncing with the fix
	   flag must fix the view, so a sync without the flag succeeds. */
	test_assert(mailbox_sync(box, 0) == 0);
	test_mailbox_sync_no_fix(box);
	test_mailbox_search_result(box);
	test_mailbox_thread(box);
	mailbox_free(&box);

	/* fsck dropped the invalid record, and the mailbox rebuild added the
	   mail back */
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_sync(box, 0) == 0);
	test_assert_ucmp(mail_index_view_get_messages_count(box->view), ==, 10);
	mailbox_free(&box);
	test_storage_access(storage_ctx->user, FALSE);
	test_storage_access(storage_ctx->user, TRUE);
	test_mail_storage_deinit_user(storage_ctx);
	test_set_ignore_errors(FALSE);
	test_mail_storage_deinit(&storage_ctx);
}

static void test_mailbox_index_invalid_uid(void)
{
	const uint32_t uids[] = { 0, TEST_NEXT_UID, UINT32_MAX };

	test_begin("mailbox index record with invalid uid");
	for (unsigned int u = 0; u < N_ELEMENTS(uids); u++) {
		for (unsigned int i = 0; i < 10; i++) {
			test_mailbox_index_invalid_uid_at(i, uids[u], FALSE);
			/* A first record with UID > next_uid makes the lookup
			   of the recent UID range find nothing. */
			if (i > 0 || uids[u] <= TEST_NEXT_UID) {
				test_mailbox_index_invalid_uid_at(i, uids[u],
								  TRUE);
			}
		}
	}
	test_end();
}

static void test_thread_index_corruption(void)
{
	static const char *const fnames[] = {
		"mailboxes/INBOX/dbox-Mails/dovecot.index.thread", NULL
	};
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
	};
	test_storage_corruption("thread index corruption", &set, fnames);
}

static void test_maildir_write_file(const char *path, const char *data)
{
	int fd;

	fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	if (fd == -1)
		i_fatal("open(%s) failed: %m", path);
	if (write_full(fd, data, strlen(data)) < 0)
		i_fatal("write(%s) failed: %m", path);
	i_close_fd(&fd);
}

/* Create a maildir with one message and the given uidlist contents. */
static void test_maildir_create(const char *home, const char *uidlist)
{
	static const char *const dirs[] = { "cur", "new", "tmp" };

	for (unsigned int i = 0; i < N_ELEMENTS(dirs); i++) {
		const char *dir = t_strdup_printf("%s/%s", home, dirs[i]);

		if (mkdir(dir, 0700) < 0)
			i_fatal("mkdir(%s) failed: %m", dir);
	}
	test_maildir_write_file(t_strconcat(home, "/new/1.M1P1.host", NULL),
				"From: user@example.com\n\nbody\n");
	test_maildir_write_file(t_strconcat(home, "/dovecot-uidlist", NULL),
				uidlist);
}

/* Make the UIDVALIDITY come from the uidlist instead of the index. */
static void test_maildir_unlink_indexes(const char *home)
{
	struct dirent *d;
	DIR *dirp;

	dirp = opendir(home);
	if (dirp == NULL)
		i_fatal("opendir(%s) failed: %m", home);
	while ((d = readdir(dirp)) != NULL) {
		if (!str_begins_with(d->d_name, "dovecot."))
			continue;
		const char *path = t_strdup_printf("%s/%s", home, d->d_name);

		if (unlink(path) < 0)
			i_fatal("unlink(%s) failed: %m", path);
	}
	if (closedir(dirp) < 0)
		i_fatal("closedir(%s) failed: %m", home);
}

static void
test_maildir_uidlist_header_open(struct test_mail_storage_ctx *storage_ctx,
				 uint32_t *uid_validity_r,
				 guid_128_t guid_r)
{
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mailbox_status status;
	struct mailbox_metadata metadata;

	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
	test_assert(mailbox_get_status(box, STATUS_UIDVALIDITY, &status) == 0);
	test_assert(mailbox_get_metadata(box, MAILBOX_METADATA_GUID,
					 &metadata) == 0);
	test_assert_ucmp(mail_index_view_get_messages_count(box->view), ==, 1);
	test_assert(!guid_128_is_empty(metadata.guid));
	*uid_validity_r = status.uidvalidity;
	guid_128_copy(guid_r, metadata.guid);
	mailbox_free(&box);
}

/* A broken uidlist header must make the mailbox open with a rebuilt
   uidlist, and the rebuilt uidlist must not be broken again. */
static void
test_maildir_uidlist_header(const char *header)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "maildir",
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_settings set2 = set;
	struct test_mail_storage_ctx *storage_ctx;
	uint32_t uid_validity1, uid_validity2;
	guid_128_t guid1, guid2;
	const char *home;

	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	home = t_strconcat(storage_ctx->home_root, TEST_USERNAME, NULL);
	test_maildir_create(home, t_strconcat(header, "\n", NULL));

	test_expect_errors(1);
	test_maildir_uidlist_header_open(storage_ctx, &uid_validity1, guid1);
	test_expect_no_more_errors();
	test_mail_storage_deinit_user(storage_ctx);
	test_maildir_unlink_indexes(home);

	/* The uidlist rebuilt by the first open is valid, so opening again
	   neither logs errors nor changes the UIDVALIDITY or GUID. */
	set2.keep_home = TRUE;
	test_mail_storage_init_user(storage_ctx, &set2);
	test_maildir_uidlist_header_open(storage_ctx, &uid_validity2, guid2);
	test_assert_ucmp(uid_validity1, ==, uid_validity2);
	test_assert(guid_128_cmp(guid1, guid2) == 0);
	/* The rejected header is replaced as a whole, so none of its GUIDs
	   is kept. */
	test_assert(strstr(header, guid_128_to_string(guid1)) == NULL);
	test_mail_storage_deinit_user(storage_ctx);
	test_mail_storage_deinit(&storage_ctx);
}

static void test_maildir_uidlist_header_rejected(void)
{
	static const struct {
		const char *name;
		const char *header;
	} tests[] = {
		{ "maildir uidlist header with all-zero GUID",
		  "3 V1 N2 G00000000000000000000000000000000" },
		{ "maildir uidlist header with GUID and invalid UIDVALIDITY",
		  "3 G0123456789abcdef0123456789abcdef V0 N2" },
		{ "maildir uidlist header with invalid second GUID",
		  "3 V1 N2 G0123456789abcdef0123456789abcdef G00" },
		{ "maildir uidlist header with space as extension key",
		  "3  G" },
	};

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		test_begin(tests[i].name);
		test_maildir_uidlist_header(tests[i].header);
		test_end();
	} T_END;
}

#define TEST_UIDLIST_GUID "0123456789abcdef0123456789abcdef"

/* Expunging the only mail rewrites the uidlist. A valid header, whatever
   fields it has, must be rewritten as expected and must open again without
   errors, with the same GUID and UIDVALIDITY. */
static void
test_maildir_uidlist_header_rewrite(const char *header, const char *expected)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "maildir",
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_settings set2 = set;
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mailbox_status status;
	struct mailbox_metadata metadata;
	struct istream *input;
	const char *home, *path, *line;

	storage_ctx = test_mail_storage_init();
	test_mail_storage_init_user(storage_ctx, &set);
	home = t_strconcat(storage_ctx->home_root, TEST_USERNAME, NULL);
	path = t_strconcat(home, "/dovecot-uidlist", NULL);
	test_maildir_create(home, t_strconcat(header, "\n", NULL));
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
	test_mailbox_read_mails(box, TRUE);
	test_assert(mailbox_sync(box, 0) == 0);
	test_assert_ucmp(mail_index_view_get_messages_count(box->view), ==, 0);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);

	input = i_stream_create_file(path, IO_BLOCK_SIZE);
	line = i_stream_read_next_line(input);
	test_assert_strcmp(line, expected);
	i_stream_destroy(&input);

	test_maildir_unlink_indexes(home);
	set2.keep_home = TRUE;
	test_mail_storage_init_user(storage_ctx, &set2);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box) == 0);
	test_assert(mailbox_sync(box, 0) == 0);
	test_assert(mailbox_get_status(box, STATUS_UIDVALIDITY, &status) == 0);
	test_assert(mailbox_get_metadata(box, MAILBOX_METADATA_GUID,
					 &metadata) == 0);
	test_assert_ucmp(status.uidvalidity, ==, 1);
	test_assert_strcmp(guid_128_to_string(metadata.guid), TEST_UIDLIST_GUID);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);
	test_mail_storage_deinit(&storage_ctx);
}

static void test_maildir_uidlist_header_extensions(void)
{
	static const struct {
		const char *name;
		const char *header;
		const char *expected;
	} tests[] = {
		{ "maildir uidlist header keeps a valid unknown extension",
		  "3 V1 N2 X5 G" TEST_UIDLIST_GUID,
		  "3 V1 N3 G" TEST_UIDLIST_GUID " X5" },
		/* The space key takes the bare "G" as its value. */
		{ "maildir uidlist header ignores an invalid extension key",
		  "3  G V1 N2 G" TEST_UIDLIST_GUID,
		  "3 V1 N3 G" TEST_UIDLIST_GUID },
	};

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		test_begin(tests[i].name);
		test_maildir_uidlist_header_rewrite(tests[i].header,
						    tests[i].expected);
		test_end();
	} T_END;
}

struct test_maildir_uidlist_next_uid {
	const char *uidlist;
	/* file in cur/ that the uidlist lists, or NULL */
	const char *cur_file;
	/* files without a UID in new/ before the first sync */
	unsigned int new_files;
	/* files without a UID added to new/ after the first sync. Only new/
	   changes, so this is a partial uidlist sync. */
	unsigned int late_new_files;
	/* make the index's next_uid the highest value after the first sync */
	bool index_next_uid;
	/* UIDs of the mails that stay visible */
	unsigned int visible_count;
	uint32_t visible_uids[2];
};

static const struct test_mail_storage_settings test_maildir_settings = {
	.username = TEST_USERNAME,
	.driver = "maildir",
	.hierarchy_sep = "/",
};
static const char *const test_maildir_mail_data = "Subject: test\n\nbody\n";

static const char *
test_maildir_init_user(struct test_mail_storage_ctx *storage_ctx,
		       const char *uidlist, const char *cur_file)
{
	static const char *const subdirs[] = { "cur", "new", "tmp" };
	const char *home;

	test_mail_storage_init_user(storage_ctx, &test_maildir_settings);
	home = t_strconcat(storage_ctx->home_root, TEST_USERNAME, NULL);
	for (unsigned int i = 0; i < N_ELEMENTS(subdirs); i++) {
		const char *path = t_strdup_printf("%s/%s", home, subdirs[i]);
		if (mkdir(path, 0700) < 0)
			i_fatal("mkdir(%s) failed: %m", path);
	}
	test_maildir_write_file(t_strconcat(home, "/dovecot-uidlist", NULL),
				uidlist);
	if (cur_file != NULL) {
		test_maildir_write_file(t_strconcat(home, "/cur/", cur_file,
						    NULL),
					test_maildir_mail_data);
	}
	return home;
}

static void test_maildir_set_old_mtime(const char *path)
{
	const struct utimbuf old_times = {
		.actime = 1700000000,
		.modtime = 1700000000,
	};

	if (utime(path, &old_times) < 0)
		i_fatal("utime(%s) failed: %m", path);
}

static bool test_ignored_error_has(const char *str)
{
	return test_ignored_error != NULL &&
		strstr(test_ignored_error, str) != NULL;
}

static bool test_ignored_warning_has(const char *str)
{
	return test_ignored_warning != NULL &&
		strstr(test_ignored_warning, str) != NULL;
}

static void
test_maildir_uidlist_reopen_check(struct test_mail_storage_ctx *storage_ctx,
				  unsigned int expected_messages,
				  unsigned int idx)
{
	struct test_mail_storage_settings set2 = test_maildir_settings;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mailbox_status status;

	set2.keep_home = TRUE;
	test_mail_storage_init_user(storage_ctx, &set2);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	i_free(test_ignored_error);
	i_free(test_ignored_warning);
	/* the index is kept, so force the rescan of the maildir */
	test_assert_idx(mailbox_sync(box, MAILBOX_SYNC_FLAG_FULL_READ |
				     MAILBOX_SYNC_FLAG_FORCE_RESYNC) == 0, idx);
	test_assert_idx(test_ignored_error_has("Out of UIDs"), idx);
	test_assert_idx(test_ignored_warning == NULL, idx);
	mailbox_get_open_status(box, STATUS_MESSAGES, &status);
	test_assert_ucmp_idx(status.messages, ==, expected_messages, idx);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);
}

static void
test_maildir_uidlist_next_uid_too_large_run(
	const struct test_maildir_uidlist_next_uid *tc, unsigned int idx)
{
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mailbox_status status;
	struct mail_index_transaction *trans;
	const uint32_t index_max_uid = UINT32_MAX;
	const char *home;
	uint32_t uid;

	storage_ctx = test_mail_storage_init();
	home = test_maildir_init_user(storage_ctx, tc->uidlist, tc->cur_file);
	for (unsigned int i = 0; i < tc->new_files; i++) {
		test_maildir_write_file(
			t_strdup_printf("%s/new/1700000000.M%uP1.host",
					home, i + 1),
			test_maildir_mail_data);
	}
	/* Use old mtimes so that a late write always changes new/'s mtime, even
	   within the same filesystem timestamp tick, and so that a slow run
	   doesn't trigger a delayed refresh of cur/, which would make the late
	   sync non-partial. */
	test_maildir_set_old_mtime(t_strconcat(home, "/cur", NULL));
	test_maildir_set_old_mtime(t_strconcat(home, "/new", NULL));

	/* syncing must not crash: the mails that can't get a UID are
	   ignored with an error, the rest of the mailbox keeps working */
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_set_ignore_errors(TRUE);
	test_assert_idx(mailbox_sync(box, MAILBOX_SYNC_FLAG_FULL_READ) == 0,
			idx);
	if (tc->late_new_files == 0)
		test_assert_idx(test_ignored_error_has("Out of UIDs"), idx);
	else {
		/* there are no mails without a UID yet */
		test_assert_idx(test_ignored_error == NULL, idx);
		/* no recent mails, so that only new/ is checked for changes */
		trans = mail_index_transaction_begin(box->view,
			MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
		mail_index_update_header(trans,
			offsetof(struct mail_index_header, first_recent_uid),
			&index_max_uid, sizeof(index_max_uid), FALSE);
		if (tc->index_next_uid) {
			mail_index_update_header(trans,
				offsetof(struct mail_index_header, next_uid),
				&index_max_uid, sizeof(index_max_uid),
				FALSE);
		}
		test_assert_idx(mail_index_transaction_commit(&trans) == 0,
				idx);
		for (unsigned int i = 0; i < tc->late_new_files; i++) {
			test_maildir_write_file(
				t_strdup_printf("%s/new/1700000001.M%uP1.host",
						home, i + 1),
				test_maildir_mail_data);
		}
		test_assert_idx(mailbox_sync(box, 0) == 0, idx);
		test_assert_idx(test_ignored_error_has("Out of UIDs"), idx);
	}
	mailbox_get_open_status(box, STATUS_MESSAGES, &status);
	test_assert_idx(status.messages == tc->visible_count, idx);
	for (unsigned int i = 0; i < tc->visible_count; i++) {
		mail_index_lookup_uid(box->view, i + 1, &uid);
		test_assert_idx(uid == tc->visible_uids[i], idx);
	}

	/* there are no UIDs left for saving either */
	test_assert_idx(test_mail_save(box, 1) < 0, idx);
	test_assert_idx(mailbox_sync(box, 0) == 0, idx);
	mailbox_get_open_status(box, STATUS_MESSAGES, &status);
	test_assert_idx(status.messages == tc->visible_count, idx);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);

	/* the uidlist was rewritten, so it must still be readable */
	test_maildir_uidlist_reopen_check(storage_ctx, tc->visible_count, idx);
	test_set_ignore_errors(FALSE);
	test_mail_storage_deinit(&storage_ctx);
}

static void test_maildir_uidlist_next_uid_too_large(void)
{
	static const struct test_maildir_uidlist_next_uid tests[] = {
		/* next_uid in the header is the highest value, and the header
		   has no mailbox GUID */
		{
			.uidlist = "3 V1 N4294967295\n",
			.new_files = 1,
		},
		/* the same with a mailbox GUID */
		{
			.uidlist = "3 V1 N4294967295 G0123456789abcdef0123456789abcdef\n",
			.new_files = 1,
		},
		/* next_uid is the highest value because of the last record */
		{
			.uidlist = "3 V1 N2\n"
				"4294967294 :1700000000.M9P1.host\n",
			.cur_file = "1700000000.M9P1.host:2,S",
			.new_files = 1,
			.visible_count = 1,
			.visible_uids = { 4294967294U },
		},
		/* the same with a mailbox GUID: the uidlist file is appended to
		   instead of recreated */
		{
			.uidlist = "3 V1 N2 G0123456789abcdef0123456789abcdef\n"
				"4294967294 :1700000000.M9P1.host\n",
			.cur_file = "1700000000.M9P1.host:2,S",
			.new_files = 1,
			.visible_count = 1,
			.visible_uids = { 4294967294U },
		},
		/* only some of the new files get a UID. The uidlist file is
		   appended to. */
		{
			.uidlist = "3 V1 N4294967293 G0123456789abcdef0123456789abcdef\n",
			.new_files = 3,
			.visible_count = 2,
			.visible_uids = { 4294967293U, 4294967294U },
		},
		/* a mail delivered after the mailbox was synced */
		{
			.uidlist = "3 V1 N4294967295 G0123456789abcdef0123456789abcdef\n",
			.late_new_files = 1,
		},
		{
			.uidlist = "3 V1 N2 G0123456789abcdef0123456789abcdef\n"
				"4294967294 :1700000000.M9P1.host\n",
			.cur_file = "1700000000.M9P1.host:2,S",
			.late_new_files = 1,
			.visible_count = 1,
			.visible_uids = { 4294967294U },
		},
		/* only the index has the highest next_uid */
		{
			.uidlist = "3 V1 N2 G0123456789abcdef0123456789abcdef\n",
			.late_new_files = 1,
			.index_next_uid = TRUE,
		},
	};

	test_begin("maildir uidlist next_uid too large");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		test_maildir_uidlist_next_uid_too_large_run(&tests[i], i);
	} T_END;
	test_end();
}

static void test_maildir_uidlist_expunged_reappeared_no_uid(void)
{
	const char *cur_file = "1700000000.M9P1.host:2,S";
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_namespace *ns;
	struct mailbox *box;
	struct mailbox_status status;
	struct mail_index_transaction *trans;
	const char *home;
	struct stat st;
	uint32_t uid;

	test_begin("maildir uidlist expunged message reappeared without UID");
	storage_ctx = test_mail_storage_init();
	home = test_maildir_init_user(storage_ctx,
		"3 V1 N4294967295 G0123456789abcdef0123456789abcdef\n"
		"5 :1700000000.M9P1.host\n", cur_file);
	ns = mail_namespace_find_inbox(storage_ctx->user->namespaces);
	box = mailbox_alloc(ns->list, "INBOX", 0);
	test_set_ignore_errors(TRUE);
	test_assert(mailbox_sync(box, MAILBOX_SYNC_FLAG_FULL_READ) == 0);
	mailbox_get_open_status(box, STATUS_MESSAGES, &status);
	test_assert(status.messages == 1);
	mail_index_lookup_uid(box->view, 1, &uid);
	test_assert(uid == 5);
	test_assert(test_ignored_error == NULL);
	test_assert(test_ignored_warning == NULL);

	/* expunge the mail only from the index, so the uidlist still has it
	   and the file stays in cur/ */
	trans = mail_index_transaction_begin(box->view,
		MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_expunge(trans, 1);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	test_assert(stat(t_strdup_printf("%s/cur/%s", home, cur_file),
			 &st) == 0);
	/* Nothing changed on disk, so change cur/'s mtime to make the sync
	   rescan it even if the first sync ran too late to leave a delayed
	   refresh pending. */
	test_maildir_set_old_mtime(t_strconcat(home, "/cur", NULL));

	/* the sync marks the mail racy and rescans. The rescan has to give
	   it a new UID, but there are none left. */
	test_assert(mailbox_sync(box, MAILBOX_SYNC_FLAG_FULL_READ) == 0);
	test_assert(test_ignored_error_has("Out of UIDs"));
	test_assert(test_ignored_warning_has("can't get a new UID"));
	test_assert(!test_ignored_warning_has("giving a new UID"));
	mailbox_get_open_status(box, STATUS_MESSAGES, &status);
	test_assert(status.messages == 0);
	mailbox_free(&box);
	test_mail_storage_deinit_user(storage_ctx);

	/* the old uidlist record is gone, so the file is just a mail without
	   a UID and doesn't reappear again */
	test_maildir_uidlist_reopen_check(storage_ctx, 0, 0);
	test_set_ignore_errors(FALSE);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

static void test_mdbox_append_stale_input(void)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "mdbox",
		.hierarchy_sep = "/",
	};
	struct test_mail_storage_settings set2 = set;
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_user *user1, *user2;
	struct mail_namespace *ns;
	struct mailbox *box1, *box2;
	struct mailbox_transaction_context *trans1, *trans2;
	struct mail_save_context *save1, *save2;
	struct mail *mail;
	struct istream *input1, *input2, *mail_input;
	struct stat st;
	const char *path1, *path2;
	static const char mail2_data[] = "From: user@example.com\n\nbody\n";
	/* large enough to be flushed to disk before the save is finished */
	const size_t mail1_size = 256 * 1024;
	char *mail1_data;
	off_t orig_size;

	test_begin("mdbox append with stale file input");
	storage_ctx = test_mail_storage_init();
	/* Two sessions accessing the same storage, as if they were separate
	   processes. */
	test_mail_storage_init_user(storage_ctx, &set);
	user1 = storage_ctx->user;
	set2.keep_home = TRUE;
	test_mail_storage_init_user(storage_ctx, &set2);
	user2 = storage_ctx->user;

	ns = mail_namespace_find_inbox(user2->namespaces);
	box2 = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box2) == 0);
	test_assert(test_mail_save(box2, 0) == 0);
	test_assert(mailbox_sync(box2, 0) == 0);

	ns = mail_namespace_find_inbox(user1->namespaces);
	box1 = mailbox_alloc(ns->list, "INBOX", 0);
	test_assert(mailbox_open(box1) == 0);

	path1 = t_strconcat(storage_ctx->home_root,
			    TEST_USERNAME"/storage/m.1", NULL);
	path2 = t_strconcat(storage_ctx->home_root,
			    TEST_USERNAME"/storage/m.2", NULL);
	test_assert(stat(path1, &st) == 0);
	orig_size = st.st_size;

	/* session 1: Start appending to m.1. The zero-filled dummy message
	   header and the beginning of the body are written to the file. */
	mail1_data = i_malloc(mail1_size);
	memset(mail1_data, 'x', mail1_size);
	memcpy(mail1_data, "From: user@example.com\n\n", 24);
	input1 = i_stream_create_from_data(mail1_data, mail1_size);
	trans1 = mailbox_transaction_begin(box1,
			MAILBOX_TRANSACTION_FLAG_EXTERNAL, __func__);
	save1 = mailbox_save_alloc(trans1);
	test_assert(mailbox_save_begin(&save1, input1) == 0);
	test_assert(mailbox_save_continue(save1) == 0);
	test_assert(stat(path1, &st) == 0);
	test_assert(st.st_size > orig_size);

	/* session 2: Refresh the map and then read the first mail from m.1.
	   This buffers also the dummy message header. */
	trans2 = mailbox_transaction_begin(box2,
			MAILBOX_TRANSACTION_FLAG_EXTERNAL, __func__);
	save2 = mailbox_save_alloc(trans2);
	mail = mail_alloc(trans2, MAIL_FETCH_STREAM_BODY, NULL);
	mail_set_seq(mail, 1);
	test_assert(mail_get_stream(mail, NULL, NULL, &mail_input) == 0);
	test_assert(i_stream_read(mail_input) > 0);

	/* session 1: Finish the append and unlock m.1 */
	test_assert(mailbox_save_finish(&save1) == 0);
	test_assert(mailbox_transaction_commit(&trans1) == 0);

	/* session 2: Append to m.1. The map hasn't been refreshed, so the
	   mail appended by session 1 is verified from the file. */
	input2 = i_stream_create_from_data(mail2_data, strlen(mail2_data));
	test_assert(mailbox_save_begin(&save2, input2) == 0);
	test_assert(mailbox_save_continue(save2) == 0);
	test_assert(mailbox_save_finish(&save2) == 0);
	mail_free(&mail);
	test_assert(mailbox_transaction_commit(&trans2) == 0);

	/* the mail was appended to m.1 instead of creating a new file */
	test_assert(stat(path2, &st) < 0 && errno == ENOENT);
	test_assert(mailbox_sync(box2, 0) == 0);
	test_assert(mail_index_view_get_messages_count(box2->view) == 3);

	i_stream_unref(&input1);
	i_stream_unref(&input2);
	i_free(mail1_data);
	mailbox_free(&box1);
	mailbox_free(&box2);
	mail_user_deinit(&user1);
	mail_user_deinit(&user2);
	test_mail_storage_deinit(&storage_ctx);
	test_end();
}

int main(int argc, char **argv)
{
	int ret;
	void (*const tests[])(void) = {
		test_mailbox_list_index_corruption,
		test_mailbox_list_index_layout_index_corruption,
		test_mailbox_list_index_name_id_too_large,
		test_mdbox_map_index_corruption,
		test_mdbox_storage_file_corruption,
		test_mdbox_mailbox_index_corruption,
		test_thread_index_corruption,
		test_mdbox_map_next_uid_too_large,
		test_mdbox_map_highest_file_id_too_large,
		test_mailbox_next_uid_too_large,
		test_maildir_uidlist_next_uid_too_large,
		test_maildir_uidlist_expunged_reappeared_no_uid,
		test_mailbox_index_invalid_uid,
		test_mdbox_append_stale_input,
		test_maildir_uidlist_header_rejected,
		test_maildir_uidlist_header_extensions,
		NULL
	};

	master_service = master_service_init("test-mail-storage-corruption",
					     MASTER_SERVICE_FLAG_STANDALONE |
					     MASTER_SERVICE_FLAG_DONT_SEND_STATS |
					     MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
					     MASTER_SERVICE_FLAG_NO_SSL_INIT |
					     MASTER_SERVICE_FLAG_NO_INIT_DATASTACK_FRAME,
					     &argc, &argv, "");
	test_dir_init("test-mail-storage-corruption");
	ret = test_run(tests);

	master_service_deinit(&master_service);
	return ret;
}
