/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "fd-util.h"
#include "ioloop.h"
#include "array.h"
#include "istream.h"
#include "str.h"
#include "unlink-directory.h"
#include "test-common.h"
#include "test-dir.h"
#include "master-service.h"
#include "mail-storage-service.h"
#include "mail-storage-hooks.h"
#include "mail-storage-private.h"
#include "mailbox-list-iter.h"
#include "mailbox-list-notify.h"
#include "list/mailbox-list-index.h"
#include "list/mailbox-list-index-sync.h"
#include "test-mail-storage-common.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_USERNAME "testuser"

/* don't depend on the vmail user existing in Pro builds */
static const char *const test_extra[] = {
	"mail_uid=", "mail_gid=", NULL
};

/* Creates the user of the storage context with the extra settings. */
static void
test_init_user(struct test_mail_storage_ctx *storage_ctx,
	       const char *const *extra, bool keep_home)
{
	const struct test_mail_storage_settings set = {
		.username = TEST_USERNAME,
		.driver = "sdbox",
		.hierarchy_sep = "/",
		.extra_input = extra,
		.keep_home = keep_home,
	};

	test_mail_storage_init_user(storage_ctx, &set);
}

/* The hooks are used by the users that are created after this. */
static struct test_mail_storage_ctx *
test_user_init(const struct mail_storage_hooks *hooks,
	       const char *const *extra)
{
	struct test_mail_storage_ctx *storage_ctx = test_mail_storage_init();

	if (hooks != NULL)
		mail_storage_hooks_add_internal(hooks);
	test_init_user(storage_ctx, extra, FALSE);
	return storage_ctx;
}

static void
test_user_deinit(struct test_mail_storage_ctx **storage_ctx,
		 const struct mail_storage_hooks *hooks)
{
	test_mail_storage_deinit_user(*storage_ctx);
	if (hooks != NULL)
		mail_storage_hooks_remove_internal(hooks);
	test_mail_storage_deinit(storage_ctx);
}

/* Another user object with the same home is another process that uses the same
   mailboxes. */
static struct mail_user *
test_other_process(struct test_mail_storage_ctx *storage_ctx,
		   const char *const *extra)
{
	struct mail_user *user = storage_ctx->user, *other_user;

	test_init_user(storage_ctx, extra, TRUE);
	other_user = storage_ctx->user;
	storage_ctx->user = user;
	return other_user;
}

static void test_create_box(struct mailbox_list *list, const char *name)
{
	struct mailbox *box = mailbox_alloc(list, name, 0);

	if (mailbox_create(box, NULL, FALSE) < 0) {
		i_fatal("mailbox_create(%s) failed: %s", name,
			mailbox_get_last_internal_error(box, NULL));
	}
	mailbox_free(&box);
}

static void
test_rename_box(struct mailbox_list *list, const char *old_name,
		const char *new_name)
{
	struct mailbox *box = mailbox_alloc(list, old_name, 0);
	struct mailbox *new_box = mailbox_alloc(list, new_name, 0);

	test_assert(mailbox_rename(box, new_box) == 0);
	mailbox_free(&box);
	mailbox_free(&new_box);
}

/* The mailbox list index of a process is refreshed from the file only once per
   ioloop run, and these tests don't run the ioloop. This makes the next use of
   the list read the index again, to see the changes of the other process. */
static void test_allow_list_index_refresh(void)
{
	ioloop_timeval.tv_sec++;
}

/* Returns the names that the list gives for "*" as one sorted string, or NULL
   if the listing fails. */
static const char *test_list_names(struct mailbox_list *list)
{
	struct mailbox_list_iterate_context *iter;
	const struct mailbox_info *info;
	ARRAY_TYPE(const_string) names;
	const char *name;
	string_t *str = t_str_new(64);

	t_array_init(&names, 8);
	iter = mailbox_list_iter_init(list, "*", 0);
	while ((info = mailbox_list_iter_next(iter)) != NULL) {
		name = t_strdup(info->vname);
		array_push_back(&names, &name);
	}
	if (mailbox_list_iter_deinit(&iter) < 0)
		return NULL;
	array_sort(&names, i_strcmp_p);
	array_foreach_elem(&names, name) {
		if (str_len(str) > 0)
			str_append_c(str, ' ');
		str_append(str, name);
	}
	return str_c(str);
}

static const char *test_list_mailboxes(struct mailbox_list *list)
{
	const char *names = test_list_names(list);

	test_assert(names != NULL);
	return names != NULL ? names : "";
}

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

/* Another process renames a mailbox and then creates one before it has read the
   mailbox list index again. In between this process reads the index, which
   makes it refresh the index from the filesystem. */
static void test_mailbox_list_index_create_after_rename(void)
{
	struct test_mail_storage_ctx *storage_ctx;
	struct mailbox_list *list, *other_list;
	struct mail_user *other_user;

	test_begin("mailbox list index: mailbox created after another process's rename");
	storage_ctx = test_user_init(NULL, test_extra);
	list = storage_ctx->user->namespaces->list;
	other_user = test_other_process(storage_ctx, test_extra);
	other_list = other_user->namespaces->list;
	test_create_box(list, "foo");
	test_assert_strcmp(test_list_mailboxes(list), "foo");

	test_rename_box(other_list, "foo", "bar");
	test_allow_list_index_refresh();
	test_assert_strcmp(test_list_mailboxes(list), "bar");

	test_create_box(other_list, "baz");
	test_allow_list_index_refresh();
	test_assert_strcmp(test_list_mailboxes(list), "bar baz");

	mail_user_deinit(&other_user);
	test_user_deinit(&storage_ctx, NULL);
	test_end();
}

/* A refresh of the index that doesn't read the mailboxes must not clear the
   flag that another process has set for its change. One is the refresh of a
   process that is in the first sync of its index and has
   mailbox_list_index_very_dirty_syncs=yes, which reads the mailboxes only if
   the flag was set when it looked, without the lock. The other is
   mailbox_list_index_set_uncorrupted(). */
static void test_mailbox_list_index_unread_changes(void)
{
	static const char *const very_dirty_extra[] = {
		"mail_uid=", "mail_gid=",
		"mailbox_list_index_very_dirty_syncs=yes", NULL
	};
	struct test_mail_storage_ctx *storage_ctx;
	struct mailbox_list *list, *other_list;
	struct mail_user *other_user;
	unsigned int i;

	test_begin("mailbox list index: changes that haven't been read are kept");
	for (i = 0; i < 2; i++) {
		storage_ctx = test_user_init(NULL, very_dirty_extra);
		list = storage_ctx->user->namespaces->list;
		other_user = test_other_process(storage_ctx, test_extra);
		other_list = other_user->namespaces->list;
		test_create_box(list, "foo");
		test_assert_strcmp(test_list_mailboxes(list), "foo");

		test_rename_box(other_list, "foo", "bar");
		if (i == 0) {
			test_assert(mailbox_list_index_set_uncorrupted(list) == 0);
		} else {
			/* the flag wasn't set yet when this process looked at it
			   to decide if it needs to read the mailboxes */
			test_assert(mailbox_list_index_sync(list, FALSE) == 0);
		}
		test_allow_list_index_refresh();
		test_assert_idx(strcmp(test_list_mailboxes(list), "bar") == 0, i);

		mail_user_deinit(&other_user);
		test_user_deinit(&storage_ctx, NULL);
	}
	test_end();
}

/* A process that only noticed a problem with the index doesn't write the flag
   again while it is set, but one that changed mailboxes does. */
static void test_mailbox_list_index_refresh_flag_writes(void)
{
	struct test_mail_storage_ctx *storage_ctx;
	struct mailbox_list *list;
	struct mailbox_list_index *ilist;
	const char *log_path;
	struct stat st;
	off_t size;

	test_begin("mailbox list index: refresh flag writes");
	storage_ctx = test_user_init(NULL, test_extra);
	list = storage_ctx->user->namespaces->list;
	test_create_box(list, "foo");
	ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	log_path = t_strdup_printf("%s.log", ilist->path);

	mailbox_list_index_refresh_after_error(list);
	test_assert(stat(log_path, &st) == 0);
	size = st.st_size;
	/* the flag is set now */
	mailbox_list_index_refresh_after_error(list);
	test_assert(stat(log_path, &st) == 0 && st.st_size == size);
	mailbox_list_index_refresh_later(list);
	test_assert(stat(log_path, &st) == 0 && st.st_size > size);

	test_user_deinit(&storage_ctx, NULL);
	test_end();
}

/* Returns 1 if the process waits for a file lock, 0 if it doesn't start to
   within a few seconds and -1 if the locks of the system can't be read. */
static int test_process_waits_for_lock(pid_t pid)
{
	const char *pid_str = t_strdup_printf(" %ld ", (long)pid);
	struct istream *input;
	const char *line;
	unsigned int i;
	int ret = 0;

	for (i = 0; i < 5000 && ret == 0; i++) {
		input = i_stream_create_file("/proc/locks", IO_BLOCK_SIZE);
		while ((line = i_stream_read_next_line(input)) != NULL) {
			/* a lock that is waited for has "->" */
			if (strstr(line, "-> ") != NULL &&
			    strstr(line, pid_str) != NULL) {
				ret = 1;
				break;
			}
		}
		if (ret == 0 && input->stream_errno != 0)
			ret = -1;
		i_stream_unref(&input);
		if (ret == 0)
			usleep(2000);
	}
	return ret;
}

enum test_hook_mode {
	/* the other process removes a mailbox and flags the refresh while this
	   process reads the mailboxes */
	TEST_HOOK_MODE_REMOVE_MAILBOX,
	/* the same, but the other process can't get the lock in time */
	TEST_HOOK_MODE_LOCK_TIMEOUT,
};

/* The messages that the child process sends to the parent. */
#define TEST_HOOK_REMOVED 'u'
#define TEST_HOOK_FLAGGED 'd'
#define TEST_HOOK_FLAG_FAILED 'f'
#define TEST_HOOK_INDEX_LOST 'c'
#define TEST_HOOK_WILL_RETRY 'r'
#define TEST_HOOK_WONT_RETRY 'n'
#define TEST_HOOK_LISTED 'k'
#define TEST_HOOK_LIST_WRONG 'x'
#define TEST_HOOK_ERROR 'e'
/* The message that the parent sends to the child. */
#define TEST_HOOK_GO 'g'

static struct {
	enum test_hook_mode mode;
	struct mailbox_list *list;
	struct mailbox_list *other_list;
	const char *other_path;
	pid_t child_pid;
	int from_child_fd;
	int to_child_fd;
} test_hook;

static void test_hook_child_send(int fd, char c)
{
	if (write(fd, &c, 1) != 1)
		_exit(1);
}

/* Returns the byte that the other process sends, or 0 if it doesn't within
   30 seconds or it has closed the pipe. */
static char test_hook_receive(int fd)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	char c;

	if (poll(&pfd, 1, 30000) <= 0)
		return '\0';
	return read(fd, &c, 1) == 1 ? c : '\0';
}

static void test_hook_parent_send(char c)
{
	test_assert(write(test_hook.to_child_fd, &c, 1) == 1);
}

static void test_hook_stop_ioloop(struct ioloop *ioloop)
{
	io_loop_stop(ioloop);
}

/* Wait until the parent kills this process or goes away. */
static void ATTR_NORETURN test_hook_child_wait(int from_parent_fd)
{
	char c;

	while (read(from_parent_fd, &c, 1) > 0) ;
	_exit(0);
}

/* The child process is the other process that changes the mailboxes. The
   parent kills it. If the parent goes away, the pipe from it is closed and the
   child exits. The test checks the child only by what it sends. */
static void ATTR_NORETURN
test_hook_child(int to_parent_fd, int from_parent_fd)
{
	struct mailbox_list_index *ilist;
	struct timeout *to;
	const char *error, *log_path, *names;
	struct stat st;
	char c;

	/* Like test_subprocess_child() does: a crash or i_fatal() of this
	   process must not remove the test directory of the parent. */
	test_forked_deinit();
	i_set_error_handler(default_error_handler);
	i_set_fatal_handler(default_fatal_handler);
	/* a new ioloop, so that the timeouts of the parent's users don't run
	   here, only the one of the list of this process */
	io_loop_create();

	if (unlink_directory(test_hook.other_path, UNLINK_DIRECTORY_FLAG_RMDIR,
			     &error) < 0) {
		test_hook_child_send(to_parent_fd, TEST_HOOK_ERROR);
		test_hook_child_wait(from_parent_fd);
	}
	switch (test_hook.mode) {
	case TEST_HOOK_MODE_REMOVE_MAILBOX:
		test_hook_child_send(to_parent_fd, TEST_HOOK_REMOVED);
		/* this waits for the lock that the parent holds */
		mailbox_list_index_refresh_later(test_hook.other_list);
		test_hook_child_send(to_parent_fd, TEST_HOOK_FLAGGED);
		break;
	case TEST_HOOK_MODE_LOCK_TIMEOUT:
		/* this waits for the lock that the parent holds until it
		   gives up and logs an error */
		mailbox_list_index_refresh_later(test_hook.other_list);
		ilist = INDEX_LIST_CONTEXT_REQUIRE(test_hook.other_list);
		log_path = t_strdup_printf("%s.log", ilist->path);
		/* the index and its log are still there */
		c = stat(log_path, &st) == 0 ? TEST_HOOK_FLAG_FAILED :
			TEST_HOOK_INDEX_LOST;
		test_hook_child_send(to_parent_fd, c);
		/* The refresh timeout reads the mailboxes, which needs the
		   lock that the parent still holds. It must fail and be
		   started again. */
		to = timeout_add(2000, test_hook_stop_ioloop, current_ioloop);
		io_loop_run(current_ioloop);
		timeout_remove(&to);
		c = ilist->refresh_flag_unwritten && ilist->to_refresh != NULL ?
			TEST_HOOK_WILL_RETRY : TEST_HOOK_WONT_RETRY;
		test_hook_child_send(to_parent_fd, c);
		/* The parent has released the lock: this process reads the
		   mailboxes now, because it couldn't flag the change. */
		if (test_hook_receive(from_parent_fd) == TEST_HOOK_GO) {
			test_allow_list_index_refresh();
			names = test_list_names(test_hook.other_list);
			c = names != NULL && strcmp(names, "") == 0 ?
				TEST_HOOK_LISTED : TEST_HOOK_LIST_WRONG;
			test_hook_child_send(to_parent_fd, c);
		}
		break;
	}
	test_hook_child_wait(from_parent_fd);
}

/* The child process is made with fork(): it has to wait for the log lock that
   this process holds while it reads the mailboxes, which a second user object
   in this process wouldn't do. It is made after this process has seen the
   mailbox that the child removes, but before this process writes the index. */
static void test_hook_mailbox_allocated(struct mailbox *box)
{
	int to_parent[2], to_child[2];
	char c;

	if (box->list != test_hook.list || test_hook.child_pid != 0 ||
	    (box->flags & MAILBOX_FLAG_NO_AUTOCREATE) == 0 ||
	    strcmp(box->vname, "bar") != 0)
		return;

	if (pipe(to_parent) < 0 || pipe(to_child) < 0)
		i_fatal("pipe() failed: %m");
	test_hook.child_pid = fork();
	if (test_hook.child_pid == (pid_t)-1)
		i_fatal("fork() failed: %m");
	if (test_hook.child_pid == 0) {
		i_close_fd(&to_parent[0]);
		i_close_fd(&to_child[1]);
		test_hook_child(to_parent[1], to_child[0]);
	}
	i_close_fd(&to_parent[1]);
	i_close_fd(&to_child[0]);
	test_hook.from_child_fd = to_parent[0];
	test_hook.to_child_fd = to_child[1];

	switch (test_hook.mode) {
	case TEST_HOOK_MODE_REMOVE_MAILBOX:
		/* The child has removed the mailbox and goes on to wait for
		   the lock that this process holds. This process goes on only
		   when it does. */
		c = test_hook_receive(test_hook.from_child_fd);
		test_assert(c == TEST_HOOK_REMOVED);
		test_assert(test_process_waits_for_lock(test_hook.child_pid) >= 0);
		break;
	case TEST_HOOK_MODE_LOCK_TIMEOUT:
		/* The child has removed the mailbox, failed to flag the change
		   and failed to read the mailboxes. This process held the lock
		   for all of that. */
		c = test_hook_receive(test_hook.from_child_fd);
		test_assert(c == TEST_HOOK_FLAG_FAILED);
		if (c == TEST_HOOK_FLAG_FAILED) {
			c = test_hook_receive(test_hook.from_child_fd);
			test_assert(c == TEST_HOOK_WILL_RETRY);
		}
		break;
	}
}

static void test_mailbox_list_index_hook(enum test_hook_mode mode)
{
	static const struct mail_storage_hooks hooks = {
		.mailbox_allocated = test_hook_mailbox_allocated,
	};
	static const char *const other_extra[] = {
		"mail_uid=", "mail_gid=", "mail_max_lock_timeout=1s", NULL
	};
	struct test_mail_storage_ctx *storage_ctx;
	struct mail_user *other_user, *third_user = NULL;
	struct mailbox *box;
	const char *path;
	char c;
	int status;

	storage_ctx = test_user_init(&hooks, test_extra);
	test_hook.mode = mode;
	test_hook.list = storage_ctx->user->namespaces->list;
	other_user = test_other_process(storage_ctx, mode ==
		TEST_HOOK_MODE_LOCK_TIMEOUT ? other_extra : test_extra);
	test_hook.other_list = other_user->namespaces->list;
	test_hook.child_pid = 0;
	test_hook.from_child_fd = test_hook.to_child_fd = -1;
	box = mailbox_alloc(test_hook.list, "bar", 0);
	test_assert(mailbox_get_path_to(box, MAILBOX_LIST_PATH_TYPE_MAILBOX,
					&path) > 0);
	test_hook.other_path = t_strdup(path);
	mailbox_free(&box);
	switch (mode) {
	case TEST_HOOK_MODE_REMOVE_MAILBOX:
		/* The other process flags a refresh that this process hasn't
		   done yet, and it sees the flag as set. */
		test_create_box(test_hook.other_list, "foo");
		test_allow_list_index_refresh();
		test_assert_strcmp(test_list_mailboxes(test_hook.list), "foo");
		test_rename_box(test_hook.other_list, "foo", "bar");
		break;
	case TEST_HOOK_MODE_LOCK_TIMEOUT:
		/* The other process has read the index when the flag wasn't
		   set. Then a third one flags a refresh, which this process
		   does while the other process thinks that it isn't flagged. */
		third_user = test_other_process(storage_ctx, test_extra);
		test_create_box(third_user->namespaces->list, "foo");
		test_allow_list_index_refresh();
		test_assert_strcmp(test_list_mailboxes(test_hook.list), "foo");
		test_assert_strcmp(test_list_mailboxes(test_hook.other_list),
				   "foo");
		test_rename_box(third_user->namespaces->list, "foo", "bar");
		break;
	}

	/* This process refreshes the index and sees the mailbox that was
	   renamed. */
	test_allow_list_index_refresh();
	test_assert_strcmp(test_list_mailboxes(test_hook.list), "bar");
	test_assert(test_hook.child_pid > 0);
	if (test_hook.child_pid > 0) {
		switch (mode) {
		case TEST_HOOK_MODE_REMOVE_MAILBOX:
			/* the child has flagged the refresh */
			c = test_hook_receive(test_hook.from_child_fd);
			test_assert(c == TEST_HOOK_FLAGGED);
			break;
		case TEST_HOOK_MODE_LOCK_TIMEOUT:
			/* the child may read the mailboxes now */
			test_hook_parent_send(TEST_HOOK_GO);
			c = test_hook_receive(test_hook.from_child_fd);
			test_assert(c == TEST_HOOK_LISTED);
			break;
		}
		/* Kill the child before closing the pipe, because it would
		   exit on its own then, and valgrind would report the objects
		   that it never frees. */
		kill(test_hook.child_pid, SIGKILL);
		test_assert(waitpid(test_hook.child_pid, &status, 0) ==
			    test_hook.child_pid);
		i_close_fd(&test_hook.from_child_fd);
		i_close_fd(&test_hook.to_child_fd);
	}

	/* The removal was after this process read the mailbox list, so the
	   index has the mailbox, but it can't be left like that. */
	test_allow_list_index_refresh();
	test_assert_strcmp(test_list_mailboxes(test_hook.list), "");

	if (third_user != NULL)
		mail_user_deinit(&third_user);
	mail_user_deinit(&other_user);
	test_user_deinit(&storage_ctx, &hooks);
}

static void test_mailbox_list_index_remove_during_refresh(void)
{
	test_begin("mailbox list index: mailbox removed by another process during a refresh");
	test_mailbox_list_index_hook(TEST_HOOK_MODE_REMOVE_MAILBOX);
	test_end();
}

static void test_mailbox_list_index_flag_lock_timeout(void)
{
	test_begin("mailbox list index: refresh flag can't be written in time");
	test_mailbox_list_index_hook(TEST_HOOK_MODE_LOCK_TIMEOUT);
	test_end();
}

int main(int argc, char **argv)
{
	void (*const tests[])(void) = {
		test_mailbox_list_index_unusable_directory,
		test_mailbox_list_index_create_after_rename,
		test_mailbox_list_index_unread_changes,
		test_mailbox_list_index_refresh_flag_writes,
		test_mailbox_list_index_remove_during_refresh,
		test_mailbox_list_index_flag_lock_timeout,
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
