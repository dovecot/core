/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "process-parent.h"
#include "test-common.h"
#include "test-subprocess.h"

#include <unistd.h>
#include <signal.h>
#ifdef __linux__
#  include <sys/prctl.h>
#endif

#ifdef PROCESS_PARENT_PID_SUPPORTED

static int test_process_parent_child(void *context ATTR_UNUSED)
{
	/* The SIGUSR1 handler is set up by now */
	test_subprocess_notify_signal_send_parent(SIGHUP);
	test_subprocess_notify_signal_wait(SIGUSR1,
					   TEST_SIGNALS_DEFAULT_TIMEOUT_MS);
	return 0;
}

static void test_process_parent_pid_get(void)
{
	pid_t ppid;
	const char *error;

	test_begin("process_parent_pid_get()");

	/* This process */
	test_assert(process_parent_pid_get(getpid(), &ppid, &error) == 1);
	test_assert(ppid == getppid());

#ifdef __linux__
	/* The process name can contain spaces and ')'. */
	if (prctl(PR_SET_NAME, "a) R 1 (b", 0, 0, 0) == 0) {
		ppid = 0;
		test_assert(process_parent_pid_get(getpid(), &ppid, &error) == 1);
		test_assert(ppid == getppid());
	}
#endif

	/* A child process */
	test_subprocess_notify_signal_reset(SIGHUP);
	pid_t child_pid = test_subprocess_fork(test_process_parent_child,
					       NULL, FALSE);
	test_subprocess_notify_signal_wait(SIGHUP,
					   TEST_SIGNALS_DEFAULT_TIMEOUT_MS);
	ppid = 0;
	test_assert(process_parent_pid_get(child_pid, &ppid, &error) == 1);
	test_assert(ppid == getpid());

	/* The child has been reaped, so its PID doesn't exist anymore. */
	test_subprocess_notify_signal_send(SIGUSR1, child_pid);
	test_subprocess_wait_all(TEST_SIGNALS_DEFAULT_TIMEOUT_MS / 1000);
	test_assert(process_parent_pid_get(child_pid, &ppid, &error) == 0);
	test_end();
}

#else

static void test_process_parent_pid_get(void)
{
	pid_t ppid;
	const char *error;

	/* Nothing can be looked up, but it must fail instead of succeeding. */
	test_begin("process_parent_pid_get() on an unsupported OS");
	test_assert(process_parent_pid_get(getpid(), &ppid, &error) == -1);
	test_end();
}

#endif

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_process_parent_pid_get,
		NULL
	};
	test_subprocesses_init();
	return test_run(test_functions);
}
