#ifndef TEST_SUBPROCESS_H
#define TEST_SUBPROCESS_H

#define TEST_SIGNALS_DEFAULT_TIMEOUT_MS 10000

/* Fork a sub-process for this test. The func is the main function for the
   forked sub-process. The provided context is passed to the provided function.
   When continue_test=FALSE, the sub-process exits with func's return value,
   or 1 if func returned 0 and a test_assert() failed in the sub-process. The
   func must not call test_begin()/test_end(): test_end() leaves the state
   failed, so the sub-process would exit 1. When continue_test=TRUE, the test
   continues and its result is used to set the exit code when the process ends
   gracefully. */
pid_t ATTR_NOWARN_UNUSED_RESULT
test_subprocess_fork(int (*func)(void *), void *context,
		     bool continue_test);
#define test_subprocess_fork(func, context, continue_test) \
	test_subprocess_fork( \
		(int(*)(void*))func, \
		(TRUE ? context : \
		 CALLBACK_TYPECHECK(func, int(*)(typeof(context)))), \
		continue_test)

/* Wait for all sub-processes to terminate voluntarily within the provided
   timeout. */
void test_subprocess_wait_all(unsigned int timeout_secs);
/* Kill all sub-processes initially with SIGTERM and subsequently with SIGKILL
   when any sub-processes are not terminated gracefully within the provided
   timeout. */
void test_subprocess_kill_all(unsigned int timeout_secs);

bool test_subprocess_is_child(void);

/* Sleep in a sub-process for the given number of seconds. Returns FALSE if
   SIGINT, SIGQUIT or SIGTERM was received, also when that happened before this
   call, otherwise TRUE. Other signals don't end the sleep. Use this instead of
   i_sleep_intr_secs() for a sleep that is longer than the
   test_subprocess_kill_all() timeout: a signal that arrives before
   i_sleep_intr_secs() doesn't interrupt it, so the sub-process would have to be
   killed forcibly. */
bool ATTR_NOWARN_UNUSED_RESULT
test_subprocess_sleep_intr_secs(unsigned int secs);

/* Send a notification signal to the given PID. Sub-processes ignore SIGHUP, so
   it can't be sent to them (panics). SIGHUP only notifies the parent process,
   SIGUSR1 works in both directions. */
void test_subprocess_notify_signal_send(int signo, pid_t pid);
/* Send a notification signal (SIGHUP or SIGUSR1) to the parent process. */
void test_subprocess_notify_signal_send_parent(int signo);
/* Send a notification signal to all the subprocesses. Use SIGUSR1, not
   SIGHUP. */
void test_subprocess_notify_signal_all(int signo);
/* Reset any previously sent notification signals. */
void test_subprocess_notify_signal_reset(int signo);
/* Wait until a notification signal is sent, or return immediately if it was
   already sent. test_subprocess_notify_signal_reset() should be called before
   this to make sure it's not returning due to a previously sent signal.
   A sub-process can't wait for SIGHUP (panics), use SIGUSR1.
   If the timeout is reached, i_fatal() is called. */
void test_subprocess_notify_signal_wait(int signo, unsigned int timeout_msecs);

void test_subprocesses_init(void);

#endif
