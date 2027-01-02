/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "capabilities.h"
#include "test-common.h"

#ifdef HAVE_LIBCAP

#include <unistd.h>
#include <sys/wait.h>
#include <sys/capability.h>

static bool have_cap(cap_t caps, cap_value_t cap)
{
	cap_flag_value_t value;

	/* fails for capabilities that libcap or the kernel doesn't know */
	return cap_get_flag(caps, cap, CAP_PERMITTED, &value) == 0 &&
		value == CAP_SET;
}

static int test_drop_capabilities_child(cap_value_t missing)
{
	static const cap_value_t wanted[] = {
		CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_KILL, CAP_NET_BIND_SERVICE,
		CAP_SETGID, CAP_SETUID, CAP_SYS_CHROOT
	};
	cap_t before, after;
	unsigned int i;

	before = cap_get_proc();
	i_assert(before != NULL);
	if (cap_set_flag(before, CAP_PERMITTED, 1, &missing, CAP_CLEAR) < 0 ||
	    cap_set_flag(before, CAP_EFFECTIVE, 1, &missing, CAP_CLEAR) < 0 ||
	    cap_set_flag(before, CAP_INHERITABLE, 1, &missing, CAP_CLEAR) < 0 ||
	    cap_set_proc(before) < 0)
		i_fatal("Couldn't drop the capability: %m");

	drop_capabilities();

	after = cap_get_proc();
	i_assert(after != NULL);
	for (cap_value_t cap = 0; cap <= CAP_LAST_CAP; cap++) {
		bool keep = FALSE;

		for (i = 0; i < N_ELEMENTS(wanted); i++) {
			if (wanted[i] == cap)
				keep = have_cap(before, cap);
		}
		if (have_cap(after, cap) != keep)
			return 1;
	}
	cap_free(before);
	cap_free(after);
	return 0;
}

static void test_drop_capabilities(void)
{
	/* This checks something only when run as root. Other users have nothing
	   to drop, which has to work as well. */
	static const cap_value_t missing[] = { CAP_SYS_ADMIN, CAP_SYS_CHROOT };
	unsigned int i;
	int status;
	pid_t pid;

	test_begin("drop_capabilities()");
	for (i = 0; i < N_ELEMENTS(missing); i++) {
		pid = fork();
		if (pid == -1)
			i_fatal("fork() failed: %m");
		if (pid == 0)
			test_exit(test_drop_capabilities_child(missing[i]));
		if (waitpid(pid, &status, 0) == -1)
			i_fatal("waitpid() failed: %m");
		test_assert_idx(WIFEXITED(status) && WEXITSTATUS(status) == 0,
				i);
	}
	test_end();
}

#endif

int main(void)
{
	static void (*const test_functions[])(void) = {
#ifdef HAVE_LIBCAP
		test_drop_capabilities,
#endif
		NULL
	};
	return test_run(test_functions);
}
