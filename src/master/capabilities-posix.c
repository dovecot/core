/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "common.h"
#include "capabilities.h"

#ifdef HAVE_LIBCAP

#include <sys/capability.h>

void drop_capabilities(void)
{
	/* the capabilities that we *need* in order to operate */
	static cap_value_t suidcaps[] = {
		CAP_CHOWN,
		CAP_KILL,
		CAP_SYS_CHROOT,
		CAP_SETUID,
		CAP_SETGID,
		CAP_NET_BIND_SERVICE,
		/* we may want to open any config/log files */
		CAP_DAC_OVERRIDE
	};
	cap_value_t keep[N_ELEMENTS(suidcaps)];
	cap_flag_value_t permitted;
	unsigned int i, count = 0;
	cap_t caps;

	/* We can only keep the capabilities that we already have. Asking for
	   any others makes cap_set_proc() fail without dropping anything. */
	caps = cap_get_proc();
	if (caps == NULL)
		i_fatal("cap_get_proc() failed: %m");
	for (i = 0; i < N_ELEMENTS(suidcaps); i++) {
		if (cap_get_flag(caps, suidcaps[i], CAP_PERMITTED,
				 &permitted) < 0)
			i_fatal("cap_get_flag() failed: %m");
		if (permitted == CAP_SET)
			keep[count++] = suidcaps[i];
	}

	if (cap_clear(caps) < 0)
		i_fatal("cap_clear() failed: %m");
	if (count > 0 &&
	    (cap_set_flag(caps, CAP_PERMITTED, count, keep, CAP_SET) < 0 ||
	     cap_set_flag(caps, CAP_EFFECTIVE, count, keep, CAP_SET) < 0 ||
	     cap_set_flag(caps, CAP_INHERITABLE, count, keep, CAP_SET) < 0))
		i_fatal("cap_set_flag() failed: %m");
	if (cap_set_proc(caps) < 0)
		i_fatal("cap_set_proc() failed: %m");
	cap_free(caps);
}

#endif
