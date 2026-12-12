/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "buffer.h"
#include "str.h"
#include "istream.h"
#include "strnum.h"
#include "read-full.h"
#include "process-parent.h"

#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#if defined(PROCESS_PARENT_PID_SUPPORTED) && !defined(__linux__)
#  if defined(__sun)
#    include <procfs.h>
#  else
#    include <sys/param.h>
#    include <sys/sysctl.h>
#    if defined(__FreeBSD__)
#      include <sys/user.h>
#    elif defined(__DragonFly__)
#      include <sys/kinfo.h>
#    endif
#  endif
#endif

#if !defined(PROCESS_PARENT_PID_SUPPORTED)

int process_parent_pid_get(pid_t pid ATTR_UNUSED, pid_t *ppid_r ATTR_UNUSED,
			   const char **error_r)
{
	*error_r = "Getting the parent PID isn't supported on this OS";
	return -1;
}

#elif defined(__linux__)

#define PROC_STAT_MAX_SIZE 4096

static int
process_parent_pid_parse(const char *path, const char *stat_line,
			 pid_t *ppid_r, const char **error_r)
{
	/* "<pid> (<comm>) <state> <ppid> ...". comm can contain spaces and
	   ')', so the fields are counted after the last ')'. */
	const char *p = strrchr(stat_line, ')');
	if (p == NULL) {
		*error_r = t_strdup_printf("%s: Missing ')'", path);
		return -1;
	}
	const char *const *fields = t_strsplit_spaces(p + 1, " ");
	if (str_array_length(fields) < 2 ||
	    str_to_pid(fields[1], ppid_r) < 0) {
		*error_r = t_strdup_printf("%s: Invalid parent PID", path);
		return -1;
	}
	return 1;
}

int process_parent_pid_get(pid_t pid, pid_t *ppid_r, const char **error_r)
{
	const char *path = t_strdup_printf("/proc/%ld/stat", (long)pid);
	const char *error;
	int fd, stream_errno;

	fd = open(path, O_RDONLY);
	if (fd == -1) {
		if (errno == ENOENT && kill(pid, 0) < 0 && errno == ESRCH)
			return 0;
		*error_r = t_strdup_printf("open(%s) failed: %m", path);
		return -1;
	}
	struct istream *input =
		i_stream_create_fd_autoclose(&fd, PROC_STAT_MAX_SIZE);
	i_stream_set_name(input, path);
	string_t *buf = t_str_new(512);
	enum buffer_append_result res =
		buffer_append_full_istream(buf, input, PROC_STAT_MAX_SIZE,
					   &error);
	stream_errno = input->stream_errno;
	i_stream_unref(&input);

	if (res == BUFFER_APPEND_READ_ERROR) {
		/* The process exited after the file was opened. */
		if (stream_errno == ESRCH)
			return 0;
		*error_r = t_strdup_printf("read(%s) failed: %s", path, error);
		return -1;
	}
	if (res != BUFFER_APPEND_OK) {
		*error_r = t_strdup_printf("%s is larger than expected", path);
		return -1;
	}
	return process_parent_pid_parse(path, str_c(buf), ppid_r, error_r);
}

#elif defined(__sun)

int process_parent_pid_get(pid_t pid, pid_t *ppid_r, const char **error_r)
{
	const char *path = t_strdup_printf("/proc/%ld/psinfo", (long)pid);
	psinfo_t psinfo;
	int fd, ret, read_errno;

	fd = open(path, O_RDONLY);
	if (fd == -1) {
		if (errno == ENOENT)
			return 0;
		*error_r = t_strdup_printf("open(%s) failed: %m", path);
		return -1;
	}
	ret = read_full(fd, &psinfo, sizeof(psinfo));
	read_errno = errno;
	i_close_fd(&fd);

	if (ret < 0) {
		/* The process exited after the file was opened. */
		if (read_errno == ENOENT)
			return 0;
		*error_r = t_strdup_printf("read(%s) failed: %s",
					   path, strerror(read_errno));
		return -1;
	}
	if (ret == 0) {
		*error_r = t_strdup_printf("read(%s) returned too little data",
					   path);
		return -1;
	}
	*ppid_r = psinfo.pr_ppid;
	return 1;
}

#else

int process_parent_pid_get(pid_t pid, pid_t *ppid_r, const char **error_r)
{
#if defined(__NetBSD__)
	struct kinfo_proc2 kp;
	int mib[] = { CTL_KERN, KERN_PROC2, KERN_PROC_PID, pid,
		      sizeof(kp), 1 };
#elif defined(__OpenBSD__)
	struct kinfo_proc kp;
	int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid,
		      sizeof(kp), 1 };
#else
	struct kinfo_proc kp;
	int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
#endif
	size_t len = sizeof(kp);

	i_zero(&kp);
	if (sysctl(mib, N_ELEMENTS(mib), &kp, &len, NULL, 0) < 0) {
		/* FreeBSD fails with ESRCH for a nonexistent process. */
		if (errno == ESRCH)
			return 0;
		*error_r = t_strdup_printf("sysctl(KERN_PROC_PID) failed: %m");
		return -1;
	}
	/* A nonexistent process returns no data. */
	if (len == 0)
		return 0;
	if (len < sizeof(kp)) {
		*error_r = t_strdup_printf(
			"sysctl(KERN_PROC_PID) returned %zu bytes, expected %zu",
			len, sizeof(kp));
		return -1;
	}
#if defined(__FreeBSD__)
	*ppid_r = kp.ki_ppid;
#elif defined(__DragonFly__)
	*ppid_r = kp.kp_ppid;
#elif defined(__APPLE__)
	*ppid_r = kp.kp_eproc.e_ppid;
#else
	*ppid_r = kp.p_ppid;
#endif
	return 1;
}

#endif
