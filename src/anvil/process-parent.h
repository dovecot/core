#ifndef PROCESS_PARENT_H
#define PROCESS_PARENT_H

/* Parent PIDs can be read on these OSes. On others process_parent_pid_get()
   always fails. The procfs.h structures aren't available to 32bit programs
   with large file support on Solaris. */
#if defined(__linux__) || defined(__FreeBSD__) || defined(__DragonFly__) || \
    defined(__APPLE__) || defined(__NetBSD__) || defined(__OpenBSD__) || \
    (defined(__sun) && (defined(_LP64) || _FILE_OFFSET_BITS != 64))
#  define PROCESS_PARENT_PID_SUPPORTED
#endif

/* Get the parent PID of the given process. Returns 1 and sets ppid_r if
   successful, 0 if the process doesn't exist, -1 on error (including OSes
   where this isn't supported) with error_r set. */
int process_parent_pid_get(pid_t pid, pid_t *ppid_r, const char **error_r)
	ATTR_WARN_UNUSED_RESULT;

#endif
