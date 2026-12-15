/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "ioloop.h"
#include "time-util.h"
#include "hostpid.h"
#include "maildir-storage.h"
#include "maildir-filename.h"

const char *maildir_filename_generate(void)
{
	static struct timeval last_tv = { 0, 0 };
	struct timeval tv;

	/* use secs + usecs to guarantee uniqueness within this process. */
	if (timeval_cmp(&ioloop_timeval, &last_tv) > 0)
		tv = ioloop_timeval;
	else {
		tv = last_tv;
		if (++tv.tv_usec == 1000000) {
			tv.tv_sec++;
			tv.tv_usec = 0;
		}
	}
	last_tv = tv;

	return t_strdup_printf("%s.M%sP%s.%s",
			       dec2str(tv.tv_sec), dec2str(tv.tv_usec),
			       my_pid, my_hostname);
}

bool maildir_filename_get_size(const char *fname, char type, uoff_t *size_r)
{
	uoff_t size = 0;

	for (; *fname != '\0'; fname++) {
		i_assert(*fname != '/');
		if (*fname == ',' && fname[1] == type && fname[2] == '=') {
			fname += 3;
			break;
		}
	}

	if (*fname == '\0')
		return FALSE;

	while (*fname >= '0' && *fname <= '9') {
		size = size * 10 + (*fname - '0');
		fname++;
	}

	if (*fname != MAILDIR_INFO_SEP &&
	    *fname != MAILDIR_EXTRA_SEP &&
	    *fname != '\0')
		return FALSE;

	*size_r = size;
	return TRUE;
}

/* a char* hash function from ASU -- from glib */
unsigned int ATTR_NO_SANITIZE_INTEGER
maildir_filename_base_hash(const char *s)
{
	unsigned int g, h = 0;

	while (*s != MAILDIR_INFO_SEP && *s != '\0') {
		i_assert(*s != '/');
		h = (h << 4) + *s;
		if ((g = h & 0xf0000000UL) != 0) {
			h = h ^ (g >> 24);
			h = h ^ g;
		}

		s++;
	}

	return h;
}

int maildir_filename_base_cmp(const char *fname1, const char *fname2)
{
	char c1, c2;

	while (*fname1 == *fname2 && *fname1 != MAILDIR_INFO_SEP &&
	       *fname1 != '\0') {
		i_assert(*fname1 != '/');
		fname1++; fname2++;
	}

	/* The info separator ends the base name just like '\0' does. Treating
	   it as an ordinary character would make "a", "a:2," and "a0" have
	   no consistent order. */
	c1 = *fname1 == MAILDIR_INFO_SEP ? '\0' : *fname1;
	c2 = *fname2 == MAILDIR_INFO_SEP ? '\0' : *fname2;
	return c1 < c2 ? -1 : (c1 > c2 ? 1 : 0);
}

/* Compare two runs of digits numerically without converting them, since file
   names can contain any number of digits. Sets *s1 and *s2 past the digits. */
static int maildir_filename_digits_cmp(const char **s1, const char **s2)
{
	const char *start1 = *s1, *start2 = *s2, *end1, *end2;
	size_t len1, len2;
	int ret;

	end1 = start1;
	while (*end1 >= '0' && *end1 <= '9')
		end1++;
	end2 = start2;
	while (*end2 >= '0' && *end2 <= '9')
		end2++;
	*s1 = end1;
	*s2 = end2;

	/* skip leading zeros */
	while (start1 < end1 && *start1 == '0')
		start1++;
	while (start2 < end2 && *start2 == '0')
		start2++;

	len1 = end1 - start1;
	len2 = end2 - start2;
	if (len1 != len2)
		return len1 < len2 ? -1 : 1;
	ret = memcmp(start1, start2, len1);
	return ret < 0 ? -1 : (ret > 0 ? 1 : 0);
}

/* Return the digits following the first 'M' of the ".<uniqueness>.<host>"
   part, or NULL if there is no 'M'. */
static const char *maildir_fname_get_usecs(const char *fname)
{
	/* Assume we already read the timestamp. Next up is
	   ".<uniqueness>.<host>". Find usecs inside the uniqueness. */
	if (*fname != '.')
		return NULL;

	fname++;
	while (*fname != '\0' && *fname != '.' && *fname != MAILDIR_INFO_SEP) {
		if (*fname++ == 'M')
			return fname;
	}
	return NULL;
}

int maildir_filename_sort_cmp(const char *fname1, const char *fname2)
{
	const char *s1 = fname1, *s2 = fname2, *usecs1, *usecs2;
	int ret;

	/* sort primarily by the timestamp in file name */
	ret = maildir_filename_digits_cmp(&s1, &s2);
	if (ret != 0)
		return ret;

	/* sort secondarily by microseconds. Names without them sort first,
	   because the order isn't transitive if they're compared only when
	   both names have them. */
	usecs1 = maildir_fname_get_usecs(s1);
	usecs2 = maildir_fname_get_usecs(s2);
	if ((usecs1 == NULL) != (usecs2 == NULL))
		return usecs1 == NULL ? -1 : 1;
	if (usecs1 != NULL) {
		ret = maildir_filename_digits_cmp(&usecs1, &usecs2);
		if (ret != 0)
			return ret;
	}

	/* fallback to comparing the base file name. The numbers above can
	   be equal even if the digits aren't, so compare the whole name. */
	return maildir_filename_base_cmp(fname1, fname2);
}
