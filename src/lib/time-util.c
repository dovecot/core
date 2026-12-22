/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "time-util.h"

#include <time.h>

#define STRFTIME_MAX_BUFSIZE (1024*64 + 1)

void i_gettimeofday(struct timeval *tv_r)
{
	if (gettimeofday(tv_r, NULL) < 0)
		i_fatal("gettimeofday() failed: %m");
}

uint64_t i_nanoseconds(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) < 0)
		i_fatal("clock_gettime() failed: %m");
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

int timeval_cmp(const struct timeval *tv1, const struct timeval *tv2)
{
	if (tv1->tv_sec < tv2->tv_sec)
		return -1;
	if (tv1->tv_sec > tv2->tv_sec)
		return 1;
	if (tv1->tv_usec < tv2->tv_usec)
		return -1;
	if (tv1->tv_usec > tv2->tv_usec)
		return 1;
	return 0;
}

int timeval_cmp_margin(const struct timeval *tv1, const struct timeval *tv2,
	unsigned int usec_margin)
{
	long long secs_diff, usecs_diff;
	int sec_margin, ret;

	if (tv1->tv_sec < tv2->tv_sec) {
		sec_margin = ((int)usec_margin / 1000000) + 1;
		secs_diff = (long long)tv2->tv_sec - (long long)tv1->tv_sec;
		if (secs_diff > sec_margin)
			return -1;
		usecs_diff = secs_diff * 1000000LL +
			(tv2->tv_usec - tv1->tv_usec);
		ret = -1;
	} else if (tv1->tv_sec > tv2->tv_sec) {
		sec_margin = ((int)usec_margin / 1000000) + 1;
		secs_diff = (long long)tv1->tv_sec - (long long)tv2->tv_sec;
		if (secs_diff > sec_margin)
			return 1;
		usecs_diff = secs_diff * 1000000LL +
			(tv1->tv_usec - tv2->tv_usec);
		ret = 1;
	} else if (tv1->tv_usec < tv2->tv_usec) {
		usecs_diff = tv2->tv_usec - tv1->tv_usec;
		ret = -1;
	} else {
		usecs_diff = tv1->tv_usec - tv2->tv_usec;
		ret = 1;
	}
	i_assert(usecs_diff >= 0);
	return (unsigned long long)usecs_diff > usec_margin ? ret : 0;
}

long long timeval_diff_usecs(const struct timeval *tv1,
			     const struct timeval *tv2)
{
	time_t secs;
	suseconds_t usecs;

	secs = tv1->tv_sec - tv2->tv_sec;
	usecs = tv1->tv_usec - tv2->tv_usec;
	if (usecs < 0) {
		secs--;
		usecs += 1000000;
	}
	return ((long long)secs * 1000000LL) + usecs;
}

time_t time_to_local_day_start(time_t t)
{
	const struct tm *day_tm;
	struct tm tm;
	time_t new_start_time;

	day_tm = localtime(&t);
	i_zero(&tm);
	tm.tm_year = day_tm->tm_year;
	tm.tm_mon = day_tm->tm_mon;
	tm.tm_mday = day_tm->tm_mday;
	tm.tm_isdst = -1;
	new_start_time = mktime(&tm);
	i_assert(new_start_time != (time_t)-1);
	return new_start_time;
}

static bool
strftime_real(const char *fmt, const struct tm *tm, const char **result_r)
{
	size_t bufsize = I_MIN(strlen(fmt) + 32, STRFTIME_MAX_BUFSIZE);
	char *buf = t_buffer_get(bufsize);
	size_t ret;

	while ((ret = strftime(buf, bufsize, fmt, tm)) == 0) {
		if (bufsize == STRFTIME_MAX_BUFSIZE)
			return FALSE;
		bufsize = I_MIN(bufsize * 2, STRFTIME_MAX_BUFSIZE);
		buf = t_buffer_get(bufsize);
	}
	t_buffer_alloc(ret + 1);
	*result_r = buf;
	return TRUE;
}

static const char *strftime_or_panic(const char *fmt, const struct tm *tm)
{
	const char *result;

	if (!strftime_real(fmt, tm, &result))
		i_panic("strftime() result is empty or too long");
	return result;
}

bool t_try_strftime(const char *fmt, const struct tm *tm, const char **result_r)
{
	/* strftime() returns 0 for both a too small buffer and an empty
	   result. The result is empty if fmt is empty, but it could be empty
	   also if fmt has only conversions that expand to nothing, e.g. %p in
	   some locales. That likely can't happen currently, because we use
	   the C locale. A leading space makes sure the result is never
	   empty. */
	if (!strftime_real(t_strconcat(" ", fmt, NULL), tm, result_r))
		return FALSE;
	*result_r += 1;
	return TRUE;
}

const char *t_strftime(const char *fmt, const struct tm *tm)
{
	return strftime_or_panic(fmt, tm);
}

const char *t_strflocaltime(const char *fmt, time_t t)
{
	return strftime_or_panic(fmt, localtime(&t));
}

const char *t_strfgmtime(const char *fmt, time_t t)
{
	return strftime_or_panic(fmt, gmtime(&t));
}

int str_to_timeval(const char *str, struct timeval *tv_r)
{
	tv_r->tv_usec = 0;

	const char *p = strchr(str, '.');
	if (p == NULL)
		return str_to_time(str, &tv_r->tv_sec);

	int ret;
	T_BEGIN {
		ret = str_to_time(t_strdup_until(str, p++), &tv_r->tv_sec);
	} T_END;
	if (ret < 0 || p[0] == '\0')
		return -1;

	unsigned int len = strlen(p);
	if (len > 6)
		return -1; /* we don't support sub-microseconds */
	char usecs_str[7] = "000000";
	memcpy(usecs_str, p, len);

	unsigned int usec;
	if (str_to_uint(usecs_str, &usec) < 0)
		return -1;
	tv_r->tv_usec = usec;
	return 0;
}

time_t time_max_safe_value(void)
{
	/* signed time_t is enforced by configure */
#if TIME_T_MAX_BITS >= 63
	return (time_t)INT64_MAX;
#else
	/* compute in uint64_t: with a 32-bit signed time_t
	   TIME_T_MAX_BITS is 31 and (time_t)1 << 31 would overflow */
	return (time_t)(((uint64_t)1 << TIME_T_MAX_BITS) - 1);
#endif
}

int time_add_secs(time_t base, int64_t secs, time_t *result_r)
{
	int64_t max = (int64_t)time_max_safe_value();
	int64_t min = -max;
	int64_t b = (int64_t)base;

	/* Reject an out-of-range base first: once b is known to be within
	   [min, max], "max - b" and "min - b" below can't overflow either,
	   since both min and max are small in magnitude. */
	if (b < min || b > max)
		return -1;
	if (secs > max - b || secs < min - b)
		return -1;
	*result_r = (time_t)(b + secs);
	return 0;
}

int time_sub_secs(time_t base, int64_t secs, time_t *result_r)
{
	int64_t max = (int64_t)time_max_safe_value();
	int64_t min = -max;
	int64_t b = (int64_t)base;

	/* see time_add_secs() for why the base is checked first */
	if (b < min || b > max)
		return -1;
	if (secs < b - max || secs > b - min)
		return -1;
	*result_r = (time_t)(b - secs);
	return 0;
}
