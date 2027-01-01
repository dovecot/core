/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "utc-offset.h"
#include "utc-mktime.h"
#include "time-util.h"
#include "imap-date.h"

#include <ctype.h>

static const char *month_names[] = {
	"Jan", "Feb", "Mar", "Apr", "May", "Jun",
	"Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
};

static int parse_timezone(const char *str)
{
	int offset;

	/* +|-zone */
	if ((*str != '+' && *str != '-') ||
	    !i_isdigit(str[1]) || !i_isdigit(str[2]) ||
	    !i_isdigit(str[3]) || !i_isdigit(str[4]))
		return 0;

	offset = (str[1]-'0') * 10*60 + (str[2]-'0') * 60 +
		(str[3]-'0') * 10 + (str[4]-'0');
	return *str == '+' ? offset : -offset;
}

static const char *imap_parse_date_internal(const char *str, struct tm *tm)
{
	int i;

	if (str == NULL || *str == '\0')
		return NULL;

	i_zero(tm);

	/* "dd-mon-yyyy [hh:mi:ss +|-zone]"
	   dd is 1-2 digits and may be prefixed with space or zero. */

	if (str[0] == ' ') {
		/* " d-..." */
		str++;
	}

	if (!(i_isdigit(str[0]) && (str[1] == '-' ||
				    (i_isdigit(str[1]) && str[2] == '-'))))
	      return NULL;

	tm->tm_mday = (str[0]-'0');
	if (str[1] == '-')
		str += 2;
	else {
		tm->tm_mday = (tm->tm_mday * 10) + (str[1]-'0');
		str += 3;
	}

	/* month name */
	for (i = 0; i < 12; i++) {
		if (strncasecmp(month_names[i], str, 3) == 0) {
			tm->tm_mon = i;
			break;
		}
	}
	if (i == 12 || str[3] != '-')
		return NULL;
	str += 4;

	/* yyyy */
	if (!i_isdigit(str[0]) || !i_isdigit(str[1]) ||
	    !i_isdigit(str[2]) || !i_isdigit(str[3]))
		return NULL;

	tm->tm_year = (str[0]-'0') * 1000 + (str[1]-'0') * 100 +
		(str[2]-'0') * 10 + (str[3]-'0') - 1900;

	str += 4;
	return str;
}

#define IMAP_DATE_MIN_YEAR 0
#define IMAP_DATE_MAX_YEAR 9999
#define IMAP_MAX_TIMEZONE_OFFSET (99*60 + 59)

static bool tm_is_valid_calendar(const struct tm *tm)
{
	static const int days_in_month[12] = {
		31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
	};
	int year, max_mday;

	if (tm->tm_mon < 0 || tm->tm_mon > 11)
		return FALSE;
	if (tm->tm_hour < 0 || tm->tm_hour > 23 ||
	    tm->tm_min < 0 || tm->tm_min > 59 ||
	    tm->tm_sec < 0 || tm->tm_sec > 60)
		return FALSE;

	if (tm->tm_year < IMAP_DATE_MIN_YEAR - 1900 ||
	    tm->tm_year > IMAP_DATE_MAX_YEAR - 1900)
		return FALSE;
	year = tm->tm_year + 1900;
	max_mday = days_in_month[tm->tm_mon];
	if (tm->tm_mon == 1 &&
	    (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)))
		max_mday = 29;
	return tm->tm_mday >= 1 && tm->tm_mday <= max_mday;
}

static bool tm_is_too_large(const struct tm *tm, time_t *max_time_r)
{
	struct tm max_tm;
	time_t max_time = time_max_safe_value();

	if (gmtime_r(&max_time, &max_tm) == NULL)
		return FALSE;
	*max_time_r = max_time;

	if (tm->tm_year != max_tm.tm_year)
		return tm->tm_year > max_tm.tm_year;
	if (tm->tm_mon != max_tm.tm_mon)
		return tm->tm_mon > max_tm.tm_mon;
	if (tm->tm_mday != max_tm.tm_mday)
		return tm->tm_mday > max_tm.tm_mday;
	if (tm->tm_hour != max_tm.tm_hour)
		return tm->tm_hour > max_tm.tm_hour;
	if (tm->tm_min != max_tm.tm_min)
		return tm->tm_min > max_tm.tm_min;
	if (tm->tm_sec != max_tm.tm_sec)
		return tm->tm_sec > max_tm.tm_sec;
	return FALSE;
}

static int imap_mktime(struct tm *tm, time_t *time_r)
{
	if (!tm_is_valid_calendar(tm))
		return -1;

	/* 1969-12-31 23:59:59 UTC legitimately converts to (time_t)-1, which
	   collides with utc_mktime()'s error sentinel. */
	if (tm->tm_year == 69 && tm->tm_mon == 11 && tm->tm_mday == 31 &&
	    tm->tm_hour == 23 && tm->tm_min == 59 &&
	    (tm->tm_sec == 59 || tm->tm_sec == 60)) {
		*time_r = (time_t)-1;
		return 1;
	}

	*time_r = utc_mktime(tm);
	if (*time_r != (time_t)-1)
		return 1;

	/* The date is a valid calendar date, but outside the representable
	   range for time_t. With 64-bit time_t the full 0000..9999 year range
	   is valid. */
	if (tm->tm_year < 70) {
		/* too old */
		*time_r = INT_MIN;
		return 0;
	} else if (tm_is_too_large(tm, time_r)) {
		/* too high. return the highest allowed value.
		   we shouldn't get here with 64bit time_t,
		   but handle that anyway. */
		return 0;
	} else {
		return -1;
	}
}

bool imap_parse_date(const char *str, time_t *timestamp_r)
{
	struct tm tm;

	str = imap_parse_date_internal(str, &tm);
	if (str == NULL || str[0] != '\0')
		return FALSE;

	tm.tm_isdst = -1;
	if (imap_mktime(&tm, timestamp_r) < 0)
		return FALSE;
	return TRUE;
}

bool imap_parse_datetime(const char *str, time_t *timestamp_r,
			 int *timezone_offset_r)
{
	struct tm tm;
	int ret;

	str = imap_parse_date_internal(str, &tm);
	if (str == NULL)
		return FALSE;

	if (str[0] != ' ')
		return FALSE;
	str++;

	/* hh: */
	if (!i_isdigit(str[0]) || !i_isdigit(str[1]) || str[2] != ':')
		return FALSE;
	tm.tm_hour = (str[0]-'0') * 10 + (str[1]-'0');
	str += 3;

	/* mm: */
	if (!i_isdigit(str[0]) || !i_isdigit(str[1]) || str[2] != ':')
		return FALSE;
	tm.tm_min = (str[0]-'0') * 10 + (str[1]-'0');
	str += 3;

	/* ss */
	if (!i_isdigit(str[0]) || !i_isdigit(str[1]) || str[2] != ' ')
		return FALSE;
	tm.tm_sec = (str[0]-'0') * 10 + (str[1]-'0');
	str += 3;

	/* timezone */
	*timezone_offset_r = parse_timezone(str);

	tm.tm_isdst = -1;
	if ((ret = imap_mktime(&tm, timestamp_r)) > 0) {
		if (time_sub_secs(*timestamp_r, (int64_t)*timezone_offset_r * 60,
				   timestamp_r) < 0)
			return FALSE;
	}
	return ret >= 0;
}

static void imap_saturate_tm(struct tm *tm_r, bool overflow_high)
{
	i_zero(tm_r);
	if (overflow_high) {
		tm_r->tm_year = IMAP_DATE_MAX_YEAR - 1900;
		tm_r->tm_mon = 11;
		tm_r->tm_mday = 31;
		tm_r->tm_hour = 23;
		tm_r->tm_min = 59;
		tm_r->tm_sec = 59;
	} else {
		tm_r->tm_year = IMAP_DATE_MIN_YEAR - 1900;
		tm_r->tm_mon = 0;
		tm_r->tm_mday = 1;
	}
}

static bool imap_tm_in_range(const struct tm *tm)
{
	return tm->tm_year >= IMAP_DATE_MIN_YEAR - 1900 &&
	       tm->tm_year <= IMAP_DATE_MAX_YEAR - 1900 &&
	       tm->tm_mon >= 0 && tm->tm_mon < 12 &&
	       tm->tm_mday >= 1 && tm->tm_mday <= 31 &&
	       tm->tm_hour >= 0 && tm->tm_hour <= 23 &&
	       tm->tm_min >= 0 && tm->tm_min <= 59 &&
	       tm->tm_sec >= 0 && tm->tm_sec <= 60;
}

static void imap_to_date_tm(char buf[11], const struct tm *tm)
{
	int year;

	i_assert(imap_tm_in_range(tm));

	/* dd-mon- */
	buf[0] = (tm->tm_mday / 10) + '0';
	buf[1] = (tm->tm_mday % 10) + '0';
	buf[2] = '-';
	memcpy(buf+3, month_names[tm->tm_mon], 3);
	buf[6] = '-';

	/* yyyy */
	year = tm->tm_year + 1900;
	buf[7] = (year / 1000) + '0';
	buf[8] = ((year / 100) % 10) + '0';
	buf[9] = ((year / 10) % 10) + '0';
	buf[10] = (year % 10) + '0';
}

static const char *
imap_to_datetime_tm(const struct tm *tm, int timezone_offset)
{
	unsigned int tz_abs;
	char *buf;

	/* @UNSAFE: but faster than t_strdup_printf() call.. */
	buf = t_malloc0(27);
	imap_to_date_tm(buf, tm);
	buf[11] = ' ';

	/* hh:mi:ss */
	buf[12] = (tm->tm_hour / 10) + '0';
	buf[13] = (tm->tm_hour % 10) + '0';
	buf[14] = ':';
	buf[15] = (tm->tm_min / 10) + '0';
	buf[16] = (tm->tm_min % 10) + '0';
	buf[17] = ':';
	buf[18] = (tm->tm_sec / 10) + '0';
	buf[19] = (tm->tm_sec % 10) + '0';
	buf[20] = ' ';

	/* timezone */
	if (timezone_offset >= 0) {
		buf[21] = '+';
		tz_abs = (unsigned int)timezone_offset;
	} else {
		buf[21] = '-';
		tz_abs = 0U - (unsigned int)timezone_offset;
	}
	if (tz_abs > IMAP_MAX_TIMEZONE_OFFSET)
		tz_abs = IMAP_MAX_TIMEZONE_OFFSET;
	buf[22] = (tz_abs / 600) + '0';
	buf[23] = ((tz_abs / 60) % 10) + '0';
	buf[24] = ((tz_abs % 60) / 10) + '0';
	buf[25] = (tz_abs % 10) + '0';
	buf[26] = '\0';

	return buf;
}

static void imap_localtime(time_t timestamp, struct tm *tm_r,
			   int *timezone_offset_r)
{
	if (localtime_r(&timestamp, tm_r) == NULL || !imap_tm_in_range(tm_r)) {
		imap_saturate_tm(tm_r, timestamp >= 0);
		if (timezone_offset_r != NULL)
			*timezone_offset_r = 0;
	} else if (timezone_offset_r != NULL) {
		*timezone_offset_r = utc_offset(tm_r, timestamp);
	}
}

const char *imap_to_datetime(time_t timestamp)
{
	struct tm tm;
	int timezone_offset;

	imap_localtime(timestamp, &tm, &timezone_offset);
	return imap_to_datetime_tm(&tm, timezone_offset);
}

const char *imap_to_datetime_tz(time_t timestamp, int timezone_offset)
{
	struct tm tm;
	time_t adjusted;

	if (timezone_offset > IMAP_MAX_TIMEZONE_OFFSET)
		timezone_offset = IMAP_MAX_TIMEZONE_OFFSET;
	else if (timezone_offset < -IMAP_MAX_TIMEZONE_OFFSET)
		timezone_offset = -IMAP_MAX_TIMEZONE_OFFSET;

	if (time_add_secs(timestamp, (int64_t)timezone_offset * 60,
			  &adjusted) < 0) {
		/* doesn't fit in time_t; saturate since this function has
		   no error-return path */
		time_t max_safe = time_max_safe_value();
		bool overflow_high;

		if (timestamp > max_safe)
			overflow_high = TRUE;
		else if (timestamp < -max_safe)
			overflow_high = FALSE;
		else
			overflow_high = (timezone_offset >= 0);
		imap_saturate_tm(&tm, overflow_high);
	} else if (gmtime_r(&adjusted, &tm) == NULL || !imap_tm_in_range(&tm)) {
		imap_saturate_tm(&tm, adjusted >= 0);
	}

	return imap_to_datetime_tm(&tm, timezone_offset);
}

bool imap_to_date(time_t timestamp, const char **str_r)
{
	struct tm tm;
	char *buf;

	imap_localtime(timestamp, &tm, NULL);

	buf = t_malloc0(12);
	imap_to_date_tm(buf, &tm);
	*str_r = buf;
	return tm.tm_hour == 0 && tm.tm_min == 0 && tm.tm_sec == 0;
}
