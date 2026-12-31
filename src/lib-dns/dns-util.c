/* Copyright (c) Dovecot authors, see top-level COPYING file */
#include "lib.h"
#include "dns-util.h"

/**
  return first position from b->a of c or a if not found
 */
static inline
const char *strchr_ba(const char *a, const char *b, char c)
{
	for(;b>a && *b != c; b--);
	return b;
}

int dns_ncompare(const char *a, const char *b, size_t n)
{
	if (a == NULL && b == NULL) return 0;
	if (a == NULL && b != NULL) return 1;
	if (a != NULL && b == NULL) return -1;

	for (size_t i = 0; i < n; i++, a++, b++) {
		unsigned char ca = (unsigned char)dns_tolower(*a);
		unsigned char cb = (unsigned char)dns_tolower(*b);

		if (ca != cb || ca == '\0')
			return (int)ca - (int)cb;
	}
	return 0;
}

int dns_compare(const char *a, const char *b)
{
	return dns_ncompare(a, b, SIZE_MAX);
}

int dns_compare_labels(const char *a, const char *b)
{
	if (a == NULL && b == NULL) return 0;
	if (a == NULL && b != NULL) return 1;
	if (a != NULL && b == NULL) return -1;

	const char *end_a = a + strlen(a);
	const char *end_b = b + strlen(b);

	while (end_a > a && end_b > b) {
		/* look for start of label, including dot */
		const char *label_a = strchr_ba(a, end_a - 1, '.');
		const char *label_b = strchr_ba(b, end_b - 1, '.');
		size_t len_a = (size_t)(end_a - label_a);
		size_t len_b = (size_t)(end_b - label_b);
		size_t min_len = I_MIN(len_a, len_b);
		int comp = dns_ncompare(label_a, label_b, min_len);

		if (comp != 0)
			return comp;
		if (len_a != len_b) {
			/* compare delimiter/next byte so that e.g.
			   "alphabet" and "alpha" are not considered equal */
			return (int)(unsigned char)dns_tolower(label_a[min_len]) -
			       (int)(unsigned char)dns_tolower(label_b[min_len]);
		}
		end_a = label_a;
		end_b = label_b;
	}

	return (int)(unsigned char)dns_tolower(end_a > a ? *a : '\0') -
	       (int)(unsigned char)dns_tolower(end_b > b ? *b : '\0');
}

int dns_match_wildcard(const char *name, const char *mask)
{
	i_assert(name != NULL && mask != NULL);

	for(;*name != '\0' && *mask != '\0'; name++, mask++) {
		switch(*mask) {
		case '*':
			name = strchr(name, '.');
			if (name == NULL || mask[1] != '.') return -1;
			mask++;
			break;
		case '?':
			break;
		default:
			if (dns_tolower(*name) != dns_tolower(*mask)) return -1;
		}
	}
	if (*mask == '*') mask++;
	return dns_tolower(*name) == dns_tolower(*mask) ? 0 : -1;
}
