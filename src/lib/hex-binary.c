/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "buffer.h"
#include "hex-binary.h"

static void
binary_to_hex_case(unsigned char *dest, const unsigned char *data,
		   size_t size, bool ucase)
{
	unsigned char *p;
	char base_char;
	size_t i;
	int value;

	/* @UNSAFE */
	base_char = ucase ? 'A' : 'a';

	p = dest;
	for (i = 0; i < size; i++) {
		value = data[i] >> 4;
		*p++ = value < 10 ? value + '0' : value - 10 + base_char;

		value = data[i] & 0x0f;
		*p++ = value < 10 ? value + '0' : value - 10 + base_char;
	}
}

const char *binary_to_hex(const unsigned char *data, size_t size)
{
	unsigned char *dest = t_malloc_no0(MALLOC_MULTIPLY(size, 2) + 1);

	binary_to_hex_case(dest, data, size, FALSE);
	dest[size*2] = '\0';
	return (char *)dest;
}

const char *binary_to_hex_ucase(const unsigned char *data, size_t size)
{
	unsigned char *dest = t_malloc_no0(MALLOC_MULTIPLY(size, 2) + 1);

	binary_to_hex_case(dest, data, size, TRUE);
	dest[size*2] = '\0';
	return (char *)dest;
}

void binary_to_hex_append(string_t *dest, const unsigned char *data,
			  size_t size)
{
	unsigned char *buf;

	buf = buffer_append_space_unsafe(dest, size * 2);
	binary_to_hex_case(buf, data, size, FALSE);
}

int hex_to_binary_n(const void *data, size_t size, buffer_t *dest)
{
	const unsigned char *p = data;
	int value;

	if (size % 2 != 0)
		return -1;

	for (size_t i = 0; i < size; i += 2) {
		if (p[i] >= '0' && p[i] <= '9')
			value = (p[i] - '0') << 4;
		else if (p[i] >= 'a' && p[i] <= 'f')
			value = (p[i] - 'a' + 10) << 4;
		else if (p[i] >= 'A' && p[i] <= 'F')
			value = (p[i] - 'A' + 10) << 4;
		else
			return -1;

		if (p[i + 1] >= '0' && p[i + 1] <= '9')
			value |= p[i + 1] - '0';
		else if (p[i + 1] >= 'a' && p[i + 1] <= 'f')
			value |= p[i + 1] - 'a' + 10;
		else if (p[i + 1] >= 'A' && p[i + 1] <= 'F')
			value |= p[i + 1] - 'A' + 10;
		else
			return -1;

		buffer_append_c(dest, value);
	}
	return 0;
}

int hex_to_binary(const char *data, buffer_t *dest)
{
	return hex_to_binary_n(data, strlen(data), dest);
}
