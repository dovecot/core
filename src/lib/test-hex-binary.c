/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "test-lib.h"
#include "buffer.h"
#include "str.h"
#include "hex-binary.h"

static void test_binary_to_hex(void)
{
	static unsigned char input[] = { 0xff, 0x00, 0x01, 0xb3 };
	static char *output_lcase = "ff0001b3";
	static char *output_ucase = "FF0001B3";
	string_t *str;

	test_begin("binary to hex");
	test_assert(strcmp(binary_to_hex(input, sizeof(input)), output_lcase) == 0);
	test_end();

	test_begin("binary to hex ucase");
	test_assert(strcmp(binary_to_hex_ucase(input, sizeof(input)), output_ucase) == 0);
	test_end();

	test_begin("binary to hex ucase");
	str = t_str_new(32);
	str_append_c(str, '<');
	binary_to_hex_append(str, input, sizeof(input));
	str_append_c(str, '>');
	test_assert(strcmp(str_c(str), t_strconcat("<", output_lcase, ">", NULL)) == 0);
	test_end();
}

static void test_hex_to_binary(void)
{
	static const char *ok_input = "0001fEFf";
	static unsigned char ok_output[] = { 0x00, 0x01, 0xfe, 0xff };
	static const char *error_input[] = {
		"00 01",
		"0x01",
		"0g",
		"0",
		"001"
	};
	buffer_t *buf = t_buffer_create(10);
	unsigned int i;

	test_begin("hex to binary");
	test_assert(hex_to_binary("", buf) == 0);
	test_assert(buf->used == 0);

	test_assert(hex_to_binary(ok_input, buf) == 0);
	test_assert(buf->used == N_ELEMENTS(ok_output));
	test_assert(memcmp(buf->data, ok_output, buf->used) == 0);

	for (i = 0; i < N_ELEMENTS(error_input); i++) {
		buffer_set_used_size(buf, 1);
		test_assert_idx(hex_to_binary(error_input[i], buf) == -1, i);
		/* nothing is appended: an odd length is rejected up front
		   and the other rows are invalid in the first pair */
		test_assert_idx(buf->used == 1, i);
	}
	test_end();
}

static void test_hex_to_binary_n(void)
{
	/* The input isn't NUL-terminated after the first 8 bytes. */
	static const char ok_input[] = { '0', '0', '0', '1', 'f', 'E', 'F', 'f',
					 'z', 'z' };
	static const unsigned char ok_output[] = { 0x00, 0x01, 0xfe, 0xff };
	static const char nul_input[] = { '0', '\0' };
	buffer_t *buf = t_buffer_create(10);

	test_begin("hex to binary n");
	test_assert(hex_to_binary_n(ok_input, 0, buf) == 0);
	test_assert(buf->used == 0);

	test_assert(hex_to_binary_n(ok_input, 8, buf) == 0);
	test_assert(buf->used == N_ELEMENTS(ok_output));
	test_assert(memcmp(buf->data, ok_output, buf->used) == 0);

	/* An odd size appends nothing, even if the leading pairs are valid. */
	buffer_set_used_size(buf, 2);
	test_assert(hex_to_binary_n(ok_input, 3, buf) == -1);
	test_assert(buf->used == 2);
	test_assert(hex_to_binary_n(ok_input, 9, buf) == -1);
	test_assert(buf->used == 2);
	test_assert(hex_to_binary_n(ok_input, 1, buf) == -1);
	test_assert(buf->used == 2);

	/* The terminating NUL isn't a digit, and the bytes after size don't
	   matter. */
	test_assert(hex_to_binary_n(nul_input, 2, buf) == -1);
	test_assert(hex_to_binary_n(ok_input, 10, buf) == -1);
	test_assert(hex_to_binary_n("00zz", 2, buf) == 0);
	test_assert(hex_to_binary_n("0g", 2, buf) == -1);

	/* The bytes before an invalid digit are kept. */
	buffer_set_used_size(buf, 0);
	test_assert(hex_to_binary_n("0g01", 4, buf) == -1);
	test_assert(buf->used == 0);
	test_assert(hex_to_binary_n("000g", 4, buf) == -1);
	test_assert(buf->used == 1);

	/* The input is the buffer's own data, and the buffer doesn't move. */
	buf = t_buffer_create(8);
	buffer_append(buf, "0001feff", 8);
	buffer_set_used_size(buf, 0);
	const void *data_before = buf->data;
	test_assert(hex_to_binary_n(buf->data, 8, buf) == 0);
	test_assert(buf->data == data_before);
	test_assert(buf->used == N_ELEMENTS(ok_output));
	test_assert(memcmp(buf->data, ok_output, buf->used) == 0);
	test_end();
}

void test_hex_binary(void)
{
	test_binary_to_hex();
	test_hex_to_binary();
	test_hex_to_binary_n();
}
