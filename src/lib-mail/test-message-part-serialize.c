/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "istream.h"
#include "message-parser.h"
#include "message-part.h"
#include "message-part-serialize.h"
#include "message-binary-part.h"
#include "test-common.h"

static const struct message_parser_settings set_empty = { .flags = 0 };

static int message_parse_stream(pool_t pool, struct istream *input,
				const struct message_parser_settings *set,
				struct message_part **parts_r)
{
	int ret;
	struct message_parser_ctx *parser;
	struct message_block block;

	i_zero(&block);
	parser = message_parser_init(pool, input, set);
	while ((ret = message_parser_parse_next_block(parser, &block)) > 0) ;
	message_parser_deinit(&parser, parts_r);
	test_assert(input->stream_errno == 0);
	return ret;
}

static void test_parsed_parts(struct istream *input, struct message_part *parts)
{
	const struct message_parser_settings parser_set = {
		.flags = MESSAGE_PARSER_FLAG_SKIP_BODY_BLOCK,
	};
	struct message_parser_ctx *parser;
	struct message_block block;
	struct message_part *parts2;
	const char *error;

	i_stream_seek(input, 0);

	parser = message_parser_init_from_parts(parts, input, &parser_set);
	while (message_parser_parse_next_block(parser, &block) > 0) ;
	test_assert(message_parser_deinit_from_parts(&parser, &parts2, &error) == 0);
	test_assert(message_part_is_equal(parts, parts2));
}

#define TEST_CASE_DATA(x) \
	{ .value = (const unsigned char*)((x)), .value_len = sizeof((x))-1 }

static void test_message_serialize_deserialize(void)
{
static struct test_case {
	struct test_case_data {
		const unsigned char *value;
		size_t value_len;
	} input;
	int expect_ret;
} test_cases[] = {
	{
		.input = TEST_CASE_DATA("hello, world"),
		.expect_ret = -1,
	},
	{
		.input = TEST_CASE_DATA(
"Subject: Hide and seek\n"
"MIME-Version: 1.0\n"
"Content-Type: multipart/mixed; boundary=1\n"
"\n--1\n"
"Content-Type: multipart/signed; protocol=\"signature/plain\"; migalc=\"pen+paper\"; boundary=2\n"
"X-Signature-Type: penmanship\n"
"\n--2\n"
"Content-Type: multipart/alternative; boundary=3\n"
"\n--3\n"
"Content-Type: text/html; charset=us-ascii\n\n"
"<html><head><title>Search me</title></head><body><p>Don't find me here</p></body></html>\n"
"\n--3\n"
"Content-Type: text/plain\n"
"Content-Transfer-Encoding: binary\n"
"\n"
"Search me, and Find me here"
"\n--3--\n"
"\n--2\n"
"Content-Type: signature/plain; charset=us-ascii\n"
"\n"
"Signed by undersigned"
"\n--2--\n"
"\n--1--"),
		.expect_ret = -1,
	},
	{
		.input = TEST_CASE_DATA(
"From: Moderator-Address <moderator>\n" \
"Content-Type: multipart/digest; boundary=1;\n" \
"\n\n--1\n" \
"From: someone-else <someone@else>\n" \
"Subject: my opinion\n" \
"\n" \
"This is my opinion" \
"\n--1\n\n" \
"From: another one <another@one>\n" \
"Subject: i disagree\n" \
"\n" \
"Not agreeing one bit!" \
"\n--1\n\n" \
"From: attachment <attachment@user>\n" \
"Subject: funny hat\n" \
"Content-Type: multipart/mixed; boundary=2\n" \
"\n--2\n" \
"Content-Type: text/plain\n"
"Content-Transfer-Encoding: binary\n"
"\n" \
"Lovely attachment for you" \
"\n--2\n" \
"Content-Type: application/octet-stream; disposition=attachment; name=\"test.txt\"\n" \
"Content-Transfer-Encoding: binary\n" \
"\n" \
"Foobar" \
"\n--2--" \
"\n--1--"),
		.expect_ret = -1,
	},
};
	test_begin("message part serialize deserialize");
	for (size_t i = 0; i < N_ELEMENTS(test_cases); i++) {
		const struct test_case *tc = &test_cases[i];
		struct message_part *parts;
		const char *error;
		pool_t pool = pool_alloconly_create("message parser", 10240);
		struct istream *is =
			test_istream_create_data(tc->input.value, tc->input.value_len);
		test_assert(message_parse_stream(pool, is, &set_empty, &parts) ==
			    tc->expect_ret);
		buffer_t *dest = buffer_create_dynamic(pool, 256);
		message_part_serialize(parts, dest);
		parts = message_part_deserialize(pool, dest->data, dest->used,
						 &error);
		test_assert(parts != NULL);
		if (parts != NULL)
			test_parsed_parts(is, parts);
		else
			i_error("message_part_deserialize: %s", error);
		i_stream_unref(&is);
		pool_unref(&pool);
	}
	test_end();
}

#define TEST_CASE(data, size, expect_error) \
	test_assert(message_part_deserialize(pool, (data), (size), &error) == NULL); \
	test_assert_strcmp(error, (expect_error))

static void test_message_deserialize_errors(void)
{
	test_begin("message part deserialize errors");
	const char *error = NULL;
	struct message_part part, child1, child2;
	pool_t pool = pool_datastack_create();
	buffer_t *dest = buffer_create_dynamic(pool, 256);

	/* empty part */
	TEST_CASE("", 0, "Not enough data");

	/* truncated part */
	TEST_CASE("\x08\x00\x00", 3, "Not enough data");

	/* bad sizes */
	i_zero(&part);
	part.flags = MESSAGE_PART_FLAG_TEXT;
	part.header_size.virtual_size = 0;
	part.header_size.physical_size = 100;
	message_part_serialize(&part, dest);
	TEST_CASE(dest->data, dest->used, "header_size.virtual_size too small");
	buffer_set_used_size(dest, 0);

	i_zero(&part);
	part.flags = MESSAGE_PART_FLAG_TEXT;
	part.body_size.virtual_size = 0;
	part.body_size.physical_size = 100;
	message_part_serialize(&part, dest);
	TEST_CASE(dest->data, dest->used, "body_size.virtual_size too small");
	buffer_set_used_size(dest, 0);

	i_zero(&part);
	part.flags = MESSAGE_PART_FLAG_MESSAGE_RFC822;
	message_part_serialize(&part, dest);
	TEST_CASE(dest->data, dest->used, "message/rfc822 part has no children");
	buffer_set_used_size(dest, 0);

	i_zero(&part);
	i_zero(&child1);
	i_zero(&child2);
	part.flags = MESSAGE_PART_FLAG_MESSAGE_RFC822;
	part.children_count = 2;
	child1.flags = MESSAGE_PART_FLAG_TEXT;
	child1.parent = &part;
	part.children = &child1;
	child2.flags = MESSAGE_PART_FLAG_TEXT;
	part.children->next = &child2;
	child2.parent = &part;
	message_part_serialize(&part, dest);
	TEST_CASE(dest->data, dest->used, "message/rfc822 part has multiple children");
	buffer_set_used_size(dest, 0);

	i_zero(&part);
	i_zero(&child1);
	part.flags = MESSAGE_PART_FLAG_MULTIPART|MESSAGE_PART_FLAG_IS_MIME;
	part.children_count = 1;
	child1.flags = MESSAGE_PART_FLAG_TEXT;
	child1.parent = &part;
	part.children = &child1;
	message_part_serialize(&part, dest);
	for (size_t i = 0; i < dest->used - 1; i++)
		TEST_CASE(dest->data, i, "Not enough data");
	buffer_append_c(dest, '\x00');
	TEST_CASE(dest->data, dest->used, "Too much data");
	buffer_set_used_size(dest, 0);

	/* overlapping sibling leaf parts. Serialize a consistent multipart
	   with two text children, then patch the 2nd child's physical_pos to
	   point back inside the 1st child's body. This is the in-cache
	   footprint that used to reach (and crash) the from-parts walk; the
	   deserializer must reject it rather than pass it through. */
	i_zero(&part);
	i_zero(&child1);
	i_zero(&child2);
	part.flags = MESSAGE_PART_FLAG_MULTIPART|MESSAGE_PART_FLAG_IS_MIME;
	part.children_count = 2;
	part.header_size.physical_size = part.header_size.virtual_size = 10;
	part.body_size.physical_size = part.body_size.virtual_size = 100;
	child1.flags = MESSAGE_PART_FLAG_TEXT;
	child1.parent = &part;
	child1.physical_pos = 10;
	child1.header_size.physical_size = child1.header_size.virtual_size = 5;
	child1.body_size.physical_size = child1.body_size.virtual_size = 10;
	/* child1 occupies [10, 25) */
	child2.flags = MESSAGE_PART_FLAG_TEXT;
	child2.parent = &part;
	child2.physical_pos = 87; /* unique sentinel, still within body */
	child2.header_size.physical_size = child2.header_size.virtual_size = 5;
	child2.body_size.physical_size = child2.body_size.virtual_size = 10;
	part.children = &child1;
	child1.next = &child2;
	message_part_serialize(&part, dest);
	/* rewrite the sentinel physical_pos to 15, which is inside child1 */
	for (size_t i = 0; i + sizeof(uoff_t) <= dest->used; i++) {
		uoff_t v = 87;
		if (memcmp(CONST_PTR_OFFSET(dest->data, i), &v,
			   sizeof(v)) == 0) {
			v = 15;
			buffer_write(dest, i, &v, sizeof(v));
			break;
		}
	}
	TEST_CASE(dest->data, dest->used, "physical_pos less than expected");
	buffer_set_used_size(dest, 0);

	/* 64-bit uoff_t overflow in leaf body_size.physical_size */
	{
		unsigned int flags = 0;
		uoff_t hdr = 10;
		uoff_t body = UOFF_T_MAX - 5;

		buffer_append(dest, &flags, sizeof(flags));
		buffer_append(dest, &hdr, sizeof(hdr));
		buffer_append(dest, &hdr, sizeof(hdr));
		buffer_append(dest, &body, sizeof(body));
		buffer_append(dest, &body, sizeof(body));
		TEST_CASE(dest->data, dest->used, "body_size.physical_size overflow");
		buffer_set_used_size(dest, 0);
	}

	/* 64-bit uoff_t overflow in virtual_size sum */
	{
		unsigned int flags = 0;
		uoff_t phys = 10;
		uoff_t virt = UOFF_T_MAX - 5;

		buffer_append(dest, &flags, sizeof(flags));
		buffer_append(dest, &phys, sizeof(phys));
		buffer_append(dest, &virt, sizeof(virt));
		buffer_append(dest, &phys, sizeof(phys));
		buffer_append(dest, &virt, sizeof(virt));
		TEST_CASE(dest->data, dest->used, "virtual_size overflow");
		buffer_set_used_size(dest, 0);
	}

	/* 64-bit uoff_t overflow in child header_size.physical_size */
	{
		unsigned int pflags = MESSAGE_PART_FLAG_MULTIPART;
		unsigned int cflags = 0;
		unsigned int children = 1;
		uoff_t zero = 0, ten = 10, hundred = 100;
		uoff_t huge = UOFF_T_MAX - 5;

		buffer_append(dest, &pflags, sizeof(pflags));
		buffer_append(dest, &ten, sizeof(ten));
		buffer_append(dest, &ten, sizeof(ten));
		buffer_append(dest, &hundred, sizeof(hundred));
		buffer_append(dest, &hundred, sizeof(hundred));
		buffer_append(dest, &children, sizeof(children));
		/* child: physical_pos=10, hdr=UOFF_T_MAX-5 -> overflows */
		buffer_append(dest, &cflags, sizeof(cflags));
		buffer_append(dest, &ten, sizeof(ten));
		buffer_append(dest, &huge, sizeof(huge));
		buffer_append(dest, &huge, sizeof(huge));
		buffer_append(dest, &zero, sizeof(zero));
		buffer_append(dest, &zero, sizeof(zero));
		TEST_CASE(dest->data, dest->used, "header_size.physical_size overflow");
		buffer_set_used_size(dest, 0);
	}

	/* message_binary_part_deserialize overflow on binary_hdr_size + binary_body_size */
	{
		struct message_binary_part bin_ok = {
			.physical_pos = 10,
			.binary_hdr_size = 5,
			.binary_body_size = 10,
			.binary_body_lines_count = 1,
		};
		struct message_binary_part bin_ovf = {
			.physical_pos = 10,
			.binary_hdr_size = UOFF_T_MAX - 5,
			.binary_body_size = 10,
			.binary_body_lines_count = 1,
		};
		struct message_binary_part *out = NULL;

		message_binary_part_serialize(&bin_ok, dest);
		test_assert(message_binary_part_deserialize(
			pool, dest->data, dest->used, &out) == 0);
		test_assert(out != NULL && out->binary_body_size == 10);
		buffer_set_used_size(dest, 0);

		message_binary_part_serialize(&bin_ovf, dest);
		test_assert(message_binary_part_deserialize(
			pool, dest->data, dest->used, &out) < 0);
		buffer_set_used_size(dest, 0);
	}

	test_end();
}

static enum fatal_test_state test_message_deserialize_fatals(unsigned int stage)
{
	const char *error = NULL;
	struct message_part part, child1, child2;

	pool_t pool = pool_datastack_create();
	buffer_t *dest = buffer_create_dynamic(pool, 256);

	switch(stage) {
	case 0:
		test_expect_fatal_string("part->children == NULL");
		test_begin("message deserialize fatals");
		i_zero(&part);
		i_zero(&child1);
		i_zero(&child2);
		part.flags = MESSAGE_PART_FLAG_MULTIPART|MESSAGE_PART_FLAG_IS_MIME;
		part.children_count = 1;
		child1.flags = MESSAGE_PART_FLAG_TEXT;
		child1.parent = &part;
		part.children = &child1;
		child2.parent = &child1;
		child1.children_count = 1;
		child1.children = &child2;

		message_part_serialize(&part, dest);
		TEST_CASE(dest->data, dest->used, "message/rfc822 part has multiple children");
		buffer_set_used_size(dest, 0);
		return FATAL_TEST_FAILURE;
	case 1:
		/* overlapping sibling leaf parts must not be serialized: the
		   producer is a bug, not corrupted input. */
		test_expect_fatal_string("part_pos >= *pos");
		i_zero(&part);
		i_zero(&child1);
		i_zero(&child2);
		part.flags = MESSAGE_PART_FLAG_MULTIPART|MESSAGE_PART_FLAG_IS_MIME;
		part.children_count = 2;
		part.header_size.physical_size =
			part.header_size.virtual_size = 10;
		part.body_size.physical_size =
			part.body_size.virtual_size = 100;
		child1.flags = MESSAGE_PART_FLAG_TEXT;
		child1.parent = &part;
		child1.physical_pos = 10;
		child1.header_size.physical_size =
			child1.header_size.virtual_size = 5;
		child1.body_size.physical_size =
			child1.body_size.virtual_size = 10;
		/* child1 occupies [10, 25) */
		child2.flags = MESSAGE_PART_FLAG_TEXT;
		child2.parent = &part;
		child2.physical_pos = 20; /* < child1 end -> overlap */
		child2.header_size.physical_size =
			child2.header_size.virtual_size = 5;
		child2.body_size.physical_size =
			child2.body_size.virtual_size = 10;
		part.children = &child1;
		child1.next = &child2;
		message_part_serialize(&part, dest);
		buffer_set_used_size(dest, 0);
		return FATAL_TEST_FAILURE;
	};

	test_end();
	return FATAL_TEST_FINISHED;
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_message_serialize_deserialize,
		test_message_deserialize_errors,
		NULL
	};
	static enum fatal_test_state (*const fatal_functions[])(unsigned int) = {
		test_message_deserialize_fatals,
		NULL
	};
	return test_run_with_fatals(test_functions, fatal_functions);
}
