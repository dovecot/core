/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "buffer.h"
#include "write-full.h"
#include "test-common.h"
#include "test-mail-cache.h"

static void test_mail_cache_fields_read_write(void)
{
	struct mail_cache_field cache_field = {
		.name = "testfield",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_NO,
		.last_used = 0x12345678,
	};
	struct mail_cache_field cache_field2 = {
		.name = "testfield2",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_NO,
		.last_used = 0xaabbccdd,
	};
	struct test_mail_cache_ctx ctx;

	test_begin("mail cache fields read-write");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_cache_register_fields(ctx.cache, &cache_field, 1,
				   unsafe_data_stack_pool);
	test_assert(mail_cache_purge(ctx.cache, UINT32_MAX, "test") == 0);
	/* after writing the initial cache file, register another cache field
	   that doesn't exist in it. */
	mail_cache_register_fields(ctx.cache, &cache_field2, 1,
				   unsafe_data_stack_pool);

	struct mail_cache_field_private *priv =
		&ctx.cache->fields[cache_field.idx];
	struct mail_cache_field_private *priv2 =
		&ctx.cache->fields[cache_field2.idx];

	/* No changes */
	test_assert(mail_cache_header_fields_update(ctx.cache) == 0);
	test_assert(mail_cache_header_fields_read(ctx.cache) == 0);
	test_assert(cache_field.last_used == priv->field.last_used &&
		    cache_field.decision == priv->field.decision);
	test_assert(cache_field2.last_used == priv2->field.last_used &&
		    cache_field2.decision == priv2->field.decision);

	/* Replace decision without marking it dirty. Make sure reading
	   overwrites it. Also make sure an old last_used is overwritten. */
	priv->field.decision = MAIL_CACHE_DECISION_YES;
	priv->field.last_used = cache_field.last_used - 1;
	test_assert(mail_cache_header_fields_read(ctx.cache) == 0);
	test_assert(cache_field.last_used == priv->field.last_used &&
		    cache_field.decision == priv->field.decision);
	test_assert(cache_field2.last_used == priv2->field.last_used &&
		    cache_field2.decision == priv2->field.decision);

	/* Replace decision and set it dirty. Make sure reading doesn't
	   overwrite it. Also make sure an old last_used is overwritten. */
	priv->decision_dirty = TRUE;
	priv2->decision_dirty = TRUE;
	priv->field.last_used = cache_field.last_used - 1;
	priv->field.decision = MAIL_CACHE_DECISION_YES;
	cache_field.decision = MAIL_CACHE_DECISION_YES;
	priv2->field.decision = MAIL_CACHE_DECISION_YES;
	cache_field2.decision = MAIL_CACHE_DECISION_YES;
	test_assert(mail_cache_header_fields_read(ctx.cache) == 0);
	test_assert(cache_field.last_used == priv->field.last_used &&
		    cache_field.decision == priv->field.decision);
	test_assert(cache_field2.last_used == priv2->field.last_used &&
		    cache_field2.decision == priv2->field.decision);
	test_assert(priv->decision_dirty);
	test_assert(priv2->decision_dirty);

	/* Make sure a new last_used won't get overwritten by read. */
	priv->field.last_used = ++cache_field.last_used;
	priv2->field.last_used = ++cache_field2.last_used;
	test_assert(mail_cache_header_fields_read(ctx.cache) == 0);
	test_assert(cache_field.last_used == priv->field.last_used &&
		    cache_field.decision == priv->field.decision);
	test_assert(cache_field2.last_used == priv2->field.last_used &&
		    cache_field2.decision == priv2->field.decision);

	/* Write the new decision and last_used. Note that cache_field2
	   isn't written, because it doesn't exist in the cache file. */
	test_assert(mail_cache_header_fields_update(ctx.cache) == 0);
	test_assert(!priv->decision_dirty);
	test_assert(priv2->decision_dirty);
	/* make sure reading reads them back, even if they're changed */
	priv->field.decision = MAIL_CACHE_DECISION_NO;
	priv->field.last_used = 1;
	priv2->field.decision = MAIL_CACHE_DECISION_TEMP;
	priv2->field.last_used = 2;
	cache_field2.decision = MAIL_CACHE_DECISION_TEMP;
	cache_field2.last_used = 2;
	test_assert(mail_cache_header_fields_read(ctx.cache) == 0);
	test_assert(cache_field.last_used == priv->field.last_used &&
		    cache_field.decision == priv->field.decision);
	test_assert(cache_field2.last_used == priv2->field.last_used &&
		    cache_field2.decision == priv2->field.decision);

	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();

	test_end();
}

static void test_mail_cache_fields_type_corruption(void)
{
	struct mail_cache_field cache_field = {
		.name = "testfield",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_NO,
	};
	struct test_mail_cache_ctx ctx;

	test_begin("mail cache fields type corruption");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_cache_register_fields(ctx.cache, &cache_field, 1,
				   unsafe_data_stack_pool);
	test_assert(mail_cache_purge(ctx.cache, UINT32_MAX, "test") == 0);
	test_assert(mail_cache_header_fields_read(ctx.cache) == 0);
	test_assert(ctx.cache->file_fields_count > 0);

	/* MAIL_CACHE_FIELD_COUNT is a sentinel, not a valid field type.
	   Writing it into the header must be detected as corruption - it
	   used to slip through and reach i_unreached(). */
	uint32_t offset =
		mail_index_offset_to_uint32(ctx.cache->hdr->field_header_offset);
	uoff_t type_offset = offset +
		MAIL_CACHE_FIELD_TYPE(ctx.cache->file_fields_count);
	uint8_t bad_type = MAIL_CACHE_FIELD_COUNT;
	test_assert(pwrite_full(ctx.cache->fd, &bad_type, sizeof(bad_type),
				type_offset) == 0);

	test_expect_error_string("field type corrupted");
	test_assert(mail_cache_header_fields_read(ctx.cache) == -1);
	test_expect_no_more_errors();

	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();

	test_end();
}

static void test_mail_cache_fields_corrupt_stale_map(void)
{
	struct mail_index *index;
	struct mail_cache *cache;
	struct mail_cache_header hdr;
	struct mail_cache_header_fields field_hdr;
	buffer_t *buf;
	uint32_t last_used[2] = { 1, 1 };
	uint32_t sizes[2] = { UINT32_MAX, UINT32_MAX };
	uint8_t types[2] = { MAIL_CACHE_FIELD_COUNT, MAIL_CACHE_FIELD_STRING };
	uint8_t decisions[2] = { MAIL_CACHE_DECISION_YES, MAIL_CACHE_DECISION_YES };
	const char names[] = "bad1\0good2\0";

	test_begin("mail cache fields corrupt stale map");

	/* Open a fresh index with zero registered cache fields (cache->fields == NULL). */
	index = test_mail_index_init(TRUE);
	cache = index->cache;
	test_assert(cache->fields_count == 0);

	buf = t_buffer_create(128);
	i_zero(&hdr);
	hdr.major_version = MAIL_CACHE_MAJOR_VERSION;
	hdr.minor_version = MAIL_CACHE_MINOR_VERSION;
	hdr.compat_sizeof_uoff_t = sizeof(uoff_t);
	hdr.indexid = index->indexid;
	hdr.file_seq = 1;
	hdr.field_header_offset = mail_index_uint32_to_offset(sizeof(hdr));
	buffer_append(buf, &hdr, sizeof(hdr));

	i_zero(&field_hdr);
	field_hdr.fields_count = 2;
	field_hdr.size = MAIL_CACHE_FIELD_NAMES(2) + sizeof(names);
	buffer_append(buf, &field_hdr, sizeof(field_hdr));
	buffer_append(buf, last_used, sizeof(last_used));
	buffer_append(buf, sizes, sizeof(sizes));
	buffer_append(buf, types, sizeof(types));
	buffer_append(buf, decisions, sizeof(decisions));
	buffer_append(buf, names, sizeof(names));
	if ((buf->used & 3) != 0)
		buffer_append_zero(buf, 4 - (buf->used & 3));

	test_mail_index_write_file("test.dovecot.index.cache",
				   buf->data, buf->used);

	test_expect_error_string("field type corrupted");
	test_assert(mail_cache_open_and_verify(cache) == 0);
	test_expect_no_more_errors();
	test_assert(cache->file_fields_count == 0);

	/* Generating a new header must not dereference cache->fields when
	   file_fields_count failed to parse. */
	buffer_set_used_size(buf, 0);
	mail_cache_header_fields_get(cache, buf);
	test_assert(buf->used == sizeof(struct mail_cache_header_fields));

	test_mail_index_close(&index);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_fields_decision_dirty_order(void)
{
	struct mail_cache_field field_in_file = {
		.name = "in_file",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_YES,
		.last_used = 100,
	};
	struct mail_cache_field field_unwritten = {
		.name = "unwritten",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_YES,
		.last_used = 100,
	};
	struct mail_index *index;
	struct mail_cache *cache;

	test_begin("mail cache fields decision_dirty clearing order");

	/* Create a cache file containing only "in_file". */
	index = test_mail_index_init(TRUE);
	cache = index->cache;
	mail_cache_register_fields(cache, &field_in_file, 1,
				   unsafe_data_stack_pool);
	test_assert(mail_cache_purge(cache, UINT32_MAX, "test") == 0);
	test_mail_index_close(&index);

	/* Reopen and register "unwritten" at idx=0 BEFORE "in_file" at idx=1
	   so file_field_map[0] == 1 != 0. */
	index = test_mail_index_open(FALSE);
	cache = index->cache;
	mail_cache_register_fields(cache, &field_unwritten, 1,
				   unsafe_data_stack_pool);
	mail_cache_register_fields(cache, &field_in_file, 1,
				   unsafe_data_stack_pool);
	test_assert(field_unwritten.idx == 0);
	test_assert(field_in_file.idx == 1);
	test_assert(mail_cache_open_and_verify(cache) == 1);
	test_assert(cache->file_fields_count == 1);
	test_assert(cache->file_field_map[0] == field_in_file.idx);

	cache->fields[field_unwritten.idx].decision_dirty = TRUE;
	cache->fields[field_in_file.idx].decision_dirty = TRUE;
	test_assert(mail_cache_header_fields_update(cache) == 0);
	test_assert(!cache->fields[field_in_file.idx].decision_dirty);
	test_assert(cache->fields[field_unwritten.idx].decision_dirty);

	test_mail_index_close(&index);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_fields_v10_loop(void)
{
	struct mail_index *index;
	struct mail_cache *cache;
	struct mail_cache_header hdr;
	struct mail_cache_header_fields field_hdr1, field_hdr2;
	buffer_t *buf;
	uint32_t off1, off2;

	test_begin("mail cache fields v1.0 circular next_offset");

	index = test_mail_index_init(TRUE);
	cache = index->cache;

	off1 = sizeof(hdr);
	off2 = off1 + sizeof(field_hdr1);

	buf = t_buffer_create(128);
	i_zero(&hdr);
	hdr.major_version = MAIL_CACHE_MAJOR_VERSION;
	hdr.minor_version = 0; /* v1.0 allows non-monotonic next_offset */
	hdr.compat_sizeof_uoff_t = sizeof(uoff_t);
	hdr.indexid = index->indexid;
	hdr.file_seq = 1;
	hdr.field_header_offset = mail_index_uint32_to_offset(off1);
	buffer_append(buf, &hdr, sizeof(hdr));

	i_zero(&field_hdr1);
	field_hdr1.next_offset = mail_index_uint32_to_offset(off2);
	field_hdr1.size = sizeof(field_hdr1);
	buffer_append(buf, &field_hdr1, sizeof(field_hdr1));

	i_zero(&field_hdr2);
	field_hdr2.next_offset = mail_index_uint32_to_offset(off1);
	field_hdr2.size = sizeof(field_hdr2);
	buffer_append(buf, &field_hdr2, sizeof(field_hdr2));

	test_mail_index_write_file("test.dovecot.index.cache",
				   buf->data, buf->used);

	test_expect_error_string("next_offset in field header loops");
	test_assert(mail_cache_open_and_verify(cache) == 0);
	test_expect_no_more_errors();

	test_mail_index_close(&index);
	test_mail_index_delete();
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_cache_fields_read_write,
		test_mail_cache_fields_type_corruption,
		test_mail_cache_fields_corrupt_stale_map,
		test_mail_cache_fields_decision_dirty_order,
		test_mail_cache_fields_v10_loop,
		NULL
	};
	test_dir_init("mail-cache-fields");
	return test_run(test_functions);
}
