/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "test-common.h"
#include "mail-transaction-log-view-private.h"
#include "mail-index-sync-private.h"
#include "mail-index-modseq.h"

static void test_lookup_seq_range(struct mail_index_view *view ATTR_UNUSED,
				  uint32_t first_uid, uint32_t last_uid,
				  uint32_t *first_seq_r, uint32_t *last_seq_r)
{
	*first_seq_r = first_uid;
	*last_seq_r = last_uid;
}

static void test_mail_index_sync_ext_atomic_inc(void)
{
	struct mail_index_sync_map_ctx ctx;
	struct mail_transaction_ext_atomic_inc u;
	struct mail_index_ext *ext;
	void *ptr;

	test_begin("mail index sync ext atomic inc");

	i_zero(&ctx);
	ctx.view = t_new(struct mail_index_view, 1);
	ctx.view->log_view = t_new(struct mail_transaction_log_view, 1);
	ctx.view->index = t_new(struct mail_index, 1);
	ctx.view->index->fsck_log_head_file_seq = 10; /* silence errors */
	ctx.view->v.lookup_seq_range = test_lookup_seq_range;
	ctx.view->map = t_new(struct mail_index_map, 1);
	ctx.view->map->hdr.next_uid = 2;
	ctx.view->map->hdr.record_size = sizeof(struct mail_index_record) + 16;
	ctx.view->map->rec_map = t_new(struct mail_index_record_map, 1);
	ctx.view->map->rec_map->records =
		t_malloc0(ctx.view->map->hdr.record_size);
	t_array_init(&ctx.view->map->extensions, 4);
	ext = array_append_space(&ctx.view->map->extensions);
	ext->record_offset = sizeof(struct mail_index_record);
	ptr = PTR_OFFSET(ctx.view->map->rec_map->records, ext->record_offset);

	i_zero(&u);
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == -1);

	u.uid = 2;
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == -1);

	u.uid = 1;
#define TEST_ATOMIC(_type, _value, _diff, _ret) \
	{ _type *n = ptr; *n = _value; } \
	ctx.cur_ext_record_size = sizeof(_type); \
	u.diff = _diff; \
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == _ret);

#define TEST_ATOMIC_BLOCK(_type, _max) \
	TEST_ATOMIC(_type, 1, -1, 1); \
	TEST_ATOMIC(_type, 1, -2, -1); \
	TEST_ATOMIC(_type, 0, -1, -1); \
	TEST_ATOMIC(_type, 0, _max, 1); \
	TEST_ATOMIC(_type, 1, _max, -1); \
	TEST_ATOMIC(_type, 0, (_max+1), -1); \
	TEST_ATOMIC(_type, _max, 1, -1); \
	TEST_ATOMIC(_type, _max, -_max, 1); \
	TEST_ATOMIC(_type, _max, -(_max+1), -1);

	TEST_ATOMIC_BLOCK(uint8_t, 255);
	TEST_ATOMIC_BLOCK(uint16_t, 65535);

	ctx.cur_ext_record_size = 5;
	u.diff = 0;
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == -1);

	i_free(ctx.view->index->need_recreate);
	test_end();
}

static void test_mail_index_sync_ext_hdr_update(void)
{
	struct mail_index_sync_map_ctx ctx;
	struct mail_index_ext *ext;
	unsigned char data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

	test_begin("mail index sync ext hdr update");

	i_zero(&ctx);
	ctx.view = t_new(struct mail_index_view, 1);
	ctx.view->log_view = t_new(struct mail_transaction_log_view, 1);
	ctx.view->index = t_new(struct mail_index, 1);
	ctx.view->index->fsck_log_head_file_seq = 10; /* silence errors */
	ctx.view->map = t_new(struct mail_index_map, 1);
	ctx.view->map->hdr.header_size = 64;
	ctx.view->map->hdr_copy_buf = buffer_create_dynamic(default_pool, 64);
	buffer_append_zero(ctx.view->map->hdr_copy_buf, 64);

	t_array_init(&ctx.view->map->extensions, 4);
	ext = array_append_space(&ctx.view->map->extensions);
	ext->index_idx = 5; /* != modseq_ext_id (0), skip modseq handling */
	ext->hdr_offset = 16;
	ext->hdr_size = 8;

	ctx.cur_ext_map_idx = 0;

	/* valid updates within the extension header */
	test_assert(mail_index_sync_ext_hdr_update(&ctx, 0, 8, data) == 1);
	test_assert(mail_index_sync_ext_hdr_update(&ctx, 4, 4, data) == 1);

	/* ordinary out-of-range update is rejected */
	test_assert(mail_index_sync_ext_hdr_update(&ctx, 4, 8, data) == -1);

	/* offset+size wraps around 2^32 and must not pass the bounds check:
	   0xfffffff8 + 8 == 0, which is <= hdr_size */
	test_assert(mail_index_sync_ext_hdr_update(&ctx, 0xfffffff8, 8,
						   data) == -1);
	test_assert(mail_index_sync_ext_hdr_update(&ctx, 0xffffffff, 1,
						   data) == -1);

	buffer_free(&ctx.view->map->hdr_copy_buf);
	i_free(ctx.view->index->need_recreate);
	test_end();
}

static void test_mail_index_sync_header_update(void)
{
	struct mail_index_sync_map_ctx ctx;
	struct mail_transaction_header hdr;
	struct mail_transaction_header_update *u;

	test_begin("mail index sync header update record size");

	i_zero(&ctx);
	ctx.view = t_new(struct mail_index_view, 1);
	ctx.view->log_view = t_new(struct mail_transaction_log_view, 1);
	ctx.view->index = t_new(struct mail_index, 1);
	ctx.view->index->fsck_log_head_file_seq = 10; /* silence errors */
	ctx.view->map = t_new(struct mail_index_map, 1);
	ctx.view->map->hdr.base_header_size = 100;
	ctx.view->map->hdr.header_size = 100;
	ctx.view->map->hdr_copy_buf = buffer_create_dynamic(default_pool, 100);
	buffer_append_zero(ctx.view->map->hdr_copy_buf, 100);

	/* the record claims a 64-byte update payload but only the 4-byte
	   sub-header is actually present. without the size check the payload
	   read walks past the end of the record. */
	u = i_malloc(sizeof(*u));
	u->offset = 0;
	u->size = 64;

	i_zero(&hdr);
	hdr.type = MAIL_TRANSACTION_HEADER_UPDATE;
	hdr.size = sizeof(*u);

	test_assert(mail_index_sync_record(&ctx, &hdr, u) == -1);

	i_free(u);
	buffer_free(&ctx.view->map->hdr_copy_buf);
	i_free(ctx.view->index->need_recreate);
	test_end();
}

static void
test_mail_index_sync_ext_intro_init(struct mail_index_sync_map_ctx *ctx_r)
{
	i_zero(ctx_r);
	ctx_r->view = t_new(struct mail_index_view, 1);
	ctx_r->view->log_view = t_new(struct mail_transaction_log_view, 1);
	ctx_r->view->index = t_new(struct mail_index, 1);
	ctx_r->view->index->fsck_log_head_file_seq = 10; /* silence errors */
	ctx_r->view->map = t_new(struct mail_index_map, 1);
	t_array_init(&ctx_r->view->map->extensions, 4);
}

static struct mail_index_ext *
test_mail_index_sync_ext_intro_add(struct mail_index_sync_map_ctx *ctx,
				   const char *name, uint32_t hdr_size,
				   uint16_t record_offset, uint16_t record_size,
				   uint16_t record_align)
{
	struct mail_index_ext *ext;

	ext = array_append_space(&ctx->view->map->extensions);
	ext->name = name;
	ext->hdr_size = hdr_size;
	ext->record_offset = record_offset;
	ext->record_size = record_size;
	ext->record_align = record_align;
	return ext;
}

static void test_mail_index_sync_ext_intro_record_size(void)
{
	struct mail_index_sync_map_ctx ctx;
	struct mail_transaction_ext_intro u;

	test_begin("mail index sync ext intro record size");

	/* NO_SHRINK keeps the larger existing record_size, so it must be
	   used when checking the resulting record size. Otherwise the
	   reordering would make the record too large. */
	test_mail_index_sync_ext_intro_init(&ctx);
	ctx.view->map->hdr.record_size = 65536;
	test_mail_index_sync_ext_intro_add(&ctx, "a", 0, 8, 32760, 8);
	test_mail_index_sync_ext_intro_add(&ctx, "b", 0, 32768, 32767, 1);

	i_zero(&u);
	u.ext_id = 1;
	u.record_size = 1;
	u.record_align = 8;
	u.flags = MAIL_TRANSACTION_EXT_INTRO_FLAG_NO_SHRINK;
	test_assert(mail_index_sync_ext_intro(&ctx, &u) == -1);
	i_free(ctx.view->index->need_recreate);

	/* record_align of an extension without records doesn't affect the
	   record size */
	test_mail_index_sync_ext_intro_init(&ctx);
	ctx.view->map->hdr.record_size = 65520;
	test_mail_index_sync_ext_intro_add(&ctx, "a", 0, 8, 32760, 8);
	test_mail_index_sync_ext_intro_add(&ctx, "b", 0, 32768, 32750, 1);
	test_mail_index_sync_ext_intro_add(&ctx, "c", 4, 0, 0, 8);

	i_zero(&u);
	u.ext_id = 2;
	u.hdr_size = 4;
	u.record_align = 8;
	test_assert(mail_index_sync_ext_intro(&ctx, &u) == 1);
	test_assert(ctx.view->index->need_recreate == NULL);
	test_end();
}

static void test_mail_index_sync_ext_atomic_inc_unaligned(void)
{
	struct mail_index_sync_map_ctx ctx;
	struct mail_transaction_ext_atomic_inc u;
	struct mail_transaction_header hdr;
	struct mail_transaction_ext_hdr_update32 *hu32;
	struct mail_index_ext *ext;
	void *ptr;
	uint16_t v16 = 10;
	uint32_t v32 = 100;
	uint64_t v64 = 1000;

	test_begin("mail index sync ext atomic inc unaligned");

	i_zero(&ctx);
	ctx.view = t_new(struct mail_index_view, 1);
	ctx.view->log_view = t_new(struct mail_transaction_log_view, 1);
	ctx.view->index = t_new(struct mail_index, 1);
	ctx.view->index->fsck_log_head_file_seq = 10; /* silence errors */
	ctx.view->v.lookup_seq_range = test_lookup_seq_range;
	ctx.view->map = t_new(struct mail_index_map, 1);
	ctx.view->map->hdr.next_uid = 2;
	ctx.view->map->hdr.record_size = sizeof(struct mail_index_record) + 16;
	ctx.view->map->rec_map = t_new(struct mail_index_record_map, 1);
	ctx.view->map->rec_map->records =
		t_malloc0(ctx.view->map->hdr.record_size);
	t_array_init(&ctx.view->map->extensions, 4);
	ext = array_append_space(&ctx.view->map->extensions);
	/* An extension with record_align=1 can legitimately sit at an odd
	   record_offset (e.g. after a 1-byte extension). */
	ext->record_offset = sizeof(struct mail_index_record) + 1;
	ext->record_align = 1;
	ptr = PTR_OFFSET(ctx.view->map->rec_map->records, ext->record_offset);

	i_zero(&u);
	u.uid = 1;
	u.diff = 5;

	memcpy(ptr, &v16, sizeof(v16));
	ctx.cur_ext_record_size = sizeof(v16);
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == 1);
	memcpy(&v16, ptr, sizeof(v16));
	test_assert(v16 == 15);

	memcpy(ptr, &v32, sizeof(v32));
	ctx.cur_ext_record_size = sizeof(v32);
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == 1);
	memcpy(&v32, ptr, sizeof(v32));
	test_assert(v32 == 105);

	memcpy(ptr, &v64, sizeof(v64));
	ctx.cur_ext_record_size = sizeof(v64);
	test_assert(mail_index_sync_ext_atomic_inc(&ctx, &u) == 1);
	memcpy(&v64, ptr, sizeof(v64));
	test_assert(v64 == 1005);

	/* Also check overflow-safe rejection of huge ext_hdr_update32 size. */
	hu32 = i_new(struct mail_transaction_ext_hdr_update32, 1);
	hu32->offset = 0;
	hu32->size = 0xfffffffcU;
	i_zero(&hdr);
	hdr.type = MAIL_TRANSACTION_EXT_HDR_UPDATE32;
	hdr.size = sizeof(*hu32);
	test_assert(mail_index_sync_record(&ctx, &hdr, hu32) == -1);
	i_free(hu32);

	i_free(ctx.view->index->need_recreate);
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_index_sync_ext_atomic_inc,
		test_mail_index_sync_ext_atomic_inc_unaligned,
		test_mail_index_sync_ext_hdr_update,
		test_mail_index_sync_header_update,
		test_mail_index_sync_ext_intro_record_size,
		NULL
	};
	return test_run(test_functions);
}
