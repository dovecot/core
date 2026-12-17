/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "file-cache.h"
#include "write-full.h"
#include "test-common.h"
#include "test-mail-cache.h"

#include <unistd.h>

struct test_header_data {
	uint32_t line1, line2;
	uint32_t end_of_lines;
	char headers[8] ATTR_NONSTRING;
};

enum {
	TEST_FIELD_NO,
	TEST_FIELD_NO_FORCED,
	TEST_FIELD_TEMP,
	TEST_FIELD_TEMP_FORCED,
	TEST_FIELD_YES,
	TEST_FIELD_YES_FORCED,
	TEST_FIELD_COUNT,
};
static const struct mail_cache_field decision_cache_fields[] = {
	{
		.name = "no",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_NO,
	},
	{
		.name = "no-forced",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_NO | MAIL_CACHE_DECISION_FORCED,
	},
	{
		.name = "temp",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_TEMP,
	},
	{
		.name = "temp-forced",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_TEMP | MAIL_CACHE_DECISION_FORCED,
	},
	{
		.name = "yes",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_YES,
	},
	{
		.name = "yes-forced",
		.type = MAIL_CACHE_FIELD_STRING,
		.decision = MAIL_CACHE_DECISION_YES | MAIL_CACHE_DECISION_FORCED,
	},
};
static_assert_array_size(decision_cache_fields, TEST_FIELD_COUNT);

static void test_mail_cache_fields(void)
{
	enum {
		TEST_FIELD_FIXED,
		TEST_FIELD_VARIABLE,
		TEST_FIELD_STRING,
		TEST_FIELD_BITMASK,
		TEST_FIELD_HEADER1,
		TEST_FIELD_HEADER2,
	};
	struct mail_cache_field cache_fields[] = {
		{
			.name = "fixed",
			.type = MAIL_CACHE_FIELD_FIXED_SIZE,
			.field_size = 4,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "variable",
			.type = MAIL_CACHE_FIELD_VARIABLE_SIZE,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "string",
			.type = MAIL_CACHE_FIELD_STRING,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "bitmask",
			.type = MAIL_CACHE_FIELD_BITMASK,
			.field_size = 4,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "header1",
			.type = MAIL_CACHE_FIELD_HEADER,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "header2",
			.type = MAIL_CACHE_FIELD_HEADER,
			.decision = MAIL_CACHE_DECISION_YES,
		},
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;
	string_t *str = t_str_new(16);

	test_begin("mail cache uncommitted lookups");
	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_cache_register_fields(ctx.cache, cache_fields,
				   N_ELEMENTS(cache_fields),
				   unsafe_data_stack_pool);

	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);

	/* add the cache fields */
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);

	const uint8_t fixed_data[] = { 0x12, 0x34, 0x56, 0x78 };
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_FIXED].idx,
		       fixed_data, sizeof(fixed_data));
	const uint8_t variable_data[] = { 0xab, 0xcd, 0xef };
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_VARIABLE].idx,
		       variable_data, sizeof(variable_data));
	const char string_data[] = { 's', 't', 'r' };
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_STRING].idx,
		       string_data, sizeof(string_data));
	uint8_t bitmask_data[] = { 0x00, 0x01, 0x10, 0x11 };
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_BITMASK].idx,
		       bitmask_data, sizeof(bitmask_data));
	struct test_header_data header_data1 = {
		.line1 = 15,
		.line2 = 30,
		.headers = "foo\nbar\n",
	};
	struct test_header_data header_data2 = {
		.line1 = 10,
		.line2 = 20,
		.headers = "123\n456\n",
	};
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_HEADER1].idx,
		       &header_data1, sizeof(header_data1));
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_HEADER2].idx,
		       &header_data2, sizeof(header_data2));

	/* make sure the fields can be looked up even though they're
	   not committed */
	for (int i = 0;; i++) {
		str_truncate(str, 0);
		test_assert_idx(mail_cache_lookup_field(cache_view, str, 1,
			cache_fields[TEST_FIELD_FIXED].idx) == 1, i);
		test_assert_idx(str_len(str) == sizeof(fixed_data) &&
			memcmp(str_data(str), fixed_data, str_len(str)) == 0, i);
		str_truncate(str, 0);
		test_assert_idx(mail_cache_lookup_field(cache_view, str, 1,
			cache_fields[TEST_FIELD_VARIABLE].idx) == 1, i);
		test_assert_idx(str_len(str) == sizeof(variable_data) &&
			memcmp(str_data(str), variable_data, str_len(str)) == 0, i);
		str_truncate(str, 0);
		test_assert_idx(mail_cache_lookup_field(cache_view, str, 1,
			cache_fields[TEST_FIELD_STRING].idx) == 1, i);
		test_assert_idx(str_len(str) == sizeof(string_data) &&
			memcmp(str_data(str), string_data, str_len(str)) == 0, i);
		str_truncate(str, 0);
		test_assert_idx(mail_cache_lookup_field(cache_view, str, 1,
			cache_fields[TEST_FIELD_BITMASK].idx) == 1, i);
		test_assert_idx(str_len(str) == sizeof(bitmask_data) &&
			memcmp(str_data(str), bitmask_data, str_len(str)) == 0, i);
		const unsigned int lookup_header_fields[] = {
			cache_fields[TEST_FIELD_HEADER2].idx,
			cache_fields[TEST_FIELD_HEADER1].idx,
		};
		str_truncate(str, 0);
		test_assert_idx(mail_cache_lookup_headers(cache_view, str, 1,
			lookup_header_fields,
			N_ELEMENTS(lookup_header_fields)) == 1, i);
		test_assert_strcmp(str_c(str), "123\nfoo\n456\nbar\n");

		if (trans == NULL)
			break;

		/* add more bitmask data within the same transaction */
		uint8_t bitmask_add[4] = { 0x20, 0x20, 0x20, 0x20 };
		for (unsigned int j = 0; j < sizeof(bitmask_data); j++)
			bitmask_data[j] |= bitmask_add[j];
		mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_BITMASK].idx,
			       bitmask_add, sizeof(bitmask_add));
		/* check that we can still read it */
		str_truncate(str, 0);
		test_assert_idx(mail_cache_lookup_field(cache_view, str, 1,
			cache_fields[TEST_FIELD_BITMASK].idx) == 1, i);
		test_assert_idx(str_len(str) == sizeof(bitmask_data) &&
			memcmp(str_data(str), bitmask_data, str_len(str)) == 0, i);

		/* commit the transaction and lookup the fields again */
		test_assert(mail_index_transaction_commit(&trans) == 0);
	}

	/* add more bitmask data in separate transactions */
	for (unsigned int i = 0; i < 4; i++) {
		uint8_t bitmask_add[4] = { 0, 0, 0, 0 };
		bitmask_add[i] = 0x40;
		bitmask_data[i] |= 0x40;

		trans = mail_index_transaction_begin(ctx.view, 0);
		cache_trans = mail_cache_get_transaction(cache_view, trans);
		mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_BITMASK].idx,
			       bitmask_add, sizeof(bitmask_add));
		test_assert(mail_index_transaction_commit(&trans) == 0);
	}

	/* verify that bitmask is still as expected */
	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
		cache_fields[TEST_FIELD_BITMASK].idx) == 1);
	test_assert(str_len(str) == sizeof(bitmask_data) &&
		    memcmp(str_data(str), bitmask_data, str_len(str)) == 0);

	/* verify that bitmask is still as expected after purging */
	test_assert(mail_cache_purge(ctx.cache, UINT32_MAX, "test") == 0);
	test_mail_cache_view_sync(&ctx);

	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
		cache_fields[TEST_FIELD_BITMASK].idx) == 1);
	test_assert(str_len(str) == sizeof(bitmask_data) &&
		    memcmp(str_data(str), bitmask_data, str_len(str)) == 0);

	test_assert(test_mail_cache_get_purge_count(&ctx) == 1);
	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_record_max_size_int(unsigned int field3_size)
{
	const struct mail_index_optimization_settings optimization_set = {
		.cache = {
			/* lets assume we can write 2 cache fields,
			   each containing 8 bytes */
			.record_max_size = sizeof(struct mail_cache_record) +
				2 * (sizeof(uint32_t) + /* field_idx */
				     sizeof(uint32_t) + /* data_size */
				     8), /* content max length */
		},
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;
	string_t *str = t_str_new(16);

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_index_set_optimization_settings(ctx.index, &optimization_set);

	/* Add the first cache field. In a chain of cache records each one
	   has independent max size. Although this isn't really ideal, because
	   purging merges them and drops the records entirely if the combined
	   length is too large. But for now test least test what is
	   implemented. */
	test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, "12345678");

	/* add the other field(s) */
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);
	mail_cache_add(cache_trans, 1, ctx.cache_field2.idx, "abcdefgh", 8);
	if (field3_size > 0)
		mail_cache_add(cache_trans, 1, ctx.cache_field3.idx, "ijklmnopq", field3_size);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_cache_view_close(&cache_view);

	/* make sure all the fields are visible */
	test_mail_cache_view_sync(&ctx);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field.idx) == 1);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field2.idx) == 1);
	if (field3_size == 8) {
		test_assert(mail_cache_lookup_field(cache_view, str, 1,
						    ctx.cache_field3.idx) == 1);
		test_assert_strcmp(str_c(str), "12345678abcdefghijklmnop");
	} else {
		test_assert_strcmp(str_c(str), "12345678abcdefgh");
	}
	mail_cache_view_close(&cache_view);
	test_assert(test_mail_cache_get_purge_count(&ctx) == 0);

	/* if there are 3 fields, purging realizes that the record is too
	   large and drops it */
	test_assert(mail_cache_purge(ctx.cache, UINT32_MAX, "test") == 0);
	test_assert(mail_cache_reopen(ctx.cache) == 1);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	if (field3_size == 8) {
		/* test that none of the fields are in cache */
		test_assert(mail_cache_lookup_field(cache_view, str, 1,
						    ctx.cache_field.idx) == 0);
		test_assert(mail_cache_lookup_field(cache_view, str, 1,
						    ctx.cache_field2.idx) == 0);
		test_assert(mail_cache_lookup_field(cache_view, str, 1,
						    ctx.cache_field3.idx) == 0);
	} else {
		str_truncate(str, 0);
		test_assert(mail_cache_lookup_field(cache_view, str, 1,
						    ctx.cache_field.idx) == 1);
		test_assert(mail_cache_lookup_field(cache_view, str, 1,
						    ctx.cache_field2.idx) == 1);
		test_assert_strcmp(str_c(str), "12345678abcdefgh");
	}
	mail_cache_view_close(&cache_view);
	test_assert(test_mail_cache_get_purge_count(&ctx) == 1);

	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
}

static void test_mail_cache_record_max_size(void)
{
	test_begin("mail cache record max size");
	test_mail_cache_record_max_size_int(0);
	test_end();
}

static void test_mail_cache_record_max_size2(void)
{
	test_begin("mail cache record max size (2)");
	test_mail_cache_record_max_size_int(8);
	test_end();
}

static void test_mail_cache_record_max_size3(void)
{
	test_begin("mail cache record max size (3)");
	test_mail_cache_record_max_size_int(9);
	test_end();
}

static void test_mail_cache_record_max_size4(void)
{
	const struct mail_index_optimization_settings optimization_set = {
		.cache = {
			.record_max_size = sizeof(struct mail_cache_record) +
				sizeof(uint32_t) + /* field_idx */
				sizeof(uint32_t) + /* data_size */
				8, /* content max length */
		},
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;
	string_t *str = t_str_new(16);

	test_begin("mail cache record max size (4)");
	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_index_set_optimization_settings(ctx.index, &optimization_set);

	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);
	mail_cache_add(cache_trans, 1, ctx.cache_field.idx, "123456789", 9);
	mail_cache_add(cache_trans, 2, ctx.cache_field.idx, "123456789", 9);
	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_cache_view_close(&cache_view);

	/* make sure none of the fields are visible */
	test_mail_cache_view_sync(&ctx);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field.idx) == 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 2,
					    ctx.cache_field.idx) == 0);
	mail_cache_view_close(&cache_view);
	test_assert(ctx.cache->hdr == NULL); /* never created */

	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_add_decisions(void)
{
	struct mail_cache_field cache_fields[TEST_FIELD_COUNT];
	enum mail_cache_decision_type expected_decisions[TEST_FIELD_COUNT];
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;
	unsigned int i;

	test_begin("mail cache add decisions");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	memcpy(cache_fields, decision_cache_fields, sizeof(cache_fields));
	mail_cache_register_fields(ctx.cache, cache_fields, TEST_FIELD_COUNT,
				   unsafe_data_stack_pool);
	for (i = 0; i < TEST_FIELD_COUNT; i++)
		expected_decisions[i] = cache_fields[i].decision;

	/* create the initial cache file */
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_assert(mail_cache_purge(ctx.cache, UINT32_MAX, "test") == 0);

	/* check that decisions haven't changed */
	for (i = 0; i < TEST_FIELD_COUNT; i++)
		test_assert_idx(ctx.cache->fields[cache_fields[i].idx].field.decision == expected_decisions[i], i);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);

	/* test that when cache decisions are disabled, it doesn't affect the
	   NO state change */
	mail_cache_view_update_cache_decisions(cache_view, FALSE);
	mail_cache_add(cache_trans, 2, cache_fields[TEST_FIELD_NO].idx, "bar", 3);
	mail_cache_view_update_cache_decisions(cache_view, TRUE);
	test_assert(ctx.cache->fields[cache_fields[TEST_FIELD_NO].idx].field.decision == MAIL_CACHE_DECISION_NO);

	/* add a cache field of each type */
	for (i = 0; i < TEST_FIELD_COUNT; i++)
		mail_cache_add(cache_trans, 1, cache_fields[i].idx, "foo", 3);
	/* quick check before commit that the state is as expected */
	test_assert(ctx.cache->fields[cache_fields[TEST_FIELD_NO].idx].field.decision == MAIL_CACHE_DECISION_TEMP);
	test_assert(ctx.cache->fields[cache_fields[TEST_FIELD_NO].idx].decision_dirty);
	test_assert(ctx.cache->fields[cache_fields[TEST_FIELD_NO].idx].uid_highwater == 1);

	test_assert(mail_index_transaction_commit(&trans) == 0);
	mail_cache_view_close(&cache_view);

	/* verify the state: NO state becomes TEMP, others are unchanged */
	expected_decisions[TEST_FIELD_NO] = MAIL_CACHE_DECISION_TEMP;
	test_assert(!ctx.cache->field_header_write_pending);
	for (i = 0; i < TEST_FIELD_COUNT; i++) {
		const struct mail_cache_field_private *priv =
			&ctx.cache->fields[cache_fields[i].idx];
		test_assert_idx(priv->field.decision == expected_decisions[i], i);
		test_assert_idx(!priv->decision_dirty, i);
		uint32_t uid_highwater = priv->uid_highwater;
		if (i != TEST_FIELD_NO_FORCED)
			test_assert_idx(uid_highwater == 1, i);
		else
			test_assert_idx(uid_highwater == 0, i);
	}

	test_assert(test_mail_cache_get_purge_count(&ctx) == 0);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_lookup_decisions_int(bool header_lookups)
{
	struct mail_cache_field cache_fields[TEST_FIELD_COUNT];
	enum mail_cache_decision_type expected_decisions[TEST_FIELD_COUNT];
	uint32_t expected_uid_highwater[TEST_FIELD_COUNT];
	time_t expected_last_used[TEST_FIELD_COUNT];
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	unsigned int i;
	string_t *str = t_str_new(16);

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	/* create the initial mails and the cache file */
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_assert(mail_cache_purge(ctx.cache, UINT32_MAX, "test") == 0);

	/* register fields after the initial purge create the cache */
	memcpy(cache_fields, decision_cache_fields, sizeof(cache_fields));
	mail_cache_register_fields(ctx.cache, cache_fields, TEST_FIELD_COUNT,
				   unsafe_data_stack_pool);
	for (i = 0; i < TEST_FIELD_COUNT; i++) {
		expected_decisions[i] = cache_fields[i].decision;
		expected_uid_highwater[i] = 0;
	}

	/* day_first_uid[7] is used to determine which mails are "old" and
	   which mails are "new". [7] is the first "new" mail. */
	test_mail_cache_update_day_first_uid7(&ctx, 2);

	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);

	/* test that nothing changes when cache decision updates are disabled */
	mail_cache_view_update_cache_decisions(cache_view, FALSE);
	for (i = 0; i < TEST_FIELD_COUNT; i++) T_BEGIN {
		const struct mail_cache_field_private *priv =
			&ctx.cache->fields[cache_fields[i].idx];
		if (!header_lookups) {
			test_assert_idx(mail_cache_lookup_field(cache_view,
				str, 1, cache_fields[i].idx) == 0, i);
		} else {
			/* it's a bit wrong to lookup headers using a STRING
			   type cache field, but this is simpler and at least
			   currently there's no assert for it.. */
			test_assert_idx(mail_cache_lookup_headers(cache_view,
				str, 2, &cache_fields[i].idx, 1) == 0, i);
		}
		test_assert_idx(priv->field.decision == expected_decisions[i], i);
		test_assert_idx(!priv->decision_dirty, i);
		test_assert_idx(priv->uid_highwater == 0, i);
		test_assert_idx(priv->field.last_used == 0, i);
	} T_END;
	test_assert(!ctx.cache->field_header_write_pending);
	mail_cache_view_update_cache_decisions(cache_view, TRUE);

	/* set cache fields for the first "new" mail (seq/UID 2) */
	ioloop_time = 123456789;
	for (i = 0; i < TEST_FIELD_COUNT; i++) T_BEGIN {
		const struct mail_cache_field_private *priv =
			&ctx.cache->fields[cache_fields[i].idx];

		time_t prev_last_used = priv->field.last_used;
		ioloop_time++;
		if (!header_lookups) {
			test_assert_idx(mail_cache_lookup_field(cache_view,
				str, 2, cache_fields[i].idx) == 0, i);
		} else {
			test_assert_idx(mail_cache_lookup_headers(cache_view,
				str, 2, &cache_fields[i].idx, 1) == 0, i);
		}
		expected_last_used[i] = ioloop_time;
		switch (i) {
		case TEST_FIELD_NO_FORCED:
			expected_last_used[i] = 0;
			/* fall through */
		case TEST_FIELD_NO:
			/* Note that just doing a cache lookup won't change
			   caching decision. Higher level code needs to figure
			   out itself if it wants the field to become cached.
			   This happens only by calling mail_cache_add(). */
			break;
		case TEST_FIELD_TEMP:
			/* Note that uid_highwater isn't permanently saved to
			   the cache file. It's used only within a single
			   session. */
			expected_uid_highwater[i] = 2;
			break;
		case TEST_FIELD_YES:
			/* YES decision doesn't change last_used until the
			   cache decision has been confirmed again. */
			expected_last_used[i] = prev_last_used;
			expected_uid_highwater[i] = 2;
			break;
		}
		test_assert_idx(priv->field.decision == expected_decisions[i], i);
		test_assert_idx(priv->uid_highwater == expected_uid_highwater[i], i);
		test_assert_idx(priv->field.last_used == expected_last_used[i], i);
		test_assert_idx(!priv->decision_dirty, i);
	} T_END;
	test_assert(!ctx.cache->field_header_write_pending);

	test_assert(mail_index_transaction_commit(&trans) == 0);

	/* test that after commit and reopening the decisions are still the
	   same. */
	test_assert(mail_cache_reopen(ctx.cache) == 1);
	for (i = 0; i < TEST_FIELD_COUNT; i++) {
		const struct mail_cache_field_private *priv =
			&ctx.cache->fields[cache_fields[i].idx];
		test_assert_idx(priv->field.decision == expected_decisions[i], i);
		test_assert_idx(priv->uid_highwater == expected_uid_highwater[i], i);
		test_assert_idx(priv->field.last_used == expected_last_used[i], i);
		test_assert_idx(!priv->decision_dirty, i);
	}

	/* update the day_first_uid so all mails are now "old" */
	test_mail_cache_update_day_first_uid7(&ctx, 4);

	for (uint32_t seq = 2; seq >= 1; seq--) {
		/* Reading a 3rd mail, which is also now "old". It causes
		   TEMP -> YES cache decision (don't read backwards yet,
		   that's a separate test). */
		expected_decisions[TEST_FIELD_TEMP] = MAIL_CACHE_DECISION_YES;
		for (i = 0; i < TEST_FIELD_COUNT; i++) T_BEGIN {
			const struct mail_cache_field_private *priv =
				&ctx.cache->fields[cache_fields[i].idx];

			/* Keep increasing ioloop_time just to make sure that
			   last_used doesn't change. (It changes only once per
			   24h) */
			ioloop_time++;
			if (!header_lookups) {
				test_assert_idx(mail_cache_lookup_field(
					cache_view, str, seq,
					cache_fields[i].idx) == 0, i);
			} else {
				test_assert_idx(mail_cache_lookup_headers(
					cache_view, str, seq,
					&cache_fields[i].idx, 1) == 0, i);
			}
			if (i == TEST_FIELD_YES && seq == 2) {
				/* YES decision is confirmed now. The last_used
				   timestamp was updated for the first old
				   mail. */
				expected_last_used[i] = ioloop_time;
			}
			test_assert_idx(priv->field.decision == expected_decisions[i], i);
			test_assert_idx(priv->uid_highwater == expected_uid_highwater[i], i);
			test_assert_idx(priv->field.last_used == expected_last_used[i], i);
			test_assert_idx(priv->decision_dirty == (i == TEST_FIELD_TEMP), i);
		} T_END;
		/* restore caching decision */
		ctx.cache->fields[cache_fields[TEST_FIELD_TEMP].idx].field.decision =
			MAIL_CACHE_DECISION_TEMP;
		/* reading mails backwards also causes TEMP -> YES cache
		   decision, even if all mails are "new" */
		test_mail_cache_update_day_first_uid7(&ctx, 1);
	}

	test_assert(test_mail_cache_get_purge_count(&ctx) == 0);
	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
}

static void test_mail_cache_lookup_decisions(void)
{
	test_begin("mail cache lookup decisions");
	test_mail_cache_lookup_decisions_int(FALSE);
	test_end();
}

static void test_mail_cache_lookup_decisions2(void)
{
	test_begin("mail cache lookup decisions (2)");
	test_mail_cache_lookup_decisions_int(TRUE);
	test_end();
}

static void test_mail_cache_in_memory(void)
{
	const struct mail_index_optimization_settings optimization_set = {
		.cache = {
			.record_max_size = MAIL_CACHE_MAX_WRITE_BUFFER*2,
		},
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index *index;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;

	test_begin("mail cache add in-memory");

	index = mail_index_alloc(NULL, NULL, "(in-memory)");
	test_assert(mail_index_open_or_create(index, MAIL_INDEX_OPEN_FLAG_CREATE) == 1);
	test_mail_cache_init(index, &ctx);
	mail_index_set_optimization_settings(ctx.index, &optimization_set);
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);

	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);

	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);

	size_t blob_size = 1024*130;
	char *blob = i_malloc(blob_size);
	memset(blob, 'x', blob_size);
	mail_cache_add(cache_trans, 1, ctx.cache_field.idx, blob, blob_size);
	mail_cache_add(cache_trans, 1, ctx.cache_field2.idx, "foo1", 4);
	mail_cache_add(cache_trans, 2, ctx.cache_field2.idx, "foo2", 4);

	/* all fields are still available */
	string_t *str = str_new(default_pool, blob_size + 1024);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field.idx) == 1);
	test_assert(str_len(str) == blob_size);
	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field2.idx) == 1);
	test_assert_strcmp(str_c(str), "foo1");
	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 2,
					    ctx.cache_field2.idx) == 1);
	test_assert_strcmp(str_c(str), "foo2");

	/* adding a second blob grows memory usage beyond
	   MAIL_CACHE_MAX_WRITE_BUFFER and frees the first cached mail
	   entirely (although in theory it could drop just the big blob) */
	mail_cache_add(cache_trans, 2, ctx.cache_field.idx, blob, blob_size);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field.idx) == 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field2.idx) == 0);
	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 2,
					    ctx.cache_field.idx) == 1);
	test_assert(str_len(str) == blob_size);
	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 2,
					    ctx.cache_field2.idx) == 1);
	test_assert_strcmp(str_c(str), "foo2");

	test_assert(mail_index_transaction_commit(&trans) == 0);

	str_free(&str);
	i_free(blob);

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_header_corruption(void)
{
	struct mail_cache_field header_field = {
		.name = "header1",
		.type = MAIL_CACHE_FIELD_HEADER,
		.decision = MAIL_CACHE_DECISION_YES,
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;
	string_t *str = t_str_new(16);
	unsigned char header_data[sizeof(uint32_t) + 3];
	uint32_t line_num = 1;

	test_begin("mail cache header corruption");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_cache_register_fields(ctx.cache, &header_field, 1,
				   unsafe_data_stack_pool);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);

	/* { line_num, "abc" } - the line numbers are missing the terminating
	   0 and the field size isn't 32bit aligned, so the headers would be
	   read from past the end of the field. */
	memcpy(header_data, &line_num, sizeof(line_num));
	memcpy(header_data + sizeof(line_num), "abc", 3);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);
	mail_cache_add(cache_trans, 1, header_field.idx,
		       header_data, sizeof(header_data));
	test_assert(mail_index_transaction_commit(&trans) == 0);

	const unsigned int lookup_fields[] = { header_field.idx };
	test_expect_error_string("header field has no line number terminator");
	test_assert(mail_cache_lookup_headers(cache_view, str, 1,
					      lookup_fields,
					      N_ELEMENTS(lookup_fields)) == -1);
	test_expect_no_more_errors();

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_size_corruption(void)
{
	struct test_mail_cache_ctx ctx;
	struct mail_cache_view *cache_view;
	struct mail_cache_lookup_iterate_ctx iter;
	struct mail_cache_iterate_field field;

	test_begin("mail cache size corruption");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, "12345678");
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);

	/* lookup the added cache field */
	mail_cache_lookup_iter_init(cache_view, 1, &iter);
	test_assert(iter.offset > 0);

	uoff_t size_offset = iter.offset +
		offsetof(struct mail_cache_record, size);
	uint32_t new_size = 0x10000000;
	test_assert(pwrite_full(ctx.cache->fd, &new_size, sizeof(new_size),
				size_offset) == 0);
	test_expect_error_string("record points outside file");
	test_assert(mail_cache_lookup_iter_next(&iter, &field) == -1);
	test_expect_no_more_errors();

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_duplicate_fields(void)
{
	enum {
		TEST_FIELD_FIXED,
	};
	struct mail_cache_field cache_fields[] = {
		{
			.name = "fixed",
			.type = MAIL_CACHE_FIELD_FIXED_SIZE,
			.field_size = 4,
			.decision = MAIL_CACHE_DECISION_YES,
		},
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;

	test_begin("mail cache duplicate fields");
	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_cache_register_fields(ctx.cache, cache_fields,
				   N_ELEMENTS(cache_fields),
				   unsafe_data_stack_pool);

	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);

	/* add the cache fields */
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);

	const uint8_t fixed_data[] = { 0x12, 0x34, 0x56, 0x78 };
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_FIXED].idx,
		       fixed_data, sizeof(fixed_data));

	test_assert(mail_index_transaction_commit(&trans) == 0);

	struct stat st;
	stat(ctx.cache->filepath, &st);
	off_t cache_size = st.st_size;

	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);
	mail_cache_add(cache_trans, 1, cache_fields[TEST_FIELD_FIXED].idx,
		       fixed_data, sizeof(fixed_data));
	test_assert(mail_index_transaction_commit(&trans) == 0);

	stat(ctx.cache->filepath, &st);
	test_assert(cache_size == st.st_size);

	test_mail_cache_view_sync(&ctx);
	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_size_within_prefetch_corruption(void)
{
	static const enum mail_index_open_flags open_flags[] = {
		0,
		MAIL_INDEX_OPEN_FLAG_MMAP_DISABLE,
		MAIL_INDEX_OPEN_FLAG_SAVEONLY,
	};

	test_begin("mail cache size corruption within prefetch");
	for (unsigned int i = 0; i < N_ELEMENTS(open_flags); i++) {
		struct test_mail_cache_ctx ctx;
		struct mail_index *index;
		struct mail_cache_view *cache_view;
		struct mail_cache_lookup_iterate_ctx iter;
		struct mail_cache_iterate_field field;
		int ret;

		/* Create index and write one mail with cached data */
		test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
		test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, "12345678");
		test_mail_cache_deinit(&ctx);

		/* Reopen with the target mapping mode (mmap / file_cache / pread) */
		index = mail_index_alloc(NULL, test_mail_index_get_dir(),
					 "test.dovecot.index");
		test_assert_idx(mail_index_open_or_create(
			index, MAIL_INDEX_OPEN_FLAG_CREATE | open_flags[i]) == 0, i);
		test_mail_cache_init(index, &ctx);
		cache_view = mail_cache_view_open(ctx.cache, ctx.view);

		mail_cache_lookup_iter_init(cache_view, 1, &iter);
		test_assert_idx(iter.offset > 0, i);

		/* Corrupt rec->size to CACHE_PREFETCH (4096), which is <=
		   CACHE_PREFETCH so the second mail_cache_map() is skipped,
		   yet extends well past the end of the cache file and the
		   underlying heap/mmap buffer. */
		uoff_t size_offset = iter.offset +
			offsetof(struct mail_cache_record, size);
		uint32_t new_size = 4096;
		test_assert_idx(pwrite_full(ctx.cache->fd, &new_size,
					    sizeof(new_size), size_offset) == 0, i);

		/* Force re-read from disk in all mapping modes */
		if (ctx.cache->read_buf != NULL)
			buffer_set_used_size(ctx.cache->read_buf, 0);
		if (ctx.cache->file_cache != NULL) {
			file_cache_invalidate(ctx.cache->file_cache,
					      iter.offset, sizeof(new_size) +
					      sizeof(struct mail_cache_record));
		}

		test_expect_error_string("record points outside file");
		while ((ret = mail_cache_lookup_iter_next(&iter, &field)) > 0) ;
		test_assert_idx(ret == -1, i);
		test_expect_no_more_errors();

		mail_cache_view_close(&cache_view);
		test_mail_cache_deinit(&ctx);
		test_mail_index_delete();
	}
	test_end();
}

static void test_mail_cache_unaligned_record_size(void)
{
	struct test_mail_cache_ctx ctx;
	struct mail_cache_view *cache_view;
	struct mail_cache_lookup_iterate_ctx iter;
	struct mail_cache_iterate_field field;

	test_begin("mail cache unaligned record size");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, "12345678");
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);

	mail_cache_lookup_iter_init(cache_view, 1, &iter);
	test_assert(iter.offset > 0);

	uoff_t size_offset = iter.offset +
		offsetof(struct mail_cache_record, size);
	uint32_t bad_size = sizeof(struct mail_cache_record) + 1;
	test_assert(pwrite_full(ctx.cache->fd, &bad_size, sizeof(bad_size),
				size_offset) == 0);

	test_expect_error_string("invalid record size");
	test_assert(mail_cache_lookup_iter_next(&iter, &field) == -1);
	test_expect_no_more_errors();

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_truncated_file_lookup(void)
{
	struct test_mail_cache_ctx ctx;
	struct mail_cache_view *cache_view;
	struct mail_cache_lookup_iterate_ctx iter;
	struct mail_cache_iterate_field field;
	string_t *str = t_str_new(16);

	test_begin("mail cache truncated file lookup");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, "12345678");
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);

	/* Perform a normal lookup so the cache is mapped past iter.offset. */
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field.idx) == 1);
	mail_cache_lookup_iter_init(cache_view, 1, &iter);
	test_assert(iter.offset > 0);
	test_assert(ctx.cache->mmap_length >=
		    iter.offset + sizeof(struct mail_cache_record));

	/* Truncate the backing file right before the record offset so that
	   mail_cache_map() returns 0 with *data_r = NULL while mmap_length
	   still holds the older larger size. */
	test_assert(ftruncate(ctx.cache->fd, iter.offset) == 0);

	test_expect_error_string("record points outside file");
	test_assert(mail_cache_lookup_iter_next(&iter, &field) == -1);
	test_expect_no_more_errors();

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_header_lookup_edge_cases(void)
{
	struct mail_cache_field header_fields[] = {
		{
			.name = "hdr.highline",
			.type = MAIL_CACHE_FIELD_HEADER,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "hdr.lowline",
			.type = MAIL_CACHE_FIELD_HEADER,
			.decision = MAIL_CACHE_DECISION_YES,
		},
		{
			.name = "hdr.emptydata",
			.type = MAIL_CACHE_FIELD_HEADER,
			.decision = MAIL_CACHE_DECISION_YES,
		},
	};
	struct test_mail_cache_ctx ctx;
	struct mail_index_transaction *trans;
	struct mail_cache_view *cache_view;
	struct mail_cache_transaction_ctx *cache_trans;
	string_t *str = t_str_new(32);

	test_begin("mail cache header lookup edge cases");

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	mail_cache_register_fields(ctx.cache, header_fields,
				   N_ELEMENTS(header_fields),
				   unsafe_data_stack_pool);
	test_mail_cache_add_mail(&ctx, UINT_MAX, NULL);

	cache_view = mail_cache_view_open(ctx.cache, ctx.view);
	trans = mail_index_transaction_begin(ctx.view, 0);
	cache_trans = mail_cache_get_transaction(cache_view, trans);

	/* 1) High uint32_t line_num (0x80000000) vs 1: subtracting as signed
	   int overflows and produces inverted sort order. */
	struct {
		uint32_t line;
		uint32_t end_of_lines;
		char text[4] ATTR_NONSTRING;
	} hdr_high = {
		.line = 0x80000000U,
		.end_of_lines = 0,
		.text = "HI:\n",
	}, hdr_low = {
		.line = 1,
		.end_of_lines = 0,
		.text = "LO:\n",
	};
	mail_cache_add(cache_trans, 1, header_fields[0].idx,
		       &hdr_high, sizeof(hdr_high));
	mail_cache_add(cache_trans, 1, header_fields[1].idx,
		       &hdr_low, sizeof(hdr_low));

	/* 2) Line number present, but 0 bytes of header data: hdr_data->data
	   is NULL with data_size == 0. */
	const uint32_t empty_data_hdr[] = { 2, 0 };
	mail_cache_add(cache_trans, 1, header_fields[2].idx,
		       empty_data_hdr, sizeof(empty_data_hdr));
	test_assert(mail_index_transaction_commit(&trans) == 0);

	const unsigned int lookup_fields[] = {
		header_fields[0].idx,
		header_fields[1].idx,
		header_fields[2].idx,
	};
	test_assert(mail_cache_lookup_headers(cache_view, str, 1,
					      lookup_fields,
					      N_ELEMENTS(lookup_fields)) == 1);
	test_assert_strcmp(str_c(str), "LO:\nHI:\n");

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

static void test_mail_cache_large_record_mmap_disable(void)
{
	struct test_mail_cache_ctx ctx;
	struct mail_index *index;
	struct mail_cache_view *cache_view;
	string_t *str = t_str_new(40000);
	char *large_val;

	test_begin("mail cache large record lookup with mmap_disable");

	/* Write a >CACHE_PREFETCH record (mail 1) followed by a later record
	   (mail 2) so reading mail 2 advances file_cache's read_highwater past
	   mail 1 without populating mail 1's middle pages. */
	large_val = t_malloc_no0(40000);
	memset(large_val, 'A', 39999);
	large_val[39999] = '\0';

	test_mail_cache_init(test_mail_index_init(TRUE), &ctx);
	test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, large_val);
	test_mail_cache_add_mail(&ctx, ctx.cache_field.idx, "TAIL");
	test_mail_cache_deinit(&ctx);

	index = mail_index_alloc(NULL, test_mail_index_get_dir(),
				 "test.dovecot.index");
	test_assert(mail_index_open_or_create(
		index, MAIL_INDEX_OPEN_FLAG_CREATE |
		MAIL_INDEX_OPEN_FLAG_MMAP_DISABLE) == 0);
	test_mail_cache_init(index, &ctx);
	cache_view = mail_cache_view_open(ctx.cache, ctx.view);

	/* Read mail 2 first to advance cache->mmap_length / read_highwater */
	test_assert(mail_cache_lookup_field(cache_view, str, 2,
					    ctx.cache_field.idx) == 1);
	test_assert_strcmp(str_c(str), "TAIL");

	/* Now read mail 1: must map all pages past CACHE_PREFETCH, not NULs */
	str_truncate(str, 0);
	test_assert(mail_cache_lookup_field(cache_view, str, 1,
					    ctx.cache_field.idx) == 1);
	test_assert(str_len(str) == 39999);
	test_assert(memcmp(str_data(str), large_val, 39999) == 0);

	mail_cache_view_close(&cache_view);
	test_mail_cache_deinit(&ctx);
	test_mail_index_delete();
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_mail_cache_fields,
		test_mail_cache_record_max_size,
		test_mail_cache_record_max_size2,
		test_mail_cache_record_max_size3,
		test_mail_cache_record_max_size4,
		test_mail_cache_add_decisions,
		test_mail_cache_lookup_decisions,
		test_mail_cache_lookup_decisions2,
		test_mail_cache_in_memory,
		test_mail_cache_header_corruption,
		test_mail_cache_size_corruption,
		test_mail_cache_duplicate_fields,
		test_mail_cache_size_within_prefetch_corruption,
		test_mail_cache_unaligned_record_size,
		test_mail_cache_truncated_file_lookup,
		test_mail_cache_header_lookup_edge_cases,
		test_mail_cache_large_record_mmap_disable,
		NULL
	};
	test_dir_init("mail-cache");
	return test_run(test_functions);
}
