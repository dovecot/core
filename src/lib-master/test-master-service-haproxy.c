/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "test-common.h"
#include "master-service-haproxy-private.h"

struct tlv_test {
	const char *name;
	const unsigned char *data;
	size_t size;
	int ret;
	/* NULL means alpn must be unset and alpn_size 0 */
	const char *alpn;
	const char *error;
};

#define TLV(str) .data = (const unsigned char *)(str), .size = sizeof(str) - 1

static void test_master_service_haproxy_tlv(void)
{
	static const struct tlv_test tests[] = {
		{ .name = "alpn",
		  TLV("\x01\x00\x04" "imap"),
		  .alpn = "imap" },
		{ .name = "empty alpn",
		  TLV("\x01\x00\x00") },
		{ .name = "alpn followed by empty alpn",
		  TLV("\x01\x00\x04" "imap" "\x01\x00\x00") },
		{ .name = "empty alpn followed by alpn",
		  TLV("\x01\x00\x00" "\x01\x00\x04" "imap"),
		  .alpn = "imap" },
	};

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		const struct tlv_test *test = &tests[i];
		struct master_service_connection conn;
		struct event *event = event_create(NULL);
		const char *error = NULL;
		pool_t pool;

		test_begin(t_strdup_printf("haproxy tlv %s", test->name));
		i_zero(&conn);
		pool = pool_alloconly_create("test haproxy conn", 256);

		test_assert_cmp_idx(master_service_haproxy_parse_tlv(pool, event,
			&conn, test->data, test->size, &error), ==, test->ret, i);
		if (test->alpn == NULL) {
			test_assert_idx(conn.haproxy.alpn == NULL, i);
			test_assert_ucmp_idx(conn.haproxy.alpn_size, ==, 0, i);
		} else {
			test_assert_ucmp_idx(conn.haproxy.alpn_size, ==,
					     strlen(test->alpn), i);
			test_assert_idx(conn.haproxy.alpn != NULL &&
					memcmp(conn.haproxy.alpn, test->alpn,
					       strlen(test->alpn)) == 0, i);
		}
		test_assert_strcmp_idx(error, test->error, i);

		event_unref(&event);
		pool_unref(&pool);
		test_end();
	} T_END;
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_master_service_haproxy_tlv,
		NULL
	};
	return test_run(test_functions);
}
