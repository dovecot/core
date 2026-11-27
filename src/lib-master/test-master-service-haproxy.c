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
	/* NULL means cert_common_name must be unset, "" that it is empty */
	const char *cn;
	/* PP2_CLIENT_SSL is set in the client byte */
	bool ssl;
	/* The certificate counts as verified, so the common name sub-TLV is
	   parsed instead of skipped. */
	bool ssl_client_cert;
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
		{ .name = "ssl common name",
		  TLV("\x20\x00\x0d" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x05" "alice"),
		  .cn = "alice", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "empty ssl common name",
		  TLV("\x20\x00\x08" "\x07\x00\x00\x00\x00" "\x22\x00\x00"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name followed by empty common name",
		  TLV("\x20\x00\x10" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x05" "alice" "\x22\x00\x00"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with trailing NUL",
		  TLV("\x20\x00\x0e" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x06" "alice" "\x00"),
		  .cn = "alice", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with two trailing NULs",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "alice" "\x00\x00"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name of a single NUL",
		  TLV("\x20\x00\x09" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x01" "\x00"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name starting with NUL",
		  TLV("\x20\x00\x0e" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x06" "\x00" "alice"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with embedded NUL",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "alice" "\x00" "x"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name that looks like a DN",
		  TLV("\x20\x00\x10" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x08" "CN=alice"),
		  .cn = "CN=alice", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with space",
		  TLV("\x20\x00\x13" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x0b" "Alice Smith"),
		  .cn = "Alice Smith", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with UTF-8",
		  TLV("\x20\x00\x0d" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x05" "Jos" "\xc3\xa9"),
		  .cn = "Jos" "\xc3\xa9", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with the last C1 control character",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "alice" "\xc2\x9f"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with no-break space",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "alice" "\xc2\xa0"),
		  .cn = "alice" "\xc2\xa0", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with non-NFC UTF-8 is not normalized",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "\xe2\x84\xaa" "evin"),
		  .cn = "\xe2\x84\xaa" "evin", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with invalid UTF-8",
		  TLV("\x20\x00\x0e" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x06" "alice" "\xff"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with truncated UTF-8",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "alice" "\xe4\xb8"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with control character",
		  TLV("\x20\x00\x0e" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x06" "alice" "\x01"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with the last C0 control character",
		  TLV("\x20\x00\x0e" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x06" "alice" "\x1f"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with DEL",
		  TLV("\x20\x00\x0e" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x06" "alice" "\x7f"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl common name with C1 control character",
		  TLV("\x20\x00\x0f" "\x07\x00\x00\x00\x00"
		      "\x22\x00\x07" "alice" "\xc2\x85"),
		  .cn = "", .ssl = TRUE, .ssl_client_cert = TRUE },
		{ .name = "ssl without common name",
		  TLV("\x20\x00\x05" "\x07\x00\x00\x00\x00"),
		  .ssl = TRUE, .ssl_client_cert = TRUE },
		/* A resumed session has PP2_CLIENT_CERT_SESS without
		   PP2_CLIENT_CERT_CONN. */
		{ .name = "ssl common name of a resumed session",
		  TLV("\x20\x00\x0d" "\x05\x00\x00\x00\x00"
		      "\x22\x00\x05" "alice"),
		  .cn = "alice", .ssl = TRUE, .ssl_client_cert = TRUE },
		/* HAProxy always sets PP2_CLIENT_SSL, but the common name must
		   not depend on it. */
		{ .name = "ssl common name without the SSL flag",
		  TLV("\x20\x00\x0d" "\x06\x00\x00\x00\x00"
		      "\x22\x00\x05" "alice"),
		  .cn = "alice", .ssl_client_cert = TRUE },
		{ .name = "unverified ssl common name is skipped",
		  TLV("\x20\x00\x0d" "\x07\x00\x00\x00\x01"
		      "\x22\x00\x05" "alice"),
		  .ssl = TRUE },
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
		test_assert_cmp_idx(conn.haproxy.ssl, ==, test->ssl, i);
		test_assert_cmp_idx(conn.haproxy.ssl_client_cert, ==,
				    test->ssl_client_cert, i);
		test_assert_strcmp_idx(conn.haproxy.cert_common_name,
				       test->cn, i);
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
