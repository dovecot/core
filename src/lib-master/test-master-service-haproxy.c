/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "buffer.h"
#include "write-full.h"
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
	/* NULL means hostname must be unset */
	const char *hostname;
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
		{ .name = "alpn with trailing NUL",
		  TLV("\x01\x00\x05" "imap" "\x00"),
		  .ret = -1,
		  .error = "get_tlv(1) failed: Invalid characters in value" },
		{ .name = "alpn with embedded NUL",
		  TLV("\x01\x00\x08" "imap" "\x00" "xyz"),
		  .ret = -1,
		  .error = "get_tlv(1) failed: Invalid characters in value" },
		{ .name = "empty authority",
		  TLV("\x02\x00\x00"),
		  .ret = -1,
		  .error = "get_tlv(2) failed: Invalid characters in value" },
		{ .name = "authority",
		  TLV("\x02\x00\x09" "a.example"),
		  .hostname = "a.example" },
		{ .name = "authority with embedded NUL",
		  TLV("\x02\x00\x0e" "a.example" "\x00" "junk"),
		  .ret = -1,
		  .error = "get_tlv(2) failed: Invalid characters in value" },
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
		test_assert_strcmp_idx(conn.haproxy.hostname,
				       test->hostname, i);
		test_assert_strcmp_idx(error, test->error, i);

		event_unref(&event);
		pool_unref(&pool);
		test_end();
	} T_END;
}

struct read_expect {
	int ret;
	/* Substring of the error that must be logged, NULL for no error. */
	const char *error;
	/* Expected values after a successful parse. An empty address means it
	   stays unset and NULL means the hostname stays unset. */
	const char *hostname;
	const char *remote_ip, *local_ip;
	in_port_t remote_port, local_port;
};

static void
test_master_service_haproxy_read(const void *header, size_t size,
				 const struct read_expect *expect,
				 unsigned int idx)
{
	struct master_service_connection conn;
	struct event *event;
	pool_t pool;
	int fds[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
		i_fatal("socketpair() failed: %m");
	test_assert_idx(write_full(fds[0], header, size) == 0, idx);

	/* master_service_connection_init_finish() makes accepted sockets
	   non-blocking. */
	net_set_nonblock(fds[1], TRUE);

	i_zero(&conn);
	pool = pool_alloconly_create("test haproxy conn", 256);
	event = event_create(NULL);
	conn.fd = fds[1];

	if (expect->error != NULL)
		test_expect_error_string(expect->error);
	test_assert_cmp_idx(master_service_haproxy_read(pool, event, &conn),
			    ==, expect->ret, idx);
	test_expect_no_more_errors();

	test_assert_idx(conn.haproxied == (expect->ret == 1), idx);
	if (expect->ret == 1) {
		test_assert_strcmp_idx(conn.haproxy.hostname,
				       expect->hostname, idx);
		test_assert_idx(conn.haproxy.alpn == NULL, idx);
		test_assert_ucmp_idx(conn.haproxy.alpn_size, ==, 0, idx);
		test_assert_idx(conn.haproxy.cert_common_name == NULL, idx);
		test_assert_strcmp_idx(net_ip2addr(&conn.remote_ip),
				       expect->remote_ip, idx);
		test_assert_strcmp_idx(net_ip2addr(&conn.local_ip),
				       expect->local_ip, idx);
		test_assert_cmp_idx(conn.remote_port, ==,
				    expect->remote_port, idx);
		test_assert_cmp_idx(conn.local_port, ==, expect->local_port, idx);
	}

	event_unref(&event);
	pool_unref(&pool);
	i_close_fd(&fds[0]);
	i_close_fd(&fds[1]);
}

struct v1_test {
	const char *name;
	const char *header;
	struct read_expect expect;
};

static void test_master_service_haproxy_v1(void)
{
	static const struct v1_test tests[] = {
		{ .name = "tcp4",
		  .header = "PROXY TCP4 10.0.0.1 10.0.0.2 1234 80\r\n",
		  .expect = { .ret = 1,
			      .remote_ip = "10.0.0.1", .local_ip = "10.0.0.2",
			      .remote_port = 1234, .local_port = 80 } },
		{ .name = "unknown",
		  .header = "PROXY UNKNOWN\r\n",
		  .expect = { .ret = 1, .remote_ip = "", .local_ip = "" } },
		{ .name = "magic with an extra character",
		  .header = "PROXYX\r\n",
		  .expect = { .ret = -1, .error = "haproxy(v1): Client disconnected: Invalid header magic" } },
		{ .name = "magic with an extra character and fields",
		  .header = "PROXYX TCP4 10.0.0.1 10.0.0.2 1234 80\r\n",
		  .expect = { .ret = -1, .error = "haproxy(v1): Client disconnected: Invalid header magic" } },
		{ .name = "empty protocol",
		  .header = "PROXY \r\n",
		  .expect = { .ret = -1, .error = "Unknown proxied protocol" } },
	};

	test_begin("haproxy v1 header");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		test_master_service_haproxy_read(tests[i].header,
						 strlen(tests[i].header),
						 &tests[i].expect, i);
	} T_END;
	test_end();
}

struct v2_test {
	const char *name;
	/* The family and length fields as written in the header. The length
	   must match the bytes that follow it. */
	uint8_t fam;
	uint16_t len;
	/* AF_UNIX address block: each path is zero-padded to 108 bytes. */
	const char *unix_src, *unix_dst;
	/* Bytes left out of the end of the AF_UNIX address block. */
	size_t unix_trim;
	/* Address block of the other families, written as is. */
	const unsigned char *addr;
	size_t addr_size;
	const unsigned char *tlvs;
	size_t tlvs_size;
	struct read_expect expect;
};

#define V2_ADDR(str) \
	.addr = (const unsigned char *)(str), .addr_size = sizeof(str) - 1
#define V2_TLVS(str) \
	.tlvs = (const unsigned char *)(str), .tlvs_size = sizeof(str) - 1
#define V2_UNIX_PATH_SIZE 108
#define V2_UNIX_ADDR_SIZE (2 * V2_UNIX_PATH_SIZE)

static void
test_master_service_haproxy_v2_append_path(buffer_t *buf, const char *path)
{
	i_assert(path != NULL && strlen(path) <= V2_UNIX_PATH_SIZE);
	buffer_append(buf, path, strlen(path));
	buffer_append_zero(buf, V2_UNIX_PATH_SIZE - strlen(path));
}

static void
test_master_service_haproxy_v2_write(buffer_t *buf, const struct v2_test *test)
{
	buffer_append(buf, "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A", 12);
	/* version 2, command PROXY */
	buffer_append_c(buf, 0x21);
	buffer_append_c(buf, test->fam);
	buffer_append_c(buf, test->len >> 8);
	buffer_append_c(buf, test->len & 0xff);
	if (test->unix_src != NULL) {
		test_master_service_haproxy_v2_append_path(buf, test->unix_src);
		test_master_service_haproxy_v2_append_path(buf, test->unix_dst);
		buffer_set_used_size(buf, buffer_get_used_size(buf) -
				     test->unix_trim);
	}
	buffer_append(buf, test->addr, test->addr_size);
	buffer_append(buf, test->tlvs, test->tlvs_size);
}

static void test_master_service_haproxy_v2(void)
{
	static const struct v2_test tests[] = {
		/* control: the IPv4 address block is skipped before the TLVs */
		{ .name = "tcp4 with authority",
		  .fam = 0x11, .len = 24,
		  V2_ADDR("\x0a\x00\x00\x01" "\x0a\x00\x00\x02"
			  "\x04\xd2" "\x00\x50"),
		  V2_TLVS("\x02\x00\x09" "a.example"),
		  .expect = { .ret = 1, .hostname = "a.example",
			      .remote_ip = "10.0.0.1", .local_ip = "10.0.0.2",
			      .remote_port = 1234, .local_port = 80 } },
		{ .name = "unix with authority",
		  .fam = 0x31, .len = V2_UNIX_ADDR_SIZE + 12,
		  .unix_src = "/run/example.sock", .unix_dst = "/run/other.sock",
		  V2_TLVS("\x02\x00\x09" "a.example"),
		  .expect = { .ret = 1,
			      .error = "Unsupported address family",
			      .hostname = "a.example",
			      .remote_ip = "", .local_ip = "" } },
		{ .name = "unix without TLVs",
		  .fam = 0x31, .len = V2_UNIX_ADDR_SIZE,
		  .unix_src = "/run/example.sock", .unix_dst = "/run/other.sock",
		  .expect = { .ret = 1,
			      .error = "Unsupported address family",
			      .remote_ip = "", .local_ip = "" } },
		{ .name = "unspec with authority",
		  .fam = 0x01, .len = 12,
		  V2_TLVS("\x02\x00\x09" "a.example"),
		  .expect = { .ret = 1,
			      .error = "Unsupported address family",
			      .hostname = "a.example",
			      .remote_ip = "", .local_ip = "" } },
		{ .name = "unix with addresses one byte short",
		  .fam = 0x31, .len = V2_UNIX_ADDR_SIZE - 1, .unix_trim = 1,
		  .unix_src = "/run/example.sock", .unix_dst = "/run/other.sock",
		  .expect = { .ret = -1,
			      .error = "UNIX data is incomplete" } },
		{ .name = "unix with incomplete addresses",
		  .fam = 0x31, .len = 17,
		  V2_ADDR("/run/example.sock"),
		  .expect = { .ret = -1,
			      .error = "UNIX data is incomplete" } },
	};

	test_begin("haproxy v2 header");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		const struct v2_test *test = &tests[i];
		buffer_t *buf = t_buffer_create(512);

		test_master_service_haproxy_v2_write(buf, test);
		/* the header is 16 bytes */
		test_assert_cmp_idx(buffer_get_used_size(buf) - 16, ==,
				    test->len, i);
		test_master_service_haproxy_read(buffer_get_data(buf, NULL),
						 buffer_get_used_size(buf),
						 &test->expect, i);
	} T_END;
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_master_service_haproxy_tlv,
		test_master_service_haproxy_v1,
		test_master_service_haproxy_v2,
		NULL
	};
	return test_run(test_functions);
}
