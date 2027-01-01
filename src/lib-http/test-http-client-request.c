/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "test-lib.h"
#include "test-common.h"
#include "ioloop.h"
#include "str.h"
#include "istream.h"
#include "settings.h"
#include "http-url.h"
#include "http-client-private.h"

#include <unistd.h>

static void
test_http_client_request_callback(const struct http_response *response ATTR_UNUSED,
				  void *context ATTR_UNUSED)
{
}

static void test_http_client_request_headers(void)
{
	struct http_client_settings set;
	struct http_client *client;
	struct http_client_request *req;

	test_begin("http client request headers");
	http_client_settings_init(null_pool, &set);
	client = http_client_init(&set, NULL);
	req = http_client_request(client, "GET", "host", "target",
				  test_http_client_request_callback, NULL);

	test_assert(http_client_request_lookup_header(req, "qwe") == NULL);

	/* add the first */
	http_client_request_add_header(req, "qwe", "value1");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "value1");
	test_assert_strcmp(str_c(req->headers), "qwe: value1\r\n");

	/* replace the first with the same length */
	http_client_request_add_header(req, "qwe", "234567");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "234567");
	test_assert_strcmp(str_c(req->headers), "qwe: 234567\r\n");

	/* replace the first with smaller length */
	http_client_request_add_header(req, "qwe", "xyz");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "xyz");
	test_assert_strcmp(str_c(req->headers), "qwe: xyz\r\n");

	/* replace the first with longer length */
	http_client_request_add_header(req, "qwe", "abcdefg");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "abcdefg");
	test_assert_strcmp(str_c(req->headers), "qwe: abcdefg\r\n");

	/* add the second */
	http_client_request_add_header(req, "xyz", "1234");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "abcdefg");
	test_assert_strcmp(http_client_request_lookup_header(req, "xyz"), "1234");
	test_assert_strcmp(str_c(req->headers), "qwe: abcdefg\r\nxyz: 1234\r\n");

	/* replace second */
	http_client_request_add_header(req, "xyz", "yuiop");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "abcdefg");
	test_assert_strcmp(http_client_request_lookup_header(req, "xyz"), "yuiop");
	test_assert_strcmp(str_c(req->headers), "qwe: abcdefg\r\nxyz: yuiop\r\n");

	/* replace the first again */
	http_client_request_add_header(req, "qwe", "1234");
	test_assert_strcmp(http_client_request_lookup_header(req, "qwe"), "1234");
	test_assert_strcmp(http_client_request_lookup_header(req, "xyz"), "yuiop");
	test_assert_strcmp(str_c(req->headers), "qwe: 1234\r\nxyz: yuiop\r\n");

	/* remove the headers */
	http_client_request_remove_header(req, "qwe");
	test_assert(http_client_request_lookup_header(req, "qwe") == NULL);
	test_assert_strcmp(http_client_request_lookup_header(req, "xyz"), "yuiop");
	test_assert_strcmp(str_c(req->headers), "xyz: yuiop\r\n");

	http_client_request_remove_header(req, "xyz");
	test_assert(http_client_request_lookup_header(req, "qwe") == NULL);
	test_assert(http_client_request_lookup_header(req, "xyz") == NULL);
	test_assert_strcmp(str_c(req->headers), "");

	/* test _add_missing_header() */
	http_client_request_add_missing_header(req, "foo", "bar");
	test_assert_strcmp(str_c(req->headers), "foo: bar\r\n");
	http_client_request_add_missing_header(req, "foo", "123");
	test_assert_strcmp(str_c(req->headers), "foo: bar\r\n");

	http_client_request_abort(&req);
	http_client_deinit(&client);
	test_end();
}

static void test_http_client_request_header_flags(void)
{
	struct http_client_settings set;
	struct http_client *client;
	struct http_client_request *req;

	test_begin("http client request header flags");
	http_client_settings_init(null_pool, &set);
	client = http_client_init(&set, NULL);
	req = http_client_request(client, "POST", "example.com", "/submit",
				  test_http_client_request_callback, NULL);

	http_client_request_add_header(req, "Authorization", "Bearer secret");
	http_client_request_add_header(req, "Connection", "close");
	http_client_request_add_header(req, "Content-Length", "5");
	http_client_request_add_header(req, "Transfer-Encoding", "chunked");
	http_client_request_add_header(req, "Date", "Sat, 26 Dec 2026 00:00:00 GMT");
	http_client_request_add_header(req, "Expect", "100-continue");
	http_client_request_add_header(req, "Host", "example.com");
	http_client_request_add_header(req, "User-Agent", "test-agent");

	test_assert(req->have_hdr_authorization);
	test_assert(req->have_hdr_connection);
	test_assert(req->have_hdr_body_spec);
	test_assert(req->have_hdr_date);
	test_assert(req->have_hdr_expect);
	test_assert(req->have_hdr_host);
	test_assert(req->have_hdr_user_agent);

	/* Removing Content-Length first keeps have_hdr_body_spec while TE remains */
	http_client_request_remove_header(req, "cOnTeNt-LeNgTh");
	test_assert(req->have_hdr_body_spec);
	http_client_request_remove_header(req, "tRaNsFeR-eNcOdInG");
	test_assert(!req->have_hdr_body_spec);
	/* Repeated removal is a safe no-op */
	http_client_request_remove_header(req, "Transfer-Encoding");
	test_assert(!req->have_hdr_body_spec);

	/* Reverse order: removing Transfer-Encoding first keeps flag while CL remains */
	http_client_request_add_header(req, "Content-Length", "5");
	http_client_request_add_header(req, "Transfer-Encoding", "chunked");
	test_assert(req->have_hdr_body_spec);
	http_client_request_remove_header(req, "Transfer-Encoding");
	test_assert(req->have_hdr_body_spec);
	http_client_request_remove_header(req, "Content-Length");
	test_assert(!req->have_hdr_body_spec);

	/* Independent single-header removal for each body spec header */
	http_client_request_add_header(req, "Content-Length", "5");
	test_assert(req->have_hdr_body_spec);
	http_client_request_remove_header(req, "Content-Length");
	test_assert(!req->have_hdr_body_spec);

	http_client_request_add_header(req, "Transfer-Encoding", "chunked");
	test_assert(req->have_hdr_body_spec);
	http_client_request_remove_header(req, "Transfer-Encoding");
	test_assert(!req->have_hdr_body_spec);

	/* Remaining special headers, including mixed case */
	http_client_request_remove_header(req, "aUtHoRiZaTiOn");
	test_assert(!req->have_hdr_authorization);
	http_client_request_remove_header(req, "Connection");
	test_assert(!req->have_hdr_connection);
	http_client_request_remove_header(req, "Date");
	test_assert(!req->have_hdr_date);
	http_client_request_remove_header(req, "Expect");
	test_assert(!req->have_hdr_expect);
	http_client_request_remove_header(req, "Host");
	test_assert(!req->have_hdr_host);
	http_client_request_remove_header(req, "User-Agent");
	test_assert(!req->have_hdr_user_agent);

	http_client_request_abort(&req);
	http_client_deinit(&client);
	test_end();
}

static void test_http_client_request_redirect_security(void)
{
	struct ioloop *ioloop;
	struct settings_root *set_root;
	struct event *event;
	struct http_client_settings set;
	struct http_client *client;
	struct http_client_request *req;
	struct istream *payload;
	int pipefd[2];

	test_begin("http client request redirect security");
	ioloop = io_loop_create();
	set_root = settings_root_init();
	event = event_create(NULL);
	event_set_ptr(event, SETTINGS_EVENT_ROOT, set_root);

	http_client_settings_init(null_pool, &set);
	set.request_max_redirects = 5;
	client = http_client_init(&set, event);

	/* 1. Cross-host redirect strips Authorization, Cookie, Host, and Basic auth */
	req = http_client_request_url_str(
		client, "GET", "https://user:pass@auth.example.com/introspect",
		test_http_client_request_callback, NULL);
	http_client_request_add_header(req, "Authorization", "Bearer top-secret");
	http_client_request_add_header(req, "Cookie", "sid=secret-session");
	http_client_request_add_header(req, "Host", "auth.example.com");
	http_client_request_add_header(req, "X-Custom", "keep-me");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "https://evil.example.net/steal");

	test_assert(http_client_request_lookup_header(req, "Authorization") == NULL);
	test_assert(!req->have_hdr_authorization);
	test_assert(http_client_request_lookup_header(req, "Cookie") == NULL);
	test_assert(http_client_request_lookup_header(req, "Host") == NULL);
	test_assert(!req->have_hdr_host);
	test_assert(req->username == NULL);
	test_assert(req->password == NULL);
	test_assert_strcmp(http_client_request_lookup_header(req, "X-Custom"), "keep-me");
	test_assert_strcmp(req->target, "/steal");
	http_client_request_abort(&req);

	/* 2. Isolated HTTPS -> HTTP scheme downgrade on identical explicit port */
	req = http_client_request_url_str(
		client, "GET", "https://auth.example.com:8443/private",
		test_http_client_request_callback, NULL);
	http_client_request_set_auth_simple(req, "alice", "hunter2");
	http_client_request_add_header(req, "Authorization", "Bearer downgrade-secret");
	http_client_request_add_header(req, "Cookie", "sid=tls-only");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://auth.example.com:8443/private");

	test_assert(http_client_request_lookup_header(req, "Authorization") == NULL);
	test_assert(!req->have_hdr_authorization);
	test_assert(http_client_request_lookup_header(req, "Cookie") == NULL);
	test_assert(req->username == NULL);
	test_assert(req->password == NULL);
	http_client_request_abort(&req);

	/* 3. Different port on same host strips credentials */
	req = http_client_request_url_str(
		client, "GET", "http://auth.example.com:8080/a",
		test_http_client_request_callback, NULL);
	http_client_request_set_auth_simple(req, "alice", "hunter2");
	http_client_request_add_header(req, "Authorization", "Bearer port-secret");
	http_client_request_add_header(req, "Cookie", "sid=port-8080");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://auth.example.com:9090/b");

	test_assert(http_client_request_lookup_header(req, "Authorization") == NULL);
	test_assert(http_client_request_lookup_header(req, "Cookie") == NULL);
	test_assert(req->username == NULL);
	test_assert(req->password == NULL);
	http_client_request_abort(&req);

	/* 4. Same-origin redirect (case-insensitive host, default HTTP port) preserves credentials */
	req = http_client_request_url_str(
		client, "GET", "http://Example.COM:80/a",
		test_http_client_request_callback, NULL);
	http_client_request_set_auth_simple(req, "alice", "hunter2");
	http_client_request_add_header(req, "Authorization", "Bearer keep-same-origin");
	http_client_request_add_header(req, "Cookie", "sid=keep-same-origin");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://example.com/b");

	test_assert_strcmp(http_client_request_lookup_header(req, "Authorization"),
			   "Bearer keep-same-origin");
	test_assert(req->have_hdr_authorization);
	test_assert_strcmp(http_client_request_lookup_header(req, "Cookie"),
			   "sid=keep-same-origin");
	test_assert_strcmp(req->username, "alice");
	test_assert_strcmp(req->password, "hunter2");
	test_assert_strcmp(req->target, "/b");
	http_client_request_abort(&req);

	/* 5. Same-origin explicit vs implicit HTTPS default port preserves credentials */
	req = http_client_request_url_str(
		client, "GET", "https://auth.example.com:443/a",
		test_http_client_request_callback, NULL);
	http_client_request_add_header(req, "Authorization", "Bearer keep-https-default");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "https://auth.example.com/b");

	test_assert_strcmp(http_client_request_lookup_header(req, "Authorization"),
			   "Bearer keep-https-default");
	http_client_request_abort(&req);

	/* 6. Trailing-dot hostname mismatch fails closed (treated as distinct origin) */
	req = http_client_request(client, "GET", "example.com.", "/a",
				  test_http_client_request_callback, NULL);
	http_client_request_add_header(req, "Authorization", "Bearer trailing-dot");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://example.com/b");

	test_assert(http_client_request_lookup_header(req, "Authorization") == NULL);
	http_client_request_abort(&req);

	/* 7. Same-origin IPv4 string host (from http_client_request) preserves credentials */
	req = http_client_request(client, "GET", "127.0.0.1", "/a",
				  test_http_client_request_callback, NULL);
	http_client_request_set_port(req, 8080);
	http_client_request_add_header(req, "Authorization", "Bearer keep-ip");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://127.0.0.1:8080/b");

	test_assert_strcmp(http_client_request_lookup_header(req, "Authorization"),
			   "Bearer keep-ip");
	http_client_request_abort(&req);

	/* 8. Equivalent IPv6 literals ([::1] vs [0:0:0:0:0:0:0:1]) are same-origin */
	req = http_client_request_url_str(
		client, "GET", "http://[::1]:8080/a",
		test_http_client_request_callback, NULL);
	http_client_request_add_header(req, "Authorization", "Bearer keep-ipv6");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://[0:0:0:0:0:0:0:1]:8080/b");

	test_assert_strcmp(http_client_request_lookup_header(req, "Authorization"),
			   "Bearer keep-ipv6");
	http_client_request_abort(&req);

	/* 9. Bracketed IPv6 literal via http_client_request() matches URL IPv6 literal */
	req = http_client_request(client, "GET", "[::1]", "/a",
				  test_http_client_request_callback, NULL);
	http_client_request_set_port(req, 8080);
	http_client_request_add_header(req, "Authorization", "Bearer keep-bracket-ipv6");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://[::1]:8080/b");

	test_assert_strcmp(http_client_request_lookup_header(req, "Authorization"),
			   "Bearer keep-bracket-ipv6");
	http_client_request_abort(&req);

	/* 10. 303 See Other with known-size payload strips content & expect headers */
	req = http_client_request_url_str(
		client, "POST", "http://example.com/submit",
		test_http_client_request_callback, NULL);
	payload = i_stream_create_from_data("hello", 5);
	http_client_request_set_payload(req, payload, TRUE);
	i_stream_unref(&payload);
	http_client_request_add_header(req, "Content-Length", "5");
	http_client_request_add_header(req, "Content-Type", "application/json");
	http_client_request_add_header(req, "Content-Encoding", "gzip");
	http_client_request_add_header(req, "Content-Language", "en");
	http_client_request_add_header(req, "Content-Location", "/orig");
	http_client_request_add_header(req, "Digest", "sha-256=abc");
	http_client_request_add_header(req, "Last-Modified", "Sat, 26 Dec 2026 00:00:00 GMT");
	http_client_request_add_header(req, "Expect", "100-continue");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 303, "http://example.com/result");

	test_assert_strcmp(req->method, "GET");
	test_assert(req->payload_input == NULL);
	test_assert(req->payload_size == 0);
	test_assert(!req->payload_sync);
	test_assert(http_client_request_lookup_header(req, "Content-Length") == NULL);
	test_assert(http_client_request_lookup_header(req, "Content-Type") == NULL);
	test_assert(http_client_request_lookup_header(req, "Content-Encoding") == NULL);
	test_assert(http_client_request_lookup_header(req, "Content-Language") == NULL);
	test_assert(http_client_request_lookup_header(req, "Content-Location") == NULL);
	test_assert(http_client_request_lookup_header(req, "Digest") == NULL);
	test_assert(http_client_request_lookup_header(req, "Last-Modified") == NULL);
	test_assert(http_client_request_lookup_header(req, "Expect") == NULL);
	test_assert(!req->have_hdr_body_spec);
	test_assert(!req->have_hdr_expect);
	http_client_request_abort(&req);

	/* 11. 303 See Other with unknown-size (chunked) payload clears payload_chunked and TE */
	if (pipe(pipefd) < 0)
		i_fatal("pipe() failed: %m");
	req = http_client_request_url_str(
		client, "POST", "http://example.com/stream",
		test_http_client_request_callback, NULL);
	payload = i_stream_create_fd_autoclose(&pipefd[0], 64);
	http_client_request_set_payload(req, payload, FALSE);
	i_stream_unref(&payload);
	i_close_fd(&pipefd[1]);
	http_client_request_add_header(req, "Transfer-Encoding", "chunked");
	test_assert(req->payload_chunked);
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 303, "http://example.com/after-chunked");

	test_assert_strcmp(req->method, "GET");
	test_assert(req->payload_input == NULL);
	test_assert(!req->payload_chunked);
	test_assert(http_client_request_lookup_header(req, "Transfer-Encoding") == NULL);
	test_assert(!req->have_hdr_body_spec);
	http_client_request_abort(&req);

	/* 11b. 303 See Other on GET/HEAD with payload preserves method but drops payload & headers */
	req = http_client_request_url_str(
		client, "GET", "http://example.com/get-body",
		test_http_client_request_callback, NULL);
	payload = i_stream_create_from_data("query", 5);
	http_client_request_set_payload(req, payload, FALSE);
	i_stream_unref(&payload);
	http_client_request_add_header(req, "Content-Length", "5");
	http_client_request_add_header(req, "Content-Type", "text/plain");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 303, "http://example.com/get-after-303");

	test_assert_strcmp(req->method, "GET");
	test_assert(req->payload_input == NULL);
	test_assert(req->payload_size == 0);
	test_assert(http_client_request_lookup_header(req, "Content-Length") == NULL);
	test_assert(http_client_request_lookup_header(req, "Content-Type") == NULL);
	test_assert(!req->have_hdr_body_spec);
	http_client_request_abort(&req);

	req = http_client_request_url_str(
		client, "HEAD", "http://example.com/head-body",
		test_http_client_request_callback, NULL);
	payload = i_stream_create_from_data("query", 5);
	http_client_request_set_payload(req, payload, FALSE);
	i_stream_unref(&payload);
	http_client_request_add_header(req, "Content-Length", "5");
	http_client_request_add_header(req, "Content-Type", "text/plain");
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 303, "http://example.com/head-after-303");

	test_assert_strcmp(req->method, "HEAD");
	test_assert(req->payload_input == NULL);
	test_assert(req->payload_size == 0);
	test_assert(http_client_request_lookup_header(req, "Content-Length") == NULL);
	test_assert(http_client_request_lookup_header(req, "Content-Type") == NULL);
	test_assert(!req->have_hdr_body_spec);
	http_client_request_abort(&req);

	/* 12. 303 See Other with explicitly empty payload clears payload_empty */
	req = http_client_request_url_str(
		client, "POST", "http://example.com/empty",
		test_http_client_request_callback, NULL);
	http_client_request_set_payload_empty(req);
	test_assert(req->payload_empty);
	req->host_url = &req->origin_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 303, "http://example.com/after-empty");

	test_assert_strcmp(req->method, "GET");
	test_assert(!req->payload_empty);
	http_client_request_abort(&req);

	http_client_deinit(&client);
	event_unref(&event);
	settings_root_deinit(&set_root);
	io_loop_destroy(&ioloop);
	test_end();
}

static void test_http_client_request_redirect_proxy(void)
{
	struct ioloop *ioloop;
	struct settings_root *set_root;
	struct event *event;
	struct http_client_settings set;
	struct http_client *client;
	struct http_client_request *req;
	struct http_url *proxy_url, *override_url;
	const char *error;

	test_begin("http client request redirect proxy routing");
	ioloop = io_loop_create();
	set_root = settings_root_init();
	event = event_create(NULL);
	event_set_ptr(event, SETTINGS_EVENT_ROOT, set_root);

	/* 1. Client-wide HTTP proxy_url with proxy_ssl_tunnel = TRUE */
	if (http_url_parse("http://proxy.internal:3128", NULL, 0,
			   pool_datastack_create(), &proxy_url, &error) < 0)
		i_fatal("http_url_parse(proxy_url) failed: %s", error);
	http_client_settings_init(null_pool, &set);
	set.request_max_redirects = 5;
	set.proxy_url = *proxy_url;
	set.proxy_ssl_tunnel = TRUE;
	client = http_client_init(&set, event);

	/* 1a. http -> http stays via client proxy with absolute-form target */
	req = http_client_request_url_str(
		client, "GET", "http://origin.example.com/a",
		test_http_client_request_callback, NULL);
	req->host_url = &client->set->proxy_url;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://other.example.com/b");

	test_assert(req->host_url == &client->set->proxy_url);
	test_assert(!req->ssl_tunnel);
	test_assert_strcmp(req->target, "http://other.example.com/b");
	http_client_request_abort(&req);

	/* 1b. https (ssl_tunnel) -> http clears ssl_tunnel and routes via proxy_url */
	req = http_client_request_url_str(
		client, "GET", "https://origin.example.com/secure",
		test_http_client_request_callback, NULL);
	req->host_url = &req->origin_url;
	req->ssl_tunnel = TRUE;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://origin.example.com/plain");

	test_assert(req->host_url == &client->set->proxy_url);
	test_assert(!req->ssl_tunnel);
	test_assert_strcmp(req->target, "http://origin.example.com/plain");
	http_client_request_abort(&req);

	/* 1c. http -> https enables ssl_tunnel and uses origin-form target */
	req = http_client_request_url_str(
		client, "GET", "http://origin.example.com/plain",
		test_http_client_request_callback, NULL);
	req->host_url = &client->set->proxy_url;
	req->ssl_tunnel = FALSE;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "https://origin.example.com/secure");

	test_assert(req->host_url == &req->origin_url);
	test_assert(req->ssl_tunnel);
	test_assert_strcmp(req->target, "/secure");
	http_client_request_abort(&req);

	/* 1d. Per-request proxy_url override is preserved across redirect */
	if (http_url_parse("http://override.internal:8080", NULL, 0,
			   pool_datastack_create(), &override_url, &error) < 0)
		i_fatal("http_url_parse(override_url) failed: %s", error);
	req = http_client_request_url_str(
		client, "GET", "http://origin.example.com/a",
		test_http_client_request_callback, NULL);
	http_client_request_set_proxy_url(req, override_url);
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://other.example.com/b");

	test_assert(req->host_url != NULL && req->host_url != &req->origin_url &&
		    req->host_url != &client->set->proxy_url);
	test_assert_strcmp(req->host_url->host.name, "override.internal");
	test_assert(req->host_url->port == 8080);
	test_assert_strcmp(req->target, "http://other.example.com/b");
	http_client_request_abort(&req);

	/* 1e. Per-request proxy_socket override is preserved across redirect */
	req = http_client_request_url_str(
		client, "GET", "http://origin.example.com/a",
		test_http_client_request_callback, NULL);
	http_client_request_set_proxy_socket(req, "/tmp/custom-proxy.sock");
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://other.example.com/b");

	test_assert(req->host_url == NULL);
	test_assert_strcmp(req->host_socket, "/tmp/custom-proxy.sock");
	test_assert_strcmp(req->target, "http://other.example.com/b");
	http_client_request_abort(&req);

	http_client_deinit(&client);

	/* 2. Client-wide proxy_socket_path redirect */
	http_client_settings_init(null_pool, &set);
	set.request_max_redirects = 5;
	set.proxy_socket_path = "/tmp/client-proxy.sock";
	set.proxy_ssl_tunnel = FALSE;
	client = http_client_init(&set, event);

	req = http_client_request_url_str(
		client, "GET", "http://origin.example.com/a",
		test_http_client_request_callback, NULL);
	req->host_socket = client->set->proxy_socket_path;
	req->host_url = NULL;
	req->state = HTTP_REQUEST_STATE_WAITING;

	http_client_request_redirect(req, 302, "http://other.example.com/b");

	test_assert(req->host_url == NULL);
	test_assert(req->host_socket == client->set->proxy_socket_path);
	test_assert_strcmp(req->target, "http://other.example.com/b");
	http_client_request_abort(&req);

	http_client_deinit(&client);
	event_unref(&event);
	settings_root_deinit(&set_root);
	io_loop_destroy(&ioloop);
	test_end();
}

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_http_client_request_headers,
		test_http_client_request_header_flags,
		test_http_client_request_redirect_security,
		test_http_client_request_redirect_proxy,
		NULL
	};
	return test_run(test_functions);
}
