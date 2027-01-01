/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "test-lib.h"
#include "buffer.h"
#include "byteorder.h"
#include "randgen.h"
#include "istream.h"
#include "ostream.h"
#include "iostream-openssl.h"
#include "iostream-ssl.h"
#include "iostream-ssl-test.h"
#include "settings.h"

#include <unistd.h>
#include <sys/socket.h>

#define MAX_SENT_BYTES 10000

struct test_endpoint {
	pool_t pool;
	int fd;
	const char *hostname;
	const struct ssl_iostream_settings *set;
	struct ssl_iostream_context *ctx;
	struct ssl_iostream *iostream;
	struct istream *input;
	struct ostream *output;
	struct io *io;
	buffer_t *last_write;
	ssize_t sent;
	bool client;
	bool failed;

	struct test_endpoint *other;

	bool finished:1;
};

static void send_output(struct test_endpoint *ep)
{
	ssize_t amt = i_rand_limit(10)+1;
	char data[amt];
	random_fill(data, amt);
	buffer_append(ep->other->last_write, data, amt);
	test_assert(o_stream_send(ep->output, data, amt) == amt);
	ep->sent += amt;
}

static int flush_output(struct test_endpoint *ep, bool finish)
{
	int ret = (finish ?
		   o_stream_finish(ep->output) : o_stream_flush(ep->output));
	test_assert(ret >= 0);

	if (ret > 0) {
		if (finish)
			ep->finished = TRUE;
		if (ep->other->finished)
			io_loop_stop(current_ioloop);
	}
	return ret;
}

static void handshake_input_callback(struct test_endpoint *ep)
{
	if (ep->failed)
		return;
	if (ssl_iostream_is_handshaked(ep->iostream)) {
		if (ssl_iostream_is_handshaked(ep->other->iostream))
			io_loop_stop(current_ioloop);
		return;
	}
	if (ssl_iostream_handshake(ep->iostream) < 0) {
		ep->failed = TRUE;
		io_loop_stop(current_ioloop);
	}
}

static int bufsize_flush_callback(struct test_endpoint *ep)
{
	io_loop_stop(current_ioloop);
	return flush_output(ep, FALSE);
}

static int bufsize_finish_callback(struct test_endpoint *ep)
{
	return flush_output(ep, TRUE);
}

static void bufsize_input_callback(struct test_endpoint *ep)
{
	const unsigned char *data;
	size_t size, wanted = i_rand_limit(512);

	io_loop_stop(current_ioloop);
	if (wanted == 0)
		return;

	test_assert(i_stream_read_bytes(ep->input, &data, &size, wanted) > -1);
	i_stream_skip(ep->input, I_MIN(size, wanted));
}

static void bufsize_discard_callback(struct test_endpoint *ep)
{
	const unsigned char *data;
	size_t size;

	test_assert(i_stream_read_bytes(ep->input, &data, &size, 1) > -1 ||
		    ep->input->stream_errno == 0);
	i_stream_skip(ep->input, size);
}

static int small_packets_flush_callback(struct test_endpoint *ep)
{
	return flush_output(ep, FALSE);
}

static void small_packets_input_callback(struct test_endpoint *ep)
{
	const unsigned char *data;
	size_t size, wanted = i_rand_limit(10);
	int ret;

	if (wanted == 0) {
		i_stream_set_input_pending(ep->input, TRUE);
		return;
	}

	size = 0;
	test_assert((ret = i_stream_read_bytes(ep->input, &data, &size, wanted)) > -1 ||
		    ep->input->stream_errno == 0);

	if (size > wanted)
		i_stream_set_input_pending(ep->input, TRUE);

	size = I_MIN(size, wanted);

	i_stream_skip(ep->input, size);
	if (size > 0) {
		test_assert(ep->last_write->used >= size);
		if (ep->last_write->used >= size) {
			test_assert(memcmp(ep->last_write->data, data, size) == 0);
			/* remove the data that was wanted */
			buffer_delete(ep->last_write, 0, size);
		}
	}

	if (ep->sent > MAX_SENT_BYTES)
		(void)flush_output(ep, TRUE);
	else
		send_output(ep);
}

static struct test_endpoint *
create_test_endpoint(int fd, const struct ssl_iostream_settings *set)
{
	pool_t pool = pool_alloconly_create("ssl endpoint", 2048);
	struct test_endpoint *ep = p_new(pool, struct test_endpoint, 1);
	ep->pool = pool;
	ep->fd = fd;
	ep->input = i_stream_create_fd(ep->fd, 512);
	ep->output = o_stream_create_fd(ep->fd, 1024);
	o_stream_uncork(ep->output);
	/* We assume here that strings continue to be valid pointers */
	ep->set = p_memdup(pool, set, sizeof(*set));
	ep->last_write = buffer_create_dynamic(pool, 1024);
	return ep;
}

static void destroy_test_endpoint(struct test_endpoint **_ep)
{
	struct test_endpoint *ep = *_ep;
	_ep = NULL;

	io_remove(&ep->io);

	i_stream_unref(&ep->input);
	o_stream_unref(&ep->output);
	ssl_iostream_destroy(&ep->iostream);
	i_close_fd(&ep->fd);
	if (ep->ctx != NULL)
		ssl_iostream_context_unref(&ep->ctx);
	pool_unref(&ep->pool);
}

/* Run the handshake between a server and a client over the given contexts,
   which this function takes ownership of. On success *alpn_r is set to the
   negotiated application protocol, or NULL if there was none, and *group_r to
   the negotiated key exchange group, or NULL if it isn't known. */
static int
test_iostream_ssl_handshake_ctx(struct ssl_iostream_context *server_ctx,
				const struct ssl_iostream_settings *server_set,
				struct ssl_iostream_context *client_ctx,
				const struct ssl_iostream_settings *client_set,
				const char *hostname, const char **alpn_r,
				const char **group_r)
{
	const char *error;
	struct test_endpoint *server, *client;
	struct timeout *to;
	int fd[2], ret = 0;

	if (alpn_r != NULL)
		*alpn_r = NULL;
	if (group_r != NULL)
		*group_r = NULL;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0)
		i_fatal("socketpair() failed: %m");
	fd_set_nonblock(fd[0], TRUE);
	fd_set_nonblock(fd[1], TRUE);

	server = create_test_endpoint(fd[0], server_set);
	client = create_test_endpoint(fd[1], client_set);
	client->hostname = hostname;
	client->client = TRUE;
	server->ctx = server_ctx;
	client->ctx = client_ctx;

	server->other = client;
	client->other = server;

	if (io_stream_create_ssl_server(server->ctx, NULL,
					&server->input, &server->output,
					&server->iostream, &error) != 0) {
		ret = -1;
	}

	if (io_stream_create_ssl_client(client->ctx, client->hostname, NULL, 0,
					&client->input, &client->output,
					&client->iostream, &error) != 0) {
		ret = -1;
	}

	client->io = io_add_istream(client->input, handshake_input_callback, client);
	server->io = io_add_istream(server->input, handshake_input_callback, server);

	/* don't hang forever if the handshake never completes nor fails */
	to = timeout_add(30000, io_loop_stop, current_ioloop);
	if (ssl_iostream_handshake(client->iostream) < 0)
		ret = -1;
	else
		io_loop_run(current_ioloop);
	timeout_remove(&to);

	if (client->failed || server->failed)
		ret = -1;

	if (ssl_iostream_get_state(client->iostream) != SSL_IOSTREAM_STATE_OK &&
	    ssl_iostream_get_state(client->iostream) != SSL_IOSTREAM_STATE_HANDSHAKING) {
		i_error("client: %s", ssl_iostream_get_last_error(client->iostream));
		ret = -1;
	} else if (ssl_iostream_get_state(server->iostream) != SSL_IOSTREAM_STATE_OK &&
		   ssl_iostream_get_state(server->iostream) != SSL_IOSTREAM_STATE_HANDSHAKING) {
		i_error("server: %s", ssl_iostream_get_last_error(server->iostream));
		ret = -1;
	/* check hostname */
	} else if (client->hostname != NULL &&
	    !client->set->allow_invalid_cert &&
	    ssl_iostream_check_cert_validity(client->iostream, client->hostname,
					     &error) != SSL_IOSTREAM_CERT_VALIDITY_OK) {
		i_error("client(%s): %s", client->hostname, error);
		ret = -1;
	/* client cert */
	} else if (server->set->verify_remote_cert &&
		   ssl_iostream_check_cert_validity(server->iostream, NULL,
						    &error) != SSL_IOSTREAM_CERT_VALIDITY_OK) {
		i_error("server: %s", error);
		ret = -1;
	} else if (alpn_r != NULL) {
		*alpn_r = t_strdup(ssl_iostream_get_application_protocol(
					client->iostream));
	}
	if (ret == 0 && group_r != NULL)
		*group_r = t_strdup(ssl_iostream_get_group(server->iostream));

	i_stream_unref(&server->input);
	o_stream_unref(&server->output);
	i_stream_unref(&client->input);
	o_stream_unref(&client->output);

	destroy_test_endpoint(&client);
	destroy_test_endpoint(&server);

	return ret;
}

static int test_iostream_ssl_handshake_real(struct ssl_iostream_settings *server_set,
					    struct ssl_iostream_settings *client_set,
					    const char *hostname)
{
	struct ssl_iostream_context *server_ctx, *client_ctx;
	const char *error;

	if (ssl_iostream_context_init_server(server_set, &server_ctx,
					     &error) < 0) {
		i_error("server: %s", error);
		return -1;
	}
	if (ssl_iostream_context_init_client(client_set, &client_ctx,
					     &error) < 0) {
		i_error("client: %s", error);
		ssl_iostream_context_unref(&server_ctx);
		return -1;
	}
	return test_iostream_ssl_handshake_ctx(server_ctx, server_set,
					       client_ctx, client_set,
					       hostname, NULL, NULL);
}

/* Handshake using contexts taken from the context cache, returning the
   application protocol the client ended up negotiating. */
static int
test_iostream_ssl_alpn_handshake(const struct ssl_iostream_settings *server_set,
				 const struct ssl_iostream_settings *client_set,
				 const char *const *server_protos,
				 const char *const *client_protos,
				 const char **proto_r)
{
	struct ssl_iostream_context *server_ctx, *client_ctx;
	const char *error;

	*proto_r = NULL;
	/* NOTE: the cache keeps a pointer to the settings, so they must
	   outlive the cache - the caller's settings do. */
	if (ssl_iostream_server_context_cache_get(server_set, server_protos,
						  &server_ctx, &error) < 0) {
		i_error("server context cache: %s", error);
		return -1;
	}
	if (ssl_iostream_client_context_cache_get(client_set, client_protos,
						  &client_ctx, &error) < 0) {
		i_error("client context cache: %s", error);
		ssl_iostream_context_unref(&server_ctx);
		return -1;
	}
	return test_iostream_ssl_handshake_ctx(server_ctx, server_set,
					       client_ctx, client_set,
					       "localhost", proto_r, NULL);
}

static void test_iostream_ssl_context_cache_alpn(void)
{
	struct ssl_iostream_settings server_set, *client_set;
	struct ssl_iostream_context *ctx1, *ctx2, *ctx3;
	const char *const imap_protos[] = { "imap", NULL };
	const char *const http_protos[] = { "http/1.1", NULL };
	const char *error, *proto;
	struct ioloop *ioloop;

	test_begin("ssl: context cache application protocols");

	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->allow_invalid_cert = TRUE;

	/* The ALPN protocols are part of the SSL_CTX, so contexts wanting
	   different protocols must not be shared. */
	test_assert(ssl_iostream_client_context_cache_get(
		client_set, http_protos, &ctx1, &error) == 0);
	test_assert(ssl_iostream_client_context_cache_get(
		client_set, imap_protos, &ctx2, &error) == 0);
	test_assert(ctx1 != ctx2);
	/* ... while the same protocols still share one context. */
	test_assert(ssl_iostream_client_context_cache_get(
		client_set, imap_protos, &ctx3, &error) == 0);
	test_assert(ctx3 == ctx2);
	ssl_iostream_context_unref(&ctx1);
	ssl_iostream_context_unref(&ctx2);
	ssl_iostream_context_unref(&ctx3);

	/* Wanting no protocols isn't the same as wanting some. */
	test_assert(ssl_iostream_client_context_cache_get(
		client_set, NULL, &ctx1, &error) == 0);
	test_assert(ssl_iostream_client_context_cache_get(
		client_set, imap_protos, &ctx2, &error) == 0);
	test_assert(ctx1 != ctx2);
	ssl_iostream_context_unref(&ctx1);
	ssl_iostream_context_unref(&ctx2);

	ioloop = io_loop_create();

	/* An HTTP client that initialized its context first must not make an
	   imap connection using the same settings send ALPN http/1.1. */
	test_assert(ssl_iostream_client_context_cache_get(
		client_set, http_protos, &ctx1, &error) == 0);
	test_assert(test_iostream_ssl_alpn_handshake(&server_set, client_set,
						     imap_protos, imap_protos,
						     &proto) == 0);
	test_assert(null_strcmp(proto, "imap") == 0);
	ssl_iostream_context_unref(&ctx1);

	/* Sending the wrong ALPN is what made the server reject the
	   handshake with no_application_protocol. */
	test_assert(test_iostream_ssl_alpn_handshake(&server_set, client_set,
						     imap_protos, http_protos,
						     &proto) < 0);

	io_loop_destroy(&ioloop);
	ssl_iostream_context_cache_free();
	settings_free(client_set);

	test_end();
}

static void test_iostream_ssl_group(void)
{
	static const struct {
		const char *curve_list;
		const char *group;
	} tests[] = {
		{ "P-256", "secp256r1" },
		{ "P-384", "secp384r1" },
	};
	struct ssl_iostream_settings server_set, *client_set;
	struct ssl_iostream_context *server_ctx, *client_ctx;
	struct ioloop *ioloop;
	const char *error, *group;

	test_begin("ssl: key exchange group");

	ioloop = io_loop_create();
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		ssl_iostream_test_settings_server(&server_set);
		server_set.curve_list = tests[i].curve_list;
		client_set = ssl_iostream_test_settings_client();
		client_set->allow_invalid_cert = TRUE;

		if (ssl_iostream_context_init_server(&server_set, &server_ctx,
						     &error) < 0)
			i_fatal("server: %s", error);
		if (ssl_iostream_context_init_client(client_set, &client_ctx,
						     &error) < 0)
			i_fatal("client: %s", error);
		test_assert_idx(test_iostream_ssl_handshake_ctx(
			server_ctx, &server_set, client_ctx, client_set,
			"localhost", NULL, &group) == 0, i);
#ifdef HAVE_SSL_get0_group_name
		test_assert_strcmp_idx(group, tests[i].group, i);
#else
		test_assert_idx(group == NULL, i);
#endif
		settings_free(client_set);
	}
	io_loop_destroy(&ioloop);

	test_end();
}

static void test_iostream_ssl_handshake(void)
{
	struct ssl_iostream_settings server_set, *client_set;
	struct ioloop *ioloop;
	int idx = 0;

	test_begin("ssl: handshake");

	ioloop = io_loop_create();

	/* allow invalid cert, connect to localhost */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->allow_invalid_cert = TRUE;
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "localhost") == 0, idx);
	idx++;
	settings_free(client_set);

	/* allow invalid cert, connect to failhost */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->allow_invalid_cert = TRUE;
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "failhost") == 0, idx);
	idx++;
	settings_free(client_set);

	/* verify remote cert */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "127.0.0.1") == 0, idx);
	idx++;
	settings_free(client_set);

	/* verify remote cert, missing hostname */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	test_expect_error_string("client: SSL certificate doesn't "
				 "match expected host name failhost");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "failhost") != 0, idx);
	idx++;
	settings_free(client_set);

	/* verify remote cert, missing CA */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	i_zero(&client_set->ca);
	test_expect_error_string("client: Received invalid SSL certificate");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "127.0.0.1") != 0, idx);
	idx++;
	settings_free(client_set);

	/* verify remote cert, require CRL */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	client_set->skip_crl_check = FALSE;
	test_expect_error_string("client: Received invalid SSL certificate");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "127.0.0.1") != 0, idx);
	idx++;
	settings_free(client_set);

	/* missing server credentials */
	ssl_iostream_test_settings_server(&server_set);
	i_zero(&server_set.cert.key);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	test_expect_error_string("client(failhost): SSL certificate not received");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "failhost") != 0, idx);
	idx++;
	settings_free(client_set);
	ssl_iostream_test_settings_server(&server_set);
	i_zero(&server_set.cert.cert);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	test_expect_error_string("client(failhost): SSL certificate not received");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "failhost") != 0, idx);
	idx++;
	settings_free(client_set);

	/* invalid client credentials: missing credentials */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	server_set.verify_remote_cert = TRUE;
	server_set.ca = client_set->ca;
	test_expect_error_string("server: SSL certificate not received");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "127.0.0.1") != 0, idx);
	idx++;
	settings_free(client_set);

	/* invalid client credentials: incorrect extended usage */
	ssl_iostream_test_settings_server(&server_set);
	client_set = ssl_iostream_test_settings_client();
	client_set->verify_remote_cert = TRUE;
	server_set.verify_remote_cert = TRUE;
	server_set.ca = client_set->ca;
	client_set->cert = server_set.cert;
	test_expect_error_string("server: Received invalid SSL certificate");
	test_assert_idx(test_iostream_ssl_handshake_real(&server_set, client_set,
							 "127.0.0.1") != 0, idx);
	idx++;
	settings_free(client_set);

	io_loop_destroy(&ioloop);
	ssl_iostream_context_cache_free();

	test_end();
}

static void test_iostream_ssl_get_buffer_avail_size(void)
{
	struct ssl_iostream_settings set;
	struct ssl_iostream_settings *client_set;
	struct test_endpoint *server, *client;
	struct ioloop *ioloop;
	int fd[2];
	const char *error;

	test_begin("ssl: o_stream_get_buffer_avail_size");

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0)
		i_fatal("socketpair() failed: %m");
	fd_set_nonblock(fd[0], TRUE);
	fd_set_nonblock(fd[1], TRUE);

	ioloop = io_loop_create();

	ssl_iostream_test_settings_server(&set);
	server = create_test_endpoint(fd[0], &set);
	client_set = ssl_iostream_test_settings_client();
	client_set->allow_invalid_cert = TRUE;
	client = create_test_endpoint(fd[1], client_set);
	client->client = TRUE;
	settings_free(client_set);

	client->other = server;
	server->other = client;

	test_assert(ssl_iostream_context_init_server(server->set, &server->ctx,
		    &error) == 0);
	test_assert(ssl_iostream_context_init_client(client->set, &client->ctx,
		    &error) == 0);

	test_assert(io_stream_create_ssl_server(server->ctx, NULL,
						&server->input, &server->output,
						&server->iostream, &error) == 0);
	test_assert(io_stream_create_ssl_client(client->ctx, "localhost", NULL, 0,
						&client->input, &client->output,
						&client->iostream, &error) == 0);

	o_stream_set_flush_callback(server->output, bufsize_flush_callback, server);
	o_stream_set_flush_callback(client->output, bufsize_flush_callback, client);

	server->io = io_add_istream(server->input, bufsize_input_callback, server);
	client->io = io_add_istream(client->input, bufsize_input_callback, client);

	test_assert(ssl_iostream_handshake(client->iostream) == 0);
	test_assert(ssl_iostream_handshake(server->iostream) == 0);

	for (unsigned int i = 0; i < 100000 && !test_has_failed(); i++) {
		size_t avail = o_stream_get_buffer_avail_size(server->output);
		if (avail > 0) {
			void *buf = i_malloc(avail);
			random_fill(buf, avail);
			test_assert(o_stream_send(server->output, buf, avail) ==
				    (ssize_t)avail);
			i_free(buf);
		}
		avail = o_stream_get_buffer_avail_size(client->output);
		if (avail > 0) {
			void *buf = i_malloc(avail);
			random_fill(buf, avail);
			test_assert(o_stream_send(client->output, buf, avail) ==
				    (ssize_t)avail);
			i_free(buf);
		}
		io_loop_run(ioloop);
	}

	io_remove(&server->io);
	io_remove(&client->io);
	o_stream_set_flush_callback(server->output, bufsize_finish_callback, server);
	o_stream_set_flush_callback(client->output, bufsize_finish_callback, client);
	server->io = io_add_istream(server->input, bufsize_discard_callback, server);
	client->io = io_add_istream(client->input, bufsize_discard_callback, client);
	o_stream_set_flush_pending(server->output, TRUE);
	o_stream_set_flush_pending(client->output, TRUE);
	io_loop_run(ioloop);

	i_stream_unref(&server->input);
	o_stream_unref(&server->output);
	i_stream_unref(&client->input);
	o_stream_unref(&client->output);

	destroy_test_endpoint(&client);
	destroy_test_endpoint(&server);

	io_loop_destroy(&ioloop);
	ssl_iostream_context_cache_free();

	test_end();
}

static void test_iostream_ssl_small_packets(void)
{
	struct ssl_iostream_settings set;
	struct ssl_iostream_settings *client_set;
	struct test_endpoint *server, *client;
	struct ioloop *ioloop;
	int fd[2];
	const char *error;

	test_begin("ssl: small packets");

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0)
		i_fatal("socketpair() failed: %m");
	fd_set_nonblock(fd[0], TRUE);
	fd_set_nonblock(fd[1], TRUE);

	ioloop = io_loop_create();

	ssl_iostream_test_settings_server(&set);
	server = create_test_endpoint(fd[0], &set);
	client_set = ssl_iostream_test_settings_client();
	client_set->allow_invalid_cert = TRUE;
	client = create_test_endpoint(fd[1], client_set);
	client->client = TRUE;
	settings_free(client_set);

	test_assert(ssl_iostream_context_init_server(server->set, &server->ctx,
		    &error) == 0);
	test_assert(ssl_iostream_context_init_client(client->set, &client->ctx,
		    &error) == 0);

	client->other = server;
	server->other = client;

	test_assert(io_stream_create_ssl_server(server->ctx, NULL,
						&server->input, &server->output,
						&server->iostream, &error) == 0);
	test_assert(io_stream_create_ssl_client(client->ctx, "localhost", NULL, 0,
						&client->input, &client->output,
						&client->iostream, &error) == 0);

	o_stream_set_flush_callback(server->output, small_packets_flush_callback,
				    server);
	o_stream_set_flush_callback(client->output, small_packets_flush_callback,
				    client);

	server->io = io_add_istream(server->input, small_packets_input_callback,
				    server);
	client->io = io_add_istream(client->input, small_packets_input_callback,
				    client);

	test_assert(ssl_iostream_handshake(client->iostream) == 0);
	test_assert(ssl_iostream_handshake(server->iostream) == 0);

	struct timeout *to = timeout_add(5000, io_loop_stop, ioloop);

	io_loop_run(ioloop);

	timeout_remove(&to);

	test_assert(server->sent > MAX_SENT_BYTES ||
		    client->sent > MAX_SENT_BYTES);

	i_stream_unref(&server->input);
	o_stream_unref(&server->output);
	i_stream_unref(&client->input);
	o_stream_unref(&client->output);

	destroy_test_endpoint(&server);
	destroy_test_endpoint(&client);

	io_loop_destroy(&ioloop);
	ssl_iostream_context_cache_free();

	test_end();
}

static void cork_input_callback(struct test_endpoint *ep)
{
	const unsigned char *data;
	size_t size;
	ssize_t ret;

	while ((ret = i_stream_read_more(ep->input, &data, &size)) > 0) {
		test_assert(ep->last_write->used >= size);
		if (ep->last_write->used >= size) {
			test_assert(memcmp(ep->last_write->data, data,
					   size) == 0);
			buffer_delete(ep->last_write, 0, size);
		}
		i_stream_skip(ep->input, size);
	}
	if (ret < 0)
		test_assert(ep->input->stream_errno == 0);
	if (ep->last_write->used == 0)
		io_loop_stop(current_ioloop);
}

static void cork_timeout_callback(struct test_endpoint *ep)
{
	ep->failed = TRUE;
	io_loop_stop(current_ioloop);
}

/* Run ioloop until the client has read everything the server wrote */
static void test_iostream_ssl_cork_wait(struct test_endpoint *client)
{
	struct timeout *to;

	to = timeout_add(5000, cork_timeout_callback, client);
	io_loop_run(current_ioloop);
	timeout_remove(&to);
	test_assert(!client->failed);
	test_assert(client->last_write->used == 0);
}

static void
test_ssl_endpoints_create(struct test_endpoint **server_r,
			  struct test_endpoint **client_r)
{
	struct ssl_iostream_settings set, *client_set;
	struct test_endpoint *server, *client;
	int fd[2];
	const char *error;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0)
		i_fatal("socketpair() failed: %m");
	fd_set_nonblock(fd[0], TRUE);
	fd_set_nonblock(fd[1], TRUE);

	ssl_iostream_test_settings_server(&set);
	server = create_test_endpoint(fd[0], &set);
	client_set = ssl_iostream_test_settings_client();
	client_set->allow_invalid_cert = TRUE;
	client = create_test_endpoint(fd[1], client_set);
	client->client = TRUE;
	settings_free(client_set);

	test_assert(ssl_iostream_context_init_server(server->set, &server->ctx,
						     &error) == 0);
	test_assert(ssl_iostream_context_init_client(client->set, &client->ctx,
						     &error) == 0);

	client->other = server;
	server->other = client;

	test_assert(io_stream_create_ssl_server(server->ctx, NULL,
						&server->input, &server->output,
						&server->iostream,
						&error) == 0);
	test_assert(io_stream_create_ssl_client(client->ctx, "localhost",
						NULL, 0,
						&client->input, &client->output,
						&client->iostream,
						&error) == 0);
	o_stream_set_no_error_handling(server->output, TRUE);

	*server_r = server;
	*client_r = client;
}

static void
test_ssl_endpoints_destroy(struct test_endpoint **server,
			   struct test_endpoint **client)
{
	i_stream_unref(&(*server)->input);
	o_stream_unref(&(*server)->output);
	i_stream_unref(&(*client)->input);
	o_stream_unref(&(*client)->output);

	destroy_test_endpoint(server);
	destroy_test_endpoint(client);
	ssl_iostream_context_cache_free();
}

static void test_iostream_ssl_cork(void)
{
	static const char line[] = "hello world\n";
	static const size_t iov_lens[] = { 700, 0, 700, 8000 };
	struct test_endpoint *server, *client;
	struct ioloop *ioloop;
	struct ostream *plain_output;
	struct const_iovec iov[N_ELEMENTS(iov_lens)];
	unsigned char data[10000];
	uoff_t plain_offset;
	size_t pos;

	test_begin("ssl: o_stream_cork");

	ioloop = io_loop_create();
	test_ssl_endpoints_create(&server, &client);

	/* handshake */
	server->io = io_add_istream(server->input, handshake_input_callback,
				    server);
	client->io = io_add_istream(client->input, handshake_input_callback,
				    client);
	test_assert(ssl_iostream_handshake(client->iostream) == 0);
	io_loop_run(ioloop);
	test_assert(ssl_iostream_is_handshaked(server->iostream));
	test_assert(ssl_iostream_is_handshaked(client->iostream));
	io_remove(&server->io);
	io_remove(&client->io);
	client->io = io_add_istream(client->input, cork_input_callback, client);

	plain_output = server->iostream->plain_output;

	/* corked writes are only buffered, nothing reaches the plain ostream
	   until uncorking. (The output's max_buffer_size is 1024.) */
	plain_offset = plain_output->offset;
	o_stream_cork(server->output);
	for (unsigned int i = 0; i < 50; i++) {
		o_stream_nsend_str(server->output, line);
		buffer_append(client->last_write, line, strlen(line));
	}
	test_assert(plain_output->offset == plain_offset);
	test_assert(o_stream_get_buffer_used_size(server->output) ==
		    50 * strlen(line));
	o_stream_uncork(server->output);
	test_assert(server->output->stream_errno == 0);
	test_assert(plain_output->offset > plain_offset);
	test_assert(o_stream_get_buffer_used_size(server->output) == 0);
	test_iostream_ssl_cork_wait(client);

	/* uncorked writes are written immediately */
	plain_offset = plain_output->offset;
	o_stream_nsend_str(server->output, line);
	buffer_append(client->last_write, line, strlen(line));
	test_assert(plain_output->offset > plain_offset);
	test_iostream_ssl_cork_wait(client);

	/* a write larger than max_buffer_size doesn't overflow the stream */
	random_fill(data, sizeof(data));
	o_stream_set_max_buffer_size(server->output, 1024);
	o_stream_nsend(server->output, data, sizeof(data));
	buffer_append(client->last_write, data, sizeof(data));
	test_assert(!server->output->overflow);
	test_assert(o_stream_flush(server->output) >= 0);
	test_assert(server->output->stream_errno == 0);
	test_iostream_ssl_cork_wait(client);

	/* same while corked */
	o_stream_cork(server->output);
	o_stream_nsend(server->output, data, sizeof(data));
	buffer_append(client->last_write, data, sizeof(data));
	test_assert(!server->output->overflow);
	o_stream_uncork(server->output);
	test_assert(server->output->stream_errno == 0);
	test_iostream_ssl_cork_wait(client);

	/* same with multiple iovecs, so the full buffer is flushed in the
	   middle of an iovec. Do it uncorked and corked. */
	for (unsigned int n = 0; n < 2; n++) {
		pos = 0;
		for (unsigned int i = 0; i < N_ELEMENTS(iov_lens); i++) {
			iov[i].iov_base = data + pos;
			iov[i].iov_len = iov_lens[i];
			pos += iov_lens[i];
		}
		i_assert(pos <= sizeof(data));
		buffer_append(client->last_write, data, pos);
		if (n == 1)
			o_stream_cork(server->output);
		o_stream_nsendv(server->output, iov, N_ELEMENTS(iov));
		test_assert(!server->output->overflow);
		if (n == 1)
			o_stream_uncork(server->output);
		else
			test_assert(o_stream_flush(server->output) >= 0);
		test_assert(server->output->stream_errno == 0);
		test_iostream_ssl_cork_wait(client);
	}

	/* with unlimited max_buffer_size, corked writes don't grow the buffer
	   without limit. Full TLS records are written out. */
	o_stream_set_max_buffer_size(server->output, SIZE_MAX);
	plain_offset = plain_output->offset;
	o_stream_cork(server->output);
	for (unsigned int i = 0; i < 1000; i++) {
		o_stream_nsend(server->output, data, 100);
		buffer_append(client->last_write, data, 100);
	}
	test_assert(plain_output->offset > plain_offset);
	/* the SSL ostream's own buffer has less than one TLS record */
	test_assert(o_stream_get_buffer_used_size(server->output) -
		    o_stream_get_buffer_used_size(plain_output) <
		    SSL3_RT_MAX_PLAIN_LENGTH);
	o_stream_uncork(server->output);
	test_assert(server->output->stream_errno == 0);
	test_iostream_ssl_cork_wait(client);

	test_ssl_endpoints_destroy(&server, &client);
	io_loop_destroy(&ioloop);
	test_end();
}

static int handshake_flush_callback(struct test_endpoint *ep)
{
	int ret;

	ep->sent++;
	if ((ret = o_stream_flush(ep->output)) <= 0)
		return ret;
	/* pretend that there's more data to send after the handshake */
	return ssl_iostream_is_handshaked(ep->iostream) ? 1 : 0;
}

static void handshake_server_input_callback(struct test_endpoint *ep)
{
	/* reading continues the handshake */
	test_assert(i_stream_read(ep->input) >= 0);
}

static void handshake_flush_timeout(void *context ATTR_UNUSED)
{
	io_loop_stop(current_ioloop);
}

static void test_iostream_ssl_flush_before_handshake(void)
{
	static const char line[] = "hello world\n";
	struct test_endpoint *server, *client;
	struct ioloop *ioloop;
	struct timeout *to;

	test_begin("ssl: o_stream_flush() before handshake");

	ioloop = io_loop_create();
	test_ssl_endpoints_create(&server, &client);
	o_stream_set_flush_callback(server->output, handshake_flush_callback,
				    server);

	/* The client hasn't started the handshake yet. The flush callback
	   must not be called repeatedly while waiting for its input, even
	   though it keeps returning 0. */
	o_stream_set_flush_pending(server->output, TRUE);
	to = timeout_add_short(100, handshake_flush_timeout, NULL);
	io_loop_run(ioloop);
	timeout_remove(&to);
	test_assert(server->sent > 0 && server->sent < 10);

	/* The data can't be written until the handshake has finished, so
	   flushing must not return 1. */
	o_stream_nsend_str(server->output, line);
	buffer_append(client->last_write, line, strlen(line));
	test_assert(o_stream_flush(server->output) == 0);
	test_assert(o_stream_get_buffer_used_size(server->output) > 0);

	/* The flush callback isn't called repeatedly with buffered data
	   either. */
	server->sent = 0;
	to = timeout_add_short(100, handshake_flush_timeout, NULL);
	io_loop_run(ioloop);
	timeout_remove(&to);
	test_assert(server->sent < 10);
	server->sent = 0;

	/* After the handshake the flush callback is called again and the
	   data is written */
	server->io = io_add_istream(server->input,
				    handshake_server_input_callback, server);
	client->io = io_add_istream(client->input, cork_input_callback,
				    client);
	test_assert(ssl_iostream_handshake(client->iostream) == 0);
	test_iostream_ssl_cork_wait(client);
	test_assert(o_stream_get_buffer_used_size(server->output) == 0);
	test_assert(server->sent > 0);

	test_ssl_endpoints_destroy(&server, &client);
	io_loop_destroy(&ioloop);
	test_end();
}

static int finish_flush_callback(struct test_endpoint *ep)
{
	int ret = o_stream_finish(ep->output);

	test_assert(ret >= 0);
	if (ret > 0) {
		ep->finished = TRUE;
		io_loop_stop(current_ioloop);
	}
	return ret;
}

static void close_notify_input_callback(struct test_endpoint *ep)
{
	ssize_t ret;

	while ((ret = i_stream_read(ep->input)) > 0)
		i_stream_skip(ep->input, ret);
	if (ret == -1) {
		test_assert(ep->input->stream_errno == 0);
		ep->finished = TRUE;
		io_loop_stop(current_ioloop);
	}
}

static void test_iostream_ssl_finish(void)
{
	static const char line[] = "hello world\n";
	struct test_endpoint *server, *client;
	struct ioloop *ioloop;
	struct timeout *to;
	int ret;

	test_begin("ssl: o_stream_finish()");

	ioloop = io_loop_create();
	test_ssl_endpoints_create(&server, &client);

	/* finish the handshake */
	server->io = io_add_istream(server->input,
				    handshake_server_input_callback, server);
	client->io = io_add_istream(client->input, cork_input_callback,
				    client);
	o_stream_nsend_str(server->output, line);
	buffer_append(client->last_write, line, strlen(line));
	test_assert(ssl_iostream_handshake(client->iostream) == 0);
	test_iostream_ssl_cork_wait(client);

	/* Finishing sends the close_notify alert. If it can't be done
	   immediately, the flush callback must be called until it's done. */
	o_stream_set_flush_callback(server->output, finish_flush_callback,
				    server);
	ret = o_stream_finish(server->output);
	test_assert(ret >= 0);
	if (ret == 0) {
		to = timeout_add(5000, cork_timeout_callback, server);
		io_loop_run(ioloop);
		timeout_remove(&to);
		test_assert(!server->failed);
		test_assert(server->finished);
	}
	test_assert(o_stream_get_buffer_used_size(server->output) == 0);

	/* The client sees the close_notify alert as EOF */
	io_remove(&client->io);
	client->io = io_add_istream(client->input,
				    close_notify_input_callback, client);
	to = timeout_add(5000, cork_timeout_callback, client);
	io_loop_run(ioloop);
	timeout_remove(&to);
	test_assert(!client->failed);
	test_assert(client->finished);

	test_ssl_endpoints_destroy(&server, &client);
	io_loop_destroy(&ioloop);
	test_end();
}

static void test_iostream_ssl_channel_binding(void)
{
	static const char line[] = "hello world\n";
	struct test_endpoint *server, *client;
	struct ioloop *ioloop;
	const buffer_t *client_data, *server_data;
	const char *error;

	test_begin("ssl: channel binding tls-server-end-point");

	ioloop = io_loop_create();
	test_ssl_endpoints_create(&server, &client);

	/* not available before the handshake */
	test_assert(ssl_iostream_get_channel_binding(client->iostream,
		SSL_CHANNEL_BIND_TYPE_TLS_SERVER_END_POINT,
		&client_data, &error) < 0);

	server->io = io_add_istream(server->input,
				    handshake_server_input_callback, server);
	client->io = io_add_istream(client->input, cork_input_callback,
				    client);
	o_stream_nsend_str(server->output, line);
	buffer_append(client->last_write, line, strlen(line));
	test_assert(ssl_iostream_handshake(client->iostream) == 0);
	test_iostream_ssl_cork_wait(client);

	test_assert(ssl_iostream_get_channel_binding(client->iostream,
		SSL_CHANNEL_BIND_TYPE_TLS_SERVER_END_POINT,
		&client_data, &error) == 0);
	test_assert(ssl_iostream_get_channel_binding(server->iostream,
		SSL_CHANNEL_BIND_TYPE_TLS_SERVER_END_POINT,
		&server_data, &error) == 0);
	if (!test_has_failed()) {
		/* A certificate signed with SHA-256 or stronger */
		test_assert(client_data->used >= 32);
		test_assert(buffer_cmp(client_data, server_data));
	}

	test_ssl_endpoints_destroy(&server, &client);
	io_loop_destroy(&ioloop);
	test_end();
}

#ifdef HAVE_SSL_client_hello_get0_ciphers

static void append_be16(buffer_t *buf, size_t value)
{
	unsigned char data[2];

	i_assert(value <= UINT16_MAX);
	cpu16_to_be_unaligned((uint16_t)value, data);
	buffer_append(buf, data, sizeof(data));
}

/* OpenSSL never sends GREASE values as a client, so build the ClientHello
   by hand. */
static const buffer_t *
test_client_hello_create(const uint16_t *ciphers, unsigned int cipher_count)
{
	static const unsigned char extensions[] = {
		/* supported_groups: GREASE, x25519, secp256r1 */
		0x00, 0x0a, 0x00, 0x08, 0x00, 0x06,
		0x0a, 0x0a, 0x00, 0x1d, 0x00, 0x17,
		/* ec_point_formats: uncompressed */
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
	};
	buffer_t *hello = t_buffer_create(128);
	buffer_t *record = t_buffer_create(128);

	append_be16(hello, TLS1_2_VERSION);
	buffer_append_zero(hello, SSL3_RANDOM_SIZE);
	/* empty session ID */
	buffer_append_c(hello, 0);
	append_be16(hello, cipher_count * sizeof(ciphers[0]));
	for (unsigned int i = 0; i < cipher_count; i++)
		append_be16(hello, ciphers[i]);
	/* null compression only */
	buffer_append_c(hello, 1);
	buffer_append_c(hello, 0);
	append_be16(hello, sizeof(extensions));
	buffer_append(hello, extensions, sizeof(extensions));

	buffer_append_c(record, SSL3_RT_HANDSHAKE);
	append_be16(record, TLS1_2_VERSION);
	append_be16(record, SSL3_HM_HEADER_LENGTH + hello->used);
	buffer_append_c(record, SSL3_MT_CLIENT_HELLO);
	/* the handshake message length has 24 bits */
	buffer_append_c(record, 0);
	append_be16(record, hello->used);
	buffer_append_buf(record, hello, 0, SIZE_MAX);
	return record;
}

static const char *
test_client_hello_get_ja3(struct ssl_iostream_context *ctx,
			  const struct ssl_iostream_settings *set,
			  const uint16_t *ciphers, unsigned int cipher_count)
{
	const buffer_t *hello = test_client_hello_create(ciphers, cipher_count);
	struct test_endpoint *server;
	const char *error, *ja3;
	int fd[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0)
		i_fatal("socketpair() failed: %m");
	fd_set_nonblock(fd[0], TRUE);
	fd_set_nonblock(fd[1], TRUE);

	server = create_test_endpoint(fd[0], set);
	test_assert(io_stream_create_ssl_server(ctx, NULL,
						&server->input, &server->output,
						&server->iostream,
						&error) == 0);
	o_stream_set_no_error_handling(server->output, TRUE);

	test_assert(write(fd[1], hello->data, hello->used) ==
		    (ssize_t)hello->used);
	/* The handshake can't finish, so ssl_iostream_get_ja3() would return
	   NULL. The string itself is set already by the ClientHello. */
	(void)ssl_iostream_handshake(server->iostream);
	ja3 = t_strdup(server->iostream->ja3_str);

	destroy_test_endpoint(&server);
	i_close_fd(&fd[1]);
	return ja3;
}

static void test_iostream_ssl_ja3_grease_ciphers(void)
{
#define TEST_JA3(ciphers) "771," ciphers ",10-11,29-23,0"
#define TEST_JA3_NO_GREASE TEST_JA3("49199-49200-156")
	static const struct {
		uint16_t ciphers[5];
		unsigned int cipher_count;
		const char *ja3;
	} tests[] = {
		/* no GREASE */
		{ { 0xc02f, 0xc030, 0x009c }, 3, TEST_JA3_NO_GREASE },
		/* GREASE first, middle and last */
		{ { 0x0a0a, 0xc02f, 0xc030, 0x009c }, 4, TEST_JA3_NO_GREASE },
		{ { 0xc02f, 0x0a0a, 0xc030, 0x009c }, 4, TEST_JA3_NO_GREASE },
		{ { 0xc02f, 0xc030, 0x009c, 0x0a0a }, 4, TEST_JA3_NO_GREASE },
		/* two GREASE values */
		{ { 0x0a0a, 0xfafa, 0xc02f, 0xc030, 0x009c }, 5,
		  TEST_JA3_NO_GREASE },
		{ { 0x0a0a, 0xc02f, 0xc030, 0x009c, 0xfafa }, 5,
		  TEST_JA3_NO_GREASE },
		/* only GREASE */
		{ { 0x0a0a }, 1, TEST_JA3("") },
		{ { 0x0a0a, 0xfafa }, 2, TEST_JA3("") },
		/* similar to GREASE, but not GREASE */
		{ { 0x0a1a, 0x0a0b, 0x1a0a, 0x0b0b, 0xc02f }, 5,
		  TEST_JA3("2586-2571-6666-2827-49199") },
	};
	struct ssl_iostream_settings set;
	struct ssl_iostream_context *ctx;
	const char *error;

	test_begin("ssl: ja3 leaves out GREASE ciphers");

	struct ioloop *ioloop = io_loop_create();
	ssl_iostream_test_settings_server(&set);
	if (ssl_iostream_context_init_server(&set, &ctx, &error) < 0)
		i_fatal("server: %s", error);

	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		const char *ja3 = test_client_hello_get_ja3(ctx, &set,
			tests[i].ciphers, tests[i].cipher_count);
		test_assert_strcmp_idx(ja3, tests[i].ja3, i);
	}

	/* 0x0a0a, 0x1a1a, ..., 0xfafa */
	for (unsigned int i = 0; i < 16; i++) {
		const uint16_t ciphers[] = {
			0x0a0a + i * 0x1010, 0xc02f, 0xc030, 0x009c
		};
		const char *ja3 = test_client_hello_get_ja3(ctx, &set,
			ciphers, N_ELEMENTS(ciphers));
		test_assert_strcmp_idx(ja3, TEST_JA3_NO_GREASE, ciphers[0]);
	}

	ssl_iostream_context_unref(&ctx);
	io_loop_destroy(&ioloop);
	test_end();
}

#endif

int main(void)
{
	static void (*const test_functions[])(void) = {
		test_iostream_ssl_handshake,
		test_iostream_ssl_context_cache_alpn,
		test_iostream_ssl_group,
		test_iostream_ssl_get_buffer_avail_size,
		test_iostream_ssl_small_packets,
		test_iostream_ssl_cork,
		test_iostream_ssl_flush_before_handshake,
		test_iostream_ssl_finish,
		test_iostream_ssl_channel_binding,
#ifdef HAVE_SSL_client_hello_get0_ciphers
		test_iostream_ssl_ja3_grease_ciphers,
#endif
		NULL
	};
	ssl_iostream_openssl_init();
	int ret = test_run(test_functions);
	ssl_iostream_openssl_deinit();
	return ret;
}
