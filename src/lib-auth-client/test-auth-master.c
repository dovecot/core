/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "strescape.h"
#include "hostpid.h"
#include "ioloop.h"
#include "istream.h"
#include "istream-chain.h"
#include "ostream.h"
#include "time-util.h"
#include "sleep.h"
#include "unlink-directory.h"
#include "write-full.h"
#include "connection.h"
#include "master-interface.h"
#include "master-service-private.h"
#include "lib-event-private.h"
#include "test-common.h"
#include "test-subprocess.h"

#include "auth-master.h"

#include <unistd.h>
#include <signal.h>

#define TEST_SOCKET "./auth-master-test"
#define SERVER_KILL_TIMEOUT_SECS    20

static void main_deinit(void);

/*
 * Types
 */

struct server_connection {
	struct connection conn;

	void *context;

	pool_t pool;
};

typedef void test_server_init_t(void);
typedef bool test_client_init_t(void);

/*
 * State
 */

/* common */
static struct ioloop *ioloop;
static bool debug = FALSE;

/* server */
static struct io *io_listen;
static int fd_listen = -1;
static struct connection_list *server_conn_list;
static void (*test_server_input)(struct server_connection *conn);
static void (*test_server_init)(struct server_connection *conn);
static void (*test_server_deinit)(struct server_connection *conn);

/* client */

/*
 * Forward declarations
 */

/* server */
static void test_server_run(void);
static void server_connection_deinit(struct server_connection **_conn);

/* client */
static void test_client_deinit(void);

static int
test_client_passdb_lookup_simple(const char *user, bool retry,
				 const char **error_r);
static int
test_client_passdb_lookup_simple_async(const char *username, bool retry,
				       const char **error_r);
static int
test_client_passdb_lookup_parallel(const char *const *usernames,
				   bool retry, const char **error_r);
static int
test_client_userdb_lookup_simple(const char *user, bool retry,
				 const char **error_r);
static int
test_client_userdb_lookup_simple_async(const char *username, bool retry,
				       const char **error_r);
static int
test_client_userdb_lookup_parallel(const char *const *usernames,
				   bool retry, const char **error_r);

static int test_client_user_list_simple(void);
static int
test_client_user_list_timeout(unsigned int timeout_msecs,
			      unsigned int *count_r);

/* test*/
static void
test_run_client_server(test_client_init_t *client_test,
		       test_server_init_t *server_test) ATTR_NULL(2);

static void test_auth_user_info_export(void)
{
	string_t *str;
	struct auth_user_info info;

	i_zero(&info);

	test_begin("auth_user_info_export()");

	/* Setup info for auth_user_info_export call where the
	 * resulting auth request string should contain all
	 * real_ variables. */
	test_assert(net_addr2ip("192.168.1.1", &info.local_ip) == 0);
	test_assert(net_addr2ip("192.23.42.9", &info.real_local_ip) == 0);
	test_assert(net_addr2ip("10.42.3.223", &info.remote_ip) == 0);
	test_assert(net_addr2ip("192.168.1.2", &info.real_remote_ip) == 0);
	info.local_port = 57035;
	info.remote_port = 53075;
	info.real_remote_port = 64385;
	info.real_local_port = 57391;

	str = t_str_new(128);
	auth_user_info_export(str, &info);

	test_assert(strstr(str_c(str), "real_rip=192.168.1.2") != NULL);
	test_assert(strstr(str_c(str), "real_lip=192.23.42.9") != NULL);
	test_assert(strstr(str_c(str), "rip=10.42.3.223") != NULL);
	test_assert(strstr(str_c(str), "lip=192.168.1.1") != NULL);
	test_assert(strstr(str_c(str), "real_rport=64385") != NULL);
	test_assert(strstr(str_c(str), "rport=53075") != NULL);
	test_assert(strstr(str_c(str), "real_lport=57391") != NULL);
	test_assert(strstr(str_c(str), "lport=57035") != NULL);

	/* Setup info for auth_user_info_export call where the
	 * resulting auth request string should not contain any
	 * real_ variables. */
	test_assert(net_addr2ip("10.42.3.223", &info.real_remote_ip) == 0);
	test_assert(net_addr2ip("192.168.1.1", &info.real_local_ip) == 0);
	info.real_remote_port = 53075;
	info.real_local_port = 57035;

	str_truncate(str, 0);
	auth_user_info_export(str, &info);

	test_assert(strstr(str_c(str), "rip=10.42.3.223") != NULL);
	test_assert(strstr(str_c(str), "lip=192.168.1.1") != NULL);
	test_assert(strstr(str_c(str), "lport=57035") != NULL);
	test_assert(strstr(str_c(str), "rport=53075") != NULL);
	/* The following fields should not be part of the string as
	 * they are matching with their non-real counterparts */
	test_assert(strstr(str_c(str), "real_lport") == NULL);
	test_assert(strstr(str_c(str), "real_rport") == NULL);
	test_assert(strstr(str_c(str), "real_rip") == NULL);
	test_assert(strstr(str_c(str), "real_lip") == NULL);

	test_end();
}

static void test_auth_forward_field_is_valid(void)
{
	static const struct {
		const char *key;
		const char *value;
		bool valid;
	} tests[] = {
		{ "key", "value", TRUE },
		{ "key", "", TRUE },
		{ "key", NULL, TRUE },
		{ "key", "k=\303\244", TRUE },
		/* TAB, CR and LF are plausible in real passdb values, so they
		   are legitimate in values */
		{ "key", "a\tb", TRUE },
		{ "key", "a\rb", TRUE },
		{ "key", "a\nb", TRUE },
		/* ... but no other control character is, not even the
		   tabescape byte itself */
		{ "key", "a\001b", FALSE },
		{ "key", "\033[2J\033[H", FALSE },
		{ "key", "v\010\010", FALSE },
		{ "key", "v\177", FALSE },
		{ "key", "\013v", FALSE },
		{ "key", "\002", FALSE },
		/* keys must be non-empty and free of any control character */
		{ "", "value", FALSE },
		{ "", NULL, FALSE },
		{ "k\033", "value", FALSE },
		{ "\033k", NULL, FALSE },
		{ "a\tb", "value", FALSE },
		{ "a\rb", "value", FALSE },
		{ "a\nb", "value", FALSE },
		{ "a\001b", "value", FALSE },
		{ "k\177", "value", FALSE },
		/* '=' in a key would be re-parsed as a key/value separator */
		{ "a=b", "value", FALSE },
		{ "=", NULL, FALSE },
	};

	test_begin("auth_forward_field_is_valid()");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_assert_idx(auth_forward_field_is_valid(
			tests[i].key, tests[i].value) == tests[i].valid, i);
	}
	test_end();
}

static void test_auth_forward_field_line_is_valid(void)
{
	static const struct {
		const char *line;
		bool valid;
	} tests[] = {
		{ "key=value", TRUE },
		{ "key=", TRUE },
		{ "key", TRUE },
		{ "key=a=b", TRUE },
		{ "key=a\tb", TRUE },
		{ "", FALSE },
		{ "=value", FALSE },
		{ "k\033=value", FALSE },
		{ "k\t=value", FALSE },
		{ "\033", FALSE },
		{ "key=\033[2J", FALSE },
		{ "key=v\177", FALSE },
	};

	test_begin("auth_forward_field_line_is_valid()");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_assert_idx(auth_forward_field_line_is_valid(
			tests[i].line) == tests[i].valid, i);
	}
	test_end();
}

static void test_auth_session_id_is_valid(void)
{
	static const struct {
		const char *session_id;
		bool chars_valid;
		bool valid;
	} tests[] = {
		{ "abc", TRUE, TRUE },
		{ "kLmN0pQr/sT+uVw=", TRUE, TRUE },
		{ "!#$%&'()*+,-./:;<=>?@[]^_`{|}~", TRUE, TRUE },
		/* exactly AUTH_MAX_SESSION_ID_LEN bytes */
		{ "0123456789012345678901234567890123456789"
		  "012345678901234567890123", TRUE, TRUE },
		/* one byte too long: only the length-limited check fails */
		{ "0123456789012345678901234567890123456789"
		  "0123456789012345678901234", TRUE, FALSE },
		/* a 64-byte ID after two LMTP proxy hops */
		{ "0123456789012345678901234567890123456789"
		  "012345678901234567890123:P1:P1", TRUE, FALSE },
		{ "", FALSE, FALSE },
		{ "a b", FALSE, FALSE },
		{ "a\tb", FALSE, FALSE },
		{ "a\rb", FALSE, FALSE },
		{ "a\nb", FALSE, FALSE },
		{ "\033[2J", FALSE, FALSE },
		{ "a\177", FALSE, FALSE },
		/* IMAP quoted-specials */
		{ "a\"b", FALSE, FALSE },
		{ "a\\b", FALSE, FALSE },
		{ "\303\244", FALSE, FALSE },
	};

	test_begin("auth_session_id_is_valid()");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		test_assert_idx(auth_session_id_chars_valid(
					tests[i].session_id) ==
				tests[i].chars_valid, i);
		test_assert_idx(auth_session_id_is_valid(tests[i].session_id) ==
				tests[i].valid, i);
	}
	test_end();
}

/*
 * Connection refused
 */

/* server */

static void test_server_connection_refused(void)
{
	i_close_fd(&fd_listen);
	test_subprocess_notify_signal_send_parent(SIGUSR1);
	test_subprocess_sleep_intr_secs(500);
}

/* client */

static bool test_client_connection_refused(void)
{
	const char *error;
	int ret;

	test_expect_error_string("Connection refused");
	ret = test_client_passdb_lookup_simple("harrie", FALSE, &error);
	test_out_reason("run (ret == -1)", ret == -1, error);

	test_expect_error_string("Connection refused");
	ret = test_client_passdb_lookup_simple_async("harrie", FALSE, &error);
	test_out_reason("run async (ret == -1)", ret == -1, error);

	return FALSE;
}

/* test */

static void test_connection_refused(void)
{
	test_begin("connection refused");
	test_run_client_server(test_client_connection_refused,
			       test_server_connection_refused);
	test_end();
}

/*
 * Connection timed out
 */

/* server */

static void test_connection_timed_out_input(struct server_connection *conn)
{
	i_sleep_intr_secs(5);
	server_connection_deinit(&conn);
}

static void test_server_connection_timed_out(void)
{
	test_server_input = test_connection_timed_out_input;
	test_server_run();
}

/* client */

static bool test_client_connection_timed_out(void)
{
	time_t time;
	const char *error;
	int ret;

	io_loop_time_refresh();

	time = ioloop_time;
	test_expect_error_string("Connecting timed out");
	ret = test_client_passdb_lookup_simple("harrie", FALSE, &error);
	test_out_reason("run (ret == -1)", ret == -1, error);

	io_loop_time_refresh();
	test_out("timeout", (ioloop_time - time) < 5);

	time = ioloop_time;
	test_expect_error_string("Connecting timed out");
	ret = test_client_passdb_lookup_simple_async("harrie", FALSE, &error);
	test_out_reason("run async (ret == -1)", ret == -1, error);

	io_loop_time_refresh();
	test_out("timeout", (ioloop_time - time) < 5);
	return FALSE;
}

/* test */

static void test_connection_timed_out(void)
{
	test_begin("connection timed out");
	test_run_client_server(test_client_connection_timed_out,
			       test_server_connection_timed_out);
	test_end();
}

/*
 * Bad VERSION
 */

/* server */

static void test_bad_version_input(struct server_connection *conn)
{
	server_connection_deinit(&conn);
}

static void test_bad_version_init(struct server_connection *conn)
{
	o_stream_nsend_str(conn->conn.output, "VERSION\t666\t666\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_bad_version(void)
{
	test_server_init = test_bad_version_init;
	test_server_input = test_bad_version_input;
	test_server_run();
}

/* client */

static bool test_client_bad_version(void)
{
	const char *error;
	int ret;

	test_expect_error_string("Socket supports major version 666");
	ret = test_client_passdb_lookup_simple("harrie", FALSE, &error);
	test_out_reason("run (ret == -1)", ret == -1, error);

	test_expect_error_string("Socket supports major version 666");
	ret = test_client_passdb_lookup_simple_async("harrie", FALSE, &error);
	test_out_reason("run async (ret == -1)", ret == -1, error);

	return FALSE;
}

/* test */

static void test_bad_version(void)
{
	test_begin("bad version");
	test_run_client_server(test_client_bad_version,
			       test_server_bad_version);
	test_end();
}

/*
 * Disconnect VERSION
 */

/* server */

static void test_disconnect_version_input(struct server_connection *conn)
{
	const char *line;

	line = i_stream_read_next_line(conn->conn.input);
	if (line == NULL) {
		if (conn->conn.input->eof)
			server_connection_deinit(&conn);
		return;
	}
	server_connection_deinit(&conn);
}

static void test_disconnect_version_init(struct server_connection *conn)
{
	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_disconnect_version(void)
{
	test_server_init = test_disconnect_version_init;
	test_server_input = test_disconnect_version_input;
	test_server_run();
}

/* client */

static bool test_client_disconnect_version(void)
{
	const char *error;
	int ret;

	test_expect_error_string("Disconnected unexpectedly");
	ret = test_client_passdb_lookup_simple("harrie", FALSE, &error);
	test_out_reason("run (ret == -1)", ret == -1, error);

	test_expect_error_string("Disconnected unexpectedly");
	ret = test_client_passdb_lookup_simple_async("harrie", FALSE, &error);
	test_out_reason("run async (ret == -1)", ret == -1, error);

	return FALSE;
}

/* test */

static void test_disconnect_version(void)
{
	test_begin("disconnect version");
	test_run_client_server(test_client_disconnect_version,
			       test_server_disconnect_version);
	test_end();
}

/*
 * Passdb FAIL
 */

/* server */

enum _passdb_fail_state {
	PASSDB_FAIL_STATE_VERSION = 0,
	PASSDB_FAIL_STATE_PASS
};

struct _passdb_fail_server {
	enum _passdb_fail_state state;

	bool not_found:1;
};

static void test_passdb_fail_input(struct server_connection *conn)
{
	struct _passdb_fail_server *ctx =
		(struct _passdb_fail_server *)conn->context;
	const char *const *args;
	unsigned int id;
	const char *line;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case PASSDB_FAIL_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = PASSDB_FAIL_STATE_PASS;
			continue;
		case PASSDB_FAIL_STATE_PASS:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "PASS") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &id) < 0 || args[2] == NULL) {
				i_error("Bad PASS request");
				server_connection_deinit(&conn);
				return;
			}
			if (strcmp(args[2], "henk") == 0) {
				line = t_strdup_printf("NOTFOUND\t%u\n", id);
			} else if (strcmp(args[2], "holger") == 0) {
				/* hang */
				return;
			} else if (strcmp(args[2], "hendrik") == 0) {
				server_connection_deinit(&conn);
				return;
			} else {
				line = t_strdup_printf(
					"FAIL\t%u\t"
					"reason=You shall not pass!!\n", id);
			}
			o_stream_nsend_str(conn->conn.output, line);
			server_connection_deinit(&conn);
			return;
		}
		i_unreached();
	}
}

static void test_passdb_fail_init(struct server_connection *conn)
{
	struct _passdb_fail_server *ctx;

	ctx = p_new(conn->pool, struct _passdb_fail_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_passdb_fail(void)
{
	test_server_init = test_passdb_fail_init;
	test_server_input = test_passdb_fail_input;
	test_server_run();
}

/* client */

static bool test_client_passdb_fail(void)
{
	const char *error;
	int ret;

	ret = test_client_passdb_lookup_simple("harrie", FALSE, &error);
	test_out("run (ret == -2)", ret == -2);
	test_assert(error != NULL &&
		    strcmp(error, "You shall not pass!!") == 0);

	ret = test_client_passdb_lookup_simple_async("harrie", FALSE, &error);
	test_out("run async (ret == -2)", ret == -2);
	test_assert(error != NULL &&
		    strcmp(error, "You shall not pass!!") == 0);

	return FALSE;
}

static bool test_client_passdb_notfound(void)
{
	const char *error;
	int ret;

	ret = test_client_passdb_lookup_simple("henk", FALSE, &error);
	test_out("run (ret == 0)", ret == 0);
	test_assert(error == NULL);

	ret = test_client_passdb_lookup_simple_async("henk", FALSE, &error);
	test_out("run async (ret == 0)", ret == 0);
	test_assert(error == NULL);

	ret = test_client_passdb_lookup_simple_async("henk\tbogus", FALSE,
						     &error);
	test_out("run async invalid (ret == 0)", ret == 0);
	test_assert(error == NULL);

	return FALSE;
}

static bool test_client_passdb_timeout(void)
{
	const char *error;
	int ret;

	ret = test_client_passdb_lookup_simple("holger", FALSE, &error);
	test_out("run (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(
			error, "Auth server request timed out after"));

	ret = test_client_passdb_lookup_simple_async("holger", FALSE, &error);
	test_out("run async (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(
			error, "Auth server request timed out after"));

	return FALSE;
}

static bool test_client_passdb_disconnect(void)
{
	const char *error;
	int ret;

	test_expect_error_string("Disconnected unexpectedly");
	ret = test_client_passdb_lookup_simple("hendrik", FALSE, &error);
	test_out("run (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	test_expect_error_string("Disconnected unexpectedly");
	ret = test_client_passdb_lookup_simple_async("hendrik", FALSE, &error);
	test_out("run async (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	return FALSE;
}

static bool test_client_passdb_reconnect(void)
{
	const char *error;
	int ret;

	test_expect_errors(2);
	ret = test_client_passdb_lookup_simple("hendrik", TRUE, &error);
	test_out("run (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	test_expect_errors(2);
	ret = test_client_passdb_lookup_simple_async("hendrik", TRUE, &error);
	test_out("run async (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	return FALSE;
}

/* test */

static void test_passdb_fail(void)
{
	test_begin("passdb fail");
	test_run_client_server(test_client_passdb_fail,
			       test_server_passdb_fail);
	test_end();

	test_begin("passdb notfound");
	test_run_client_server(test_client_passdb_notfound,
			       test_server_passdb_fail);
	test_end();

	test_begin("passdb timeout");
	test_run_client_server(test_client_passdb_timeout,
			       test_server_passdb_fail);
	test_end();

	test_begin("passdb disconnect");
	test_run_client_server(test_client_passdb_disconnect,
			       test_server_passdb_fail);
	test_end();

	test_begin("passdb reconnect");
	test_run_client_server(test_client_passdb_reconnect,
			       test_server_passdb_fail);
	test_end();
}

/*
 * Userdb FAIL
 */

/* server */

enum _userdb_fail_state {
	USERDB_FAIL_STATE_VERSION = 0,
	USERDB_FAIL_STATE_USER
};

struct _userdb_fail_server {
	enum _userdb_fail_state state;

	bool not_found:1;
};

static void test_userdb_fail_input(struct server_connection *conn)
{
	struct _userdb_fail_server *ctx =
		(struct _userdb_fail_server *)conn->context;
	const char *const *args;
	unsigned int id;
	const char *line;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case USERDB_FAIL_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = USERDB_FAIL_STATE_USER;
			continue;
		case USERDB_FAIL_STATE_USER:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "USER") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &id) < 0) {
				i_error("Bad USER request");
				server_connection_deinit(&conn);
				return;
			}
			if (strcmp(args[2], "henk") == 0) {
				line = t_strdup_printf("NOTFOUND\t%u\n", id);
			} else if (strcmp(args[2], "holger") == 0) {
				/* hang */
				return;
			} else if (strcmp(args[2], "hendrik") == 0) {
				server_connection_deinit(&conn);
				return;
			} else {
				line = t_strdup_printf("FAIL\t%u\t"
					"reason=It is no use!\n", id);
			}
			o_stream_nsend_str(conn->conn.output, line);
			server_connection_deinit(&conn);
			return;
		}
		i_unreached();
	}
}

static void test_userdb_fail_init(struct server_connection *conn)
{
	struct _userdb_fail_server *ctx;

	ctx = p_new(conn->pool, struct _userdb_fail_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_userdb_fail(void)
{
	test_server_init = test_userdb_fail_init;
	test_server_input = test_userdb_fail_input;
	test_server_run();
}

/* client */

static bool test_client_userdb_fail(void)
{
	const char *error;
	int ret;

	ret = test_client_userdb_lookup_simple("harrie", FALSE, &error);
	test_out("run (ret == -2)", ret == -2);
	test_assert(error != NULL &&
		    strcmp(error, "It is no use!") == 0);

	ret = test_client_userdb_lookup_simple_async("harrie", FALSE, &error);
	test_out("run async (ret == -2)", ret == -2);
	test_assert(error != NULL &&
		    strcmp(error, "It is no use!") == 0);

	return FALSE;
}

static bool test_client_userdb_notfound(void)
{
	const char *error;
	int ret;

	ret = test_client_userdb_lookup_simple("henk", FALSE, &error);
	test_out("run (ret == 0)", ret == 0);
	test_assert(error == NULL);

	ret = test_client_userdb_lookup_simple_async("henk", FALSE, &error);
	test_out("run async (ret == 0)", ret == 0);
	test_assert(error == NULL);

	ret = test_client_userdb_lookup_simple_async("henk\tbogus", FALSE,
						     &error);
	test_out("run async invalid (ret == 0)", ret == 0);
	test_assert(error == NULL);

	return FALSE;
}

static bool test_client_userdb_timeout(void)
{
	const char *error;
	int ret;

	ret = test_client_userdb_lookup_simple("holger", FALSE, &error);
	test_out("run (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(
			error, "Auth server request timed out after"));

	ret = test_client_userdb_lookup_simple_async("holger", FALSE, &error);
	test_out("run async (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(
			error, "Auth server request timed out after"));

	return FALSE;
}

static bool test_client_userdb_disconnect(void)
{
	const char *error;
	int ret;

	test_expect_error_string("Disconnected unexpectedly");
	ret = test_client_userdb_lookup_simple("hendrik", FALSE, &error);
	test_out("run (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	test_expect_error_string("Disconnected unexpectedly");
	ret = test_client_userdb_lookup_simple_async("hendrik", FALSE, &error);
	test_out("run async (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	return FALSE;
}

static bool test_client_userdb_reconnect(void)
{
	const char *error;
	int ret;

	test_expect_errors(2);
	ret = test_client_userdb_lookup_simple("hendrik", TRUE, &error);
	test_out("run (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	test_expect_errors(2);
	ret = test_client_userdb_lookup_simple_async("hendrik", TRUE, &error);
	test_out("run async (ret == -1)", ret == -1);
	test_assert(error != NULL &&
		    str_begins_with(error,
			"Unexpectedly disconnected from auth service"));

	return FALSE;
}

/* test */

static void test_userdb_fail(void)
{
	test_begin("userdb fail");
	test_run_client_server(test_client_userdb_fail,
			       test_server_userdb_fail);
	test_end();

	test_begin("userdb notfound");
	test_run_client_server(test_client_userdb_notfound,
			       test_server_userdb_fail);
	test_end();

	test_begin("userdb timeout");
	test_run_client_server(test_client_userdb_timeout,
			       test_server_userdb_fail);
	test_end();

	test_begin("userdb disconnect");
	test_run_client_server(test_client_userdb_disconnect,
			       test_server_userdb_fail);
	test_end();

	test_begin("userdb reconnect");
	test_run_client_server(test_client_userdb_reconnect,
			       test_server_userdb_fail);
	test_end();
}

/*
 * User list FAIL
 */

/* server */

enum _user_list_fail_state {
	USER_LIST_FAIL_STATE_VERSION = 0,
	USER_LIST_FAIL_STATE_USER
};

struct _user_list_fail_server {
	enum _user_list_fail_state state;
};

static void test_user_list_fail_input(struct server_connection *conn)
{
	struct _user_list_fail_server *ctx =
		(struct _user_list_fail_server *)conn->context;
	const char *const *args;
	unsigned int id;
	const char *line;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case USER_LIST_FAIL_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = USER_LIST_FAIL_STATE_USER;
			continue;
		case USER_LIST_FAIL_STATE_USER:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "LIST") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &id) < 0) {
				i_error("Bad LIST request");
				server_connection_deinit(&conn);
				return;
			}
			line = t_strdup_printf("DONE\t%u\tfail\n", id);
			o_stream_nsend_str(conn->conn.output, line);
			server_connection_deinit(&conn);
			return;
		}
		i_unreached();
	}
}

static void test_user_list_fail_init(struct server_connection *conn)
{
	struct _user_list_fail_server *ctx;

	ctx = p_new(conn->pool, struct _user_list_fail_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_user_list_fail(void)
{
	test_server_init = test_user_list_fail_init;
	test_server_input = test_user_list_fail_input;
	test_server_run();
}

/* client */

static bool test_client_user_list_fail(void)
{
	int ret;

	ret = test_client_user_list_simple();
	test_out("run (ret < 0)", ret < 0);

	return FALSE;
}

/* test */

static void test_user_list_fail(void)
{
	test_begin("user list fail");
	test_expect_errors(1);
	test_run_client_server(test_client_user_list_fail,
			       test_server_user_list_fail);
	test_end();
}

/*
 * Passdb lookup
 */

/* server */

enum _passdb_lookup_state {
	PASSDB_LOOKUP_STATE_VERSION = 0,
	PASSDB_LOOKUP_STATE_PASS
};

struct _passdb_lookup_server {
	enum _passdb_lookup_state state;
};

static void test_passdb_lookup_input(struct server_connection *conn)
{
	struct _passdb_lookup_server *ctx =
		(struct _passdb_lookup_server *)conn->context;
	const char *const *args;
	unsigned int id;
	const char *line;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case PASSDB_LOOKUP_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = PASSDB_LOOKUP_STATE_PASS;
			continue;
		case PASSDB_LOOKUP_STATE_PASS:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "PASS") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &id) < 0) {
				i_error("Bad PASS request");
				server_connection_deinit(&conn);
				return;
			}
			line = t_strdup_printf("PASS\t%u\tuser=frop\n", id);
			o_stream_nsend_str(conn->conn.output, line);
			continue;
		}
		i_unreached();
	}
}

static void test_passdb_lookup_init(struct server_connection *conn)
{
	struct _passdb_lookup_server *ctx;

	ctx = p_new(conn->pool, struct _passdb_lookup_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_passdb_lookup(void)
{
	test_server_init = test_passdb_lookup_init;
	test_server_input = test_passdb_lookup_input;
	test_server_run();
}

/* client */

static bool test_client_passdb_lookup(void)
{
	const char *error;
	int ret;

	ret = test_client_passdb_lookup_simple("harrie", FALSE, &error);
	test_out("run (ret > 0)", ret > 0);

	ret = test_client_passdb_lookup_simple_async("harrie", FALSE, &error);
	test_out("run_async (ret > 0)", ret > 0);

	const char *const usernames[] = { "henk", "hans", "harrie", NULL };
	ret = test_client_passdb_lookup_parallel(usernames, FALSE, &error);
	test_out("run parallel (ret > 0)", ret > 0);

	return FALSE;
}

/* test */

static void test_passdb_lookup(void)
{
	test_begin("passdb lookup");
	test_run_client_server(test_client_passdb_lookup,
			       test_server_passdb_lookup);
	test_end();
}

/*
 * Userdb lookup
 */

/* server */

enum _userdb_lookup_state {
	USERDB_LOOKUP_STATE_VERSION = 0,
	USERDB_LOOKUP_STATE_PASS
};

struct _userdb_lookup_server {
	enum _userdb_lookup_state state;
};

static void test_userdb_lookup_input(struct server_connection *conn)
{
	struct _userdb_lookup_server *ctx =
		(struct _userdb_lookup_server *)conn->context;
	const char *const *args;
	unsigned int id;
	const char *line;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case USERDB_LOOKUP_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = USERDB_LOOKUP_STATE_PASS;
			continue;
		case USERDB_LOOKUP_STATE_PASS:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "USER") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &id) < 0) {
				i_error("Bad PASS request");
				server_connection_deinit(&conn);
				return;
			}
			line = t_strdup_printf(
				"USER\t%u\tharrie\t"
				"uid=1000\tgid=110\thome=/home/harrie\n", id);
			o_stream_nsend_str(conn->conn.output, line);
			continue;
		}
		i_unreached();
	}
}

static void test_userdb_lookup_init(struct server_connection *conn)
{
	struct _userdb_lookup_server *ctx;

	ctx = p_new(conn->pool, struct _userdb_lookup_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_userdb_lookup(void)
{
	test_server_init = test_userdb_lookup_init;
	test_server_input = test_userdb_lookup_input;
	test_server_run();
}

/* client */

static bool test_client_userdb_lookup(void)
{
	const char *error;
	int ret;

	ret = test_client_userdb_lookup_simple("harrie", FALSE, &error);
	test_out("run (ret > 0)", ret > 0);

	ret = test_client_userdb_lookup_simple_async("harrie", FALSE, &error);
	test_out("run async (ret > 0)", ret > 0);

	const char *const usernames[] = { "henk", "hans", "harrie", NULL };
	ret = test_client_userdb_lookup_parallel(usernames, FALSE, &error);
	test_out("run parallel (ret > 0)", ret > 0);

	return FALSE;
}

/* test */

static void test_userdb_lookup(void)
{
	test_begin("userdb lookup");
	test_run_client_server(test_client_userdb_lookup,
			       test_server_userdb_lookup);
	test_end();
}

/*
 * Userdb lookup with event parent
 */

static string_t *test_event_parent_log;

static void ATTR_FORMAT(2, 0)
test_event_parent_debug_handler(const struct failure_context *ctx ATTR_UNUSED,
				const char *format, va_list args)
{
	va_list args_copy;

	VA_COPY(args_copy, args);
	str_vprintfa(test_event_parent_log, format, args_copy);
	str_append_c(test_event_parent_log, '\n');
	va_end(args_copy);
}

/* client */

static bool test_client_userdb_lookup_event_parent(void)
{
	failure_callback_t *fatal_handler, *error_handler, *info_handler;
	failure_callback_t *debug_handler;
	struct auth_master_connection *auth_conn;
	struct auth_user_info info;
	const char *const *fields;
	const char *username_out;
	struct event *parent;
	pool_t pool;
	int ret;

	parent = event_create(NULL);
	event_set_append_log_prefix(parent, "parent: ");

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;
	info.event_parent = parent;

	pool = pool_alloconly_create("test", 1024);
	test_event_parent_log = str_new(default_pool, 256);

	i_get_failure_handlers(&fatal_handler, &error_handler, &info_handler,
			       &debug_handler);
	i_set_debug_handler(test_event_parent_debug_handler);

	auth_conn = auth_master_init(TEST_SOCKET, AUTH_MASTER_FLAG_DEBUG);
	auth_master_set_timeout(auth_conn, 1000);
	ret = auth_master_user_lookup(auth_conn, "harrie", &info,
				      pool, &username_out, &fields);
	auth_master_deinit(&auth_conn);

	i_set_debug_handler(debug_handler);
	if (debug)
		fputs(str_c(test_event_parent_log), stderr);

	test_out("run (ret > 0)", ret > 0);
	test_out("lookup log has event parent and auth-master prefixes",
		 strstr(str_c(test_event_parent_log),
			"parent: auth-master: userdb lookup(harrie): ") != NULL);
	test_out("request log has event parent and auth-master prefixes",
		 strstr(str_c(test_event_parent_log),
			"parent: auth-master: userdb lookup(harrie): "
			"request [") != NULL);

	str_free(&test_event_parent_log);
	pool_unref(&pool);
	event_unref(&parent);
	return FALSE;
}

static int
test_client_request_event_callback(
	const struct auth_master_reply *reply ATTR_UNUSED, int *replies)
{
	(*replies)++;
	return 1;
}

static bool test_client_request_set_event(void)
{
	failure_callback_t *fatal_handler, *error_handler, *info_handler;
	failure_callback_t *debug_handler;
	struct auth_master_connection *auth_conn;
	struct auth_master_request *req;
	struct event *parent;
	int replies = 0;

	parent = event_create(NULL);
	event_set_append_log_prefix(parent, "parent: ");
	test_event_parent_log = str_new(default_pool, 256);

	i_get_failure_handlers(&fatal_handler, &error_handler, &info_handler,
			       &debug_handler);
	i_set_debug_handler(test_event_parent_debug_handler);

	auth_conn = auth_master_init(TEST_SOCKET, AUTH_MASTER_FLAG_DEBUG);
	auth_master_set_timeout(auth_conn, 1000);
	req = auth_master_request(auth_conn, "USER",
				  (const unsigned char *)"harrie", 6,
				  test_client_request_event_callback, &replies);
	auth_master_request_set_event(req, parent);
	(void)auth_master_request_wait(req);
	auth_master_deinit(&auth_conn);

	i_set_debug_handler(debug_handler);
	if (debug)
		fputs(str_c(test_event_parent_log), stderr);

	test_out("run (replies == 1)", replies == 1);
	test_out("request log has event parent and auth-master prefixes",
		 strstr(str_c(test_event_parent_log),
			"parent: auth-master: request [") != NULL);

	str_free(&test_event_parent_log);
	event_unref(&parent);
	return FALSE;
}

/* test */

static void test_userdb_lookup_event_parent(void)
{
	test_begin("userdb lookup event parent");
	test_run_client_server(test_client_userdb_lookup_event_parent,
			       test_server_userdb_lookup);
	test_end();
}

static void test_request_set_event(void)
{
	test_begin("request set event");
	test_run_client_server(test_client_request_set_event,
			       test_server_userdb_lookup);
	test_end();
}

/*
 * Invalid lookup event
 */

static string_t *test_invalid_event_fields, *test_invalid_event_log;

static bool
test_invalid_event_callback(struct event *event, enum event_callback_type type,
			    struct failure_context *ctx ATTR_UNUSED,
			    const char *fmt ATTR_UNUSED,
			    va_list args ATTR_UNUSED)
{
	if (type != EVENT_CALLBACK_TYPE_SEND ||
	    event_find_field_recursive_str(event, "user") == NULL)
		return TRUE;
	if (str_len(test_invalid_event_fields) == 0) {
		str_printfa(test_invalid_event_fields,
			    "user=%s protocol=%s session=%s local_name=%s",
			    event_find_field_recursive_str(event, "user"),
			    event_find_field_recursive_str(event, "protocol"),
			    event_find_field_recursive_str(event, "session"),
			    event_find_field_recursive_str(event, "local_name"));
	}
	return TRUE;
}

static void ATTR_FORMAT(2, 0)
test_invalid_debug_handler(const struct failure_context *ctx ATTR_UNUSED,
			   const char *format, va_list args)
{
	va_list args_copy;

	VA_COPY(args_copy, args);
	str_vprintfa(test_invalid_event_log, format, args_copy);
	str_append_c(test_invalid_event_log, '\n');
	va_end(args_copy);
}

static void
test_client_invalid_passdb_callback(struct ioloop *ioloop,
				    int result ATTR_UNUSED,
				    const char *const *fields ATTR_UNUSED)
{
	io_loop_stop(ioloop);
}

static void
test_client_invalid_userdb_callback(struct ioloop *ioloop,
				    int result ATTR_UNUSED,
				    const char *username ATTR_UNUSED,
				    const char *const *fields ATTR_UNUSED)
{
	io_loop_stop(ioloop);
}

static bool test_client_invalid_lookup_event(void)
{
	static const struct {
		const char *user, *protocol, *session_id, *local_name;
		const char *expected_user, *expected_fields;
	} tests[] = {
		{ "hen\tk", "test", "sess", "local", "hen?k",
		  "user=hen?k protocol=test session=sess local_name=local" },
		{ "henk", "te\rst", "s\nid", "lo\tcal", "henk",
		  "user=henk protocol=te?st session=s?id local_name=lo?cal" },
		/* is_valid_string() accepts \x01, but it is not printable */
		{ "he\x01nk", "te\rst", "sess", "local", "he?nk",
		  "user=he?nk protocol=te?st session=sess local_name=local" },
	};
	failure_callback_t *fatal_handler, *error_handler, *info_handler;
	failure_callback_t *debug_handler;
	struct event *parent;

	parent = event_create(NULL);
	event_register_callback(test_invalid_event_callback);
	i_get_failure_handlers(&fatal_handler, &error_handler, &info_handler,
			       &debug_handler);
	i_set_debug_handler(test_invalid_debug_handler);
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		for (unsigned int j = 0; j < 2; j++) {
			struct auth_master_connection *auth_conn;
			struct ioloop *ioloop;
			struct auth_user_info info;

			i_zero(&info);
			info.protocol = tests[i].protocol;
			info.session_id = tests[i].session_id;
			info.local_name = tests[i].local_name;
			info.event_parent = parent;

			test_invalid_event_fields = str_new(default_pool, 128);
			test_invalid_event_log = str_new(default_pool, 256);
			ioloop = io_loop_create();
			auth_conn = auth_master_init(TEST_SOCKET,
						     AUTH_MASTER_FLAG_DEBUG);
			if (j == 0) {
				(void)auth_master_pass_lookup_async(auth_conn,
					tests[i].user, &info,
					test_client_invalid_passdb_callback,
					ioloop);
			} else {
				(void)auth_master_user_lookup_async(auth_conn,
					tests[i].user, &info,
					test_client_invalid_userdb_callback,
					ioloop);
			}
			io_loop_run(ioloop);
			auth_master_deinit(&auth_conn);
			io_loop_destroy(&ioloop);

			const char *name = t_strdup_printf("%s lookup %u",
				j == 0 ? "passdb" : "userdb", i);
			const char *prefix = t_strdup_printf(
				"%s lookup(%s): ", j == 0 ? "passdb" : "userdb",
				tests[i].expected_user);
			bool success = strcmp(str_c(test_invalid_event_fields),
					      tests[i].expected_fields) == 0;

			test_out_reason(t_strconcat(name, " fields", NULL),
					success, success ? NULL :
					str_c(test_invalid_event_fields));
			test_out(t_strconcat(name, " log prefix", NULL),
				 strstr(str_c(test_invalid_event_log),
					prefix) != NULL);
			str_free(&test_invalid_event_fields);
			str_free(&test_invalid_event_log);
		}
	}
	i_set_debug_handler(debug_handler);
	event_unregister_callback(test_invalid_event_callback);
	event_unref(&parent);
	return FALSE;
}

static void test_invalid_lookup_event(void)
{
	test_begin("invalid lookup event");
	test_run_client_server(test_client_invalid_lookup_event, NULL);
	test_end();
}

/*
 * User list
 */

/* server */

enum _user_list_state {
	USER_LIST_STATE_VERSION = 0,
	USER_LIST_STATE_USER
};

struct _user_list_server {
	enum _user_list_state state;
};

static void test_user_list_input(struct server_connection *conn)
{
	struct _user_list_server *ctx =
		(struct _user_list_server *)conn->context;
	const char *line;
	const char *const *args;
	unsigned int id;
	string_t *str;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case USER_LIST_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = USER_LIST_STATE_USER;
			continue;
		case USER_LIST_STATE_USER:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "LIST") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &id) < 0) {
				i_error("Bad LIST request");
				server_connection_deinit(&conn);
				return;
			}
			str = t_str_new(256);
			str_printfa(str, "LIST\t%u\tuser1\n", id);
			str_printfa(str, "LIST\t%u\tuser2\n", id);
			str_printfa(str, "LIST\t%u\tuser3\n", id);
			str_printfa(str, "LIST\t%u\tuser4\n", id);
			str_printfa(str, "DONE\t%u\n", id);
			o_stream_nsend_str(conn->conn.output, str_c(str));
			server_connection_deinit(&conn);
			return;
		}
		i_unreached();
	}
}

static void test_user_list_init(struct server_connection *conn)
{
	struct _user_list_server *ctx;

	ctx = p_new(conn->pool, struct _user_list_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_server_user_list(void)
{
	test_server_init = test_user_list_init;
	test_server_input = test_user_list_input;
	test_server_run();
}

/* client */

static bool test_client_user_list(void)
{
	int ret;

	ret = test_client_user_list_simple();
	test_out("run (ret == 0)", ret == 0);

	return FALSE;
}

/* test */

static void test_user_list(void)
{
	test_begin("user list");
	test_expect_errors(0);
	test_run_client_server(test_client_user_list,
			       test_server_user_list);
	test_end();
}

/*
 * User list slow
 */

/* server */

enum _user_list_slow_state {
	USER_LIST_SLOW_STATE_VERSION = 0,
	USER_LIST_SLOW_STATE_USER
};

struct _user_list_slow_server {
	enum _user_list_slow_state state;
	struct timeout *to;

	unsigned int id;
	unsigned int users_sent;
};

/* how many usernames the server sends and whether it stalls afterwards
   instead of finishing with DONE */
static unsigned int test_user_list_slow_users;
static bool test_user_list_slow_stall;

static void test_user_list_slow_send_next(struct server_connection *conn)
{
	struct _user_list_slow_server *ctx =
		(struct _user_list_slow_server *)conn->context;
	string_t *str = t_str_new(64);

	if (ctx->users_sent < test_user_list_slow_users) {
		ctx->users_sent++;
		str_printfa(str, "LIST\t%u\tuser%u\n", ctx->id,
			    ctx->users_sent);
		o_stream_nsend_str(conn->conn.output, str_c(str));
		return;
	}
	timeout_remove(&ctx->to);
	if (test_user_list_slow_stall) {
		/* stop sending, but keep the connection open so that the
		   client's request timeout is what terminates the list */
		return;
	}
	str_printfa(str, "DONE\t%u\n", ctx->id);
	o_stream_nsend_str(conn->conn.output, str_c(str));
	server_connection_deinit(&conn);
}

static void test_user_list_slow_input(struct server_connection *conn)
{
	struct _user_list_slow_server *ctx =
		(struct _user_list_slow_server *)conn->context;
	const char *line;
	const char *const *args;

	for (;;) {
		line = i_stream_read_next_line(conn->conn.input);
		if (line == NULL) {
			if (conn->conn.input->eof)
				server_connection_deinit(&conn);
			return;
		}

		switch (ctx->state) {
		case USER_LIST_SLOW_STATE_VERSION:
			if (!str_begins_with(line, "VERSION\t")) {
				i_error("Bad VERSION");
				server_connection_deinit(&conn);
				return;
			}
			ctx->state = USER_LIST_SLOW_STATE_USER;
			continue;
		case USER_LIST_SLOW_STATE_USER:
			args = t_strsplit_tabescaped(line);
			if (strcmp(args[0], "LIST") != 0 || args[1] == NULL ||
			    str_to_uint(args[1], &ctx->id) < 0) {
				i_error("Bad LIST request");
				server_connection_deinit(&conn);
				return;
			}
			/* send one username every 300 ms, so that the whole
			   listing takes longer than the client's 2000 ms
			   request timeout, but the reply intervals stay well
			   below it. The margin between the interval and the
			   timeout is kept large, so that a slow/overloaded
			   test machine doesn't cause spurious failures. */
			ctx->to = timeout_add_short(
				300, test_user_list_slow_send_next, conn);
			return;
		}
		i_unreached();
	}
}

static void test_user_list_slow_init(struct server_connection *conn)
{
	struct _user_list_slow_server *ctx;

	ctx = p_new(conn->pool, struct _user_list_slow_server, 1);
	conn->context = (void*)ctx;

	o_stream_nsend_str(conn->conn.output, "VERSION\t1\t0\n");
	o_stream_nsend_str(conn->conn.output, "SPID\t23234\n");
}

static void test_user_list_slow_deinit(struct server_connection *conn)
{
	struct _user_list_slow_server *ctx =
		(struct _user_list_slow_server *)conn->context;

	timeout_remove(&ctx->to);
}

static void test_server_user_list_slow(void)
{
	test_user_list_slow_users = 10;
	test_user_list_slow_stall = FALSE;
	test_server_init = test_user_list_slow_init;
	test_server_input = test_user_list_slow_input;
	test_server_deinit = test_user_list_slow_deinit;
	test_server_run();
}

static void test_server_user_list_stall(void)
{
	test_user_list_slow_users = 2;
	test_user_list_slow_stall = TRUE;
	test_server_init = test_user_list_slow_init;
	test_server_input = test_user_list_slow_input;
	test_server_deinit = test_user_list_slow_deinit;
	test_server_run();
}

/* client */

static bool test_client_user_list_slow(void)
{
	unsigned int count;
	int ret;

	ret = test_client_user_list_timeout(2000, &count);
	test_out("run (ret == 0)", ret == 0);
	test_out("count (count == 10)", count == 10);

	return FALSE;
}

static bool test_client_user_list_stall(void)
{
	unsigned int count;
	int ret;

	ret = test_client_user_list_timeout(2000, &count);
	test_out("run (ret < 0)", ret < 0);
	test_out("count (count == 2)", count == 2);

	return FALSE;
}

/* test */

static void test_user_list_slow(void)
{
	test_begin("user list slow");
	test_expect_errors(0);
	test_run_client_server(test_client_user_list_slow,
			       test_server_user_list_slow);
	test_end();
}

static void test_user_list_stall(void)
{
	test_begin("user list stall");
	test_expect_errors(1);
	test_run_client_server(test_client_user_list_stall,
			       test_server_user_list_stall);
	test_end();
}

/*
 * All tests
 */

static void (*const test_functions[])(void) = {
	test_auth_user_info_export,
	test_auth_forward_field_is_valid,
	test_auth_forward_field_line_is_valid,
	test_auth_session_id_is_valid,
	test_connection_refused,
	test_connection_timed_out,
	test_bad_version,
	test_disconnect_version,
	test_passdb_fail,
	test_userdb_fail,
	test_user_list_fail,
	test_passdb_lookup,
	test_userdb_lookup,
	test_userdb_lookup_event_parent,
	test_request_set_event,
	test_invalid_lookup_event,
	test_user_list,
	test_user_list_slow,
	test_user_list_stall,
	NULL
};

/*
 * Test client
 */

static void test_client_deinit(void)
{
}

static int
test_client_passdb_lookup_simple(const char *username, bool retry,
				 const char **error_r)
{
	struct auth_master_connection *auth_conn;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	const char *const *fields;
	pool_t pool;
	int ret;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	pool = pool_alloconly_create("test", 1024);

	auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(auth_conn, 1000);
	ret = auth_master_pass_lookup(auth_conn, username, &info,
				      pool, &fields);
	if (ret < 0 && retry) {
		ret = auth_master_pass_lookup(auth_conn, username, &info,
					      pool, &fields);
	}
	auth_master_deinit(&auth_conn);

	*error_r = (ret < 0 ? t_strdup(fields[0]) : NULL);
	pool_unref(&pool);

	return ret;
}

struct _passdb_lookup_context {
	pool_t pool;
	struct ioloop *ioloop;

	struct auth_master_connection *auth_conn;
	const char *username;
	struct auth_user_info *info;

	int result;
	const char *const *fields;

	bool retry:1;
	bool retried:1;
};

static void
test_client_passdb_lookup_callback(struct _passdb_lookup_context *ctx,
				   int result, const char *const *fields)
{
	if (result < 0 && ctx->retry && !ctx->retried) {
		(void)auth_master_pass_lookup_async(
			ctx->auth_conn, ctx->username, ctx->info,
			test_client_passdb_lookup_callback, ctx);
		ctx->retried = TRUE;
	}
	ctx->result = result;
	ctx->fields = p_strarray_dup(ctx->pool, fields);
	io_loop_stop(ctx->ioloop);
}

static int
test_client_passdb_lookup_simple_async(const char *username, bool retry,
				       const char **error_r)
{
	struct _passdb_lookup_context ctx;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	pool_t pool;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	pool = pool_alloconly_create("test", 1024);

	i_zero(&ctx);
	ctx.pool = pool;
	ctx.ioloop = io_loop_create();
	ctx.username = username;
	ctx.info = &info;
	ctx.retry = retry;

	ctx.auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(ctx.auth_conn, 1000);

	(void)auth_master_pass_lookup_async(
		ctx.auth_conn, username, &info,
		test_client_passdb_lookup_callback, &ctx);
	io_loop_run(ctx.ioloop);

	auth_master_deinit(&ctx.auth_conn);

	*error_r = (ctx.result < 0 ? t_strdup(ctx.fields[0]) : NULL);
	io_loop_destroy(&ctx.ioloop);
	pool_unref(&pool);

	return ctx.result;
}

struct _passdb_parallel_context {
	pool_t pool;
	struct ioloop *ioloop;

	struct auth_master_connection *auth_conn;
	struct auth_user_info *info;

	unsigned int pending;

	bool retry:1;
};

struct _passdb_parallel_user_context {
	struct _passdb_parallel_context *ctx;

	const char *username;
	struct auth_user_info *info;

	int result;
	const char *const *fields;

	bool retried:1;
};

static void
test_client_passdb_parallel_callback(struct _passdb_parallel_user_context *uctx,
				     int result, const char *const *fields)
{
	struct _passdb_parallel_context *ctx = uctx->ctx;

	if (result < 0 && ctx->retry && !uctx->retried) {
		(void)auth_master_pass_lookup_async(
			ctx->auth_conn, uctx->username, ctx->info,
			test_client_passdb_parallel_callback, uctx);
		uctx->retried = TRUE;
	}
	uctx->result = result;
	uctx->fields = p_strarray_dup(ctx->pool, fields);

	i_assert(ctx->pending > 0);
	if (--ctx->pending == 0)
		io_loop_stop(ctx->ioloop);
}

static int
test_client_passdb_lookup_parallel(const char *const *usernames,
				   bool retry, const char **error_r)
{
	struct _passdb_parallel_context ctx;
	struct _passdb_parallel_user_context *uctxs;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	unsigned int usernames_count = str_array_length(usernames), i;
	pool_t pool;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	pool = pool_alloconly_create("test", 1024);

	i_zero(&ctx);
	ctx.pool = pool;
	ctx.ioloop = io_loop_create();
	ctx.info = &info;
	ctx.retry = retry;
	ctx.pending = usernames_count;

	ctx.auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(ctx.auth_conn, 1000);

	uctxs = p_new(pool, struct _passdb_parallel_user_context,
		      usernames_count);

	for (i = 0; i < usernames_count; i++) {
		struct _passdb_parallel_user_context *uctx = &uctxs[i];

		uctx->ctx = &ctx;
		uctx->username = usernames[i];

		(void)auth_master_pass_lookup_async(
			ctx.auth_conn, usernames[i], &info,
			test_client_passdb_parallel_callback, uctx);
	}

	io_loop_run(ctx.ioloop);

	auth_master_deinit(&ctx.auth_conn);

	int ret = 1;

	*error_r = NULL;
	for (i = 0; i < usernames_count; i++) {
		struct _passdb_parallel_user_context *uctx = &uctxs[i];

		if (uctx->result < 1) {
			ret = uctx->result;
			if (uctx->result < 0)
				*error_r = t_strdup(uctx->fields[0]);
			break;
		}
	}

	io_loop_destroy(&ctx.ioloop);
	pool_unref(&pool);

	return ret;
}

static int
test_client_userdb_lookup_simple(const char *username, bool retry,
				 const char **error_r)
{
	struct auth_master_connection *auth_conn;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	const char *const *fields;
	const char *username_out;
	pool_t pool;
	int ret;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	pool = pool_alloconly_create("test", 1024);

	auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(auth_conn, 1000);
	ret = auth_master_user_lookup(auth_conn, username, &info,
				      pool, &username_out, &fields);
	if (ret < 0 && retry) {
		ret = auth_master_user_lookup(auth_conn, username, &info,
					      pool, &username_out, &fields);
	}
	auth_master_deinit(&auth_conn);

	*error_r = (ret < 0 ? t_strdup(fields[0]) : NULL);
	pool_unref(&pool);

	return ret;
}

struct _userdb_lookup_context {
	pool_t pool;
	struct ioloop *ioloop;

	struct auth_master_connection *auth_conn;
	const char *username;
	struct auth_user_info *info;

	int result;
	const char *username_out;
	const char *const *fields;

	bool retry:1;
	bool retried:1;
};

static void
test_client_userdb_lookup_callback(struct _userdb_lookup_context *ctx,
				   int result, const char *username,
				   const char *const *fields)
{
	if (result < 0 && ctx->retry && !ctx->retried) {
		(void)auth_master_user_lookup_async(
			ctx->auth_conn, ctx->username, ctx->info,
			test_client_userdb_lookup_callback, ctx);
		ctx->retried = TRUE;
	}
	ctx->result = result;
	ctx->username_out = p_strdup(ctx->pool, username);
	ctx->fields = p_strarray_dup(ctx->pool, fields);
	io_loop_stop(ctx->ioloop);
}

static int
test_client_userdb_lookup_simple_async(const char *username, bool retry,
				       const char **error_r)
{
	struct _userdb_lookup_context ctx;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	pool_t pool;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	pool = pool_alloconly_create("test", 1024);

	i_zero(&ctx);
	ctx.pool = pool;
	ctx.ioloop = io_loop_create();
	ctx.username = username;
	ctx.info = &info;
	ctx.retry = retry;

	ctx.auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(ctx.auth_conn, 1000);

	(void)auth_master_user_lookup_async(
		ctx.auth_conn, username, &info,
		test_client_userdb_lookup_callback, &ctx);
	io_loop_run(ctx.ioloop);

	auth_master_deinit(&ctx.auth_conn);

	*error_r = (ctx.result < 0 ? t_strdup(ctx.fields[0]) : NULL);
	io_loop_destroy(&ctx.ioloop);
	pool_unref(&pool);

	return ctx.result;
}

struct _userdb_parallel_context {
	pool_t pool;
	struct ioloop *ioloop;

	struct auth_master_connection *auth_conn;
	struct auth_user_info *info;

	unsigned int pending;

	bool retry:1;
};

struct _userdb_parallel_user_context {
	struct _userdb_parallel_context *ctx;

	const char *username;
	struct auth_user_info *info;

	int result;
	const char *username_out;
	const char *const *fields;

	bool retried:1;
};

static void
test_client_userdb_parallel_callback(struct _userdb_parallel_user_context *uctx,
				     int result, const char *username,
				     const char *const *fields)
{
	struct _userdb_parallel_context *ctx = uctx->ctx;

	if (result < 0 && ctx->retry && !uctx->retried) {
		(void)auth_master_user_lookup_async(
			ctx->auth_conn, uctx->username, ctx->info,
			test_client_userdb_parallel_callback, uctx);
		uctx->retried = TRUE;
	}
	uctx->result = result;
	uctx->username_out = p_strdup(ctx->pool, username);
	uctx->fields = p_strarray_dup(ctx->pool, fields);

	i_assert(ctx->pending > 0);
	if (--ctx->pending == 0)
		io_loop_stop(ctx->ioloop);
}

static int
test_client_userdb_lookup_parallel(const char *const *usernames,
				   bool retry, const char **error_r)
{
	struct _userdb_parallel_context ctx;
	struct _userdb_parallel_user_context *uctxs;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	unsigned int usernames_count = str_array_length(usernames), i;
	pool_t pool;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	pool = pool_alloconly_create("test", 1024);

	i_zero(&ctx);
	ctx.pool = pool;
	ctx.ioloop = io_loop_create();
	ctx.info = &info;
	ctx.retry = retry;
	ctx.pending = usernames_count;

	ctx.auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(ctx.auth_conn, 1000);

	uctxs = p_new(pool, struct _userdb_parallel_user_context,
		      usernames_count);

	for (i = 0; i < usernames_count; i++) {
		struct _userdb_parallel_user_context *uctx = &uctxs[i];

		uctx->ctx = &ctx;
		uctx->username = usernames[i];

		(void)auth_master_user_lookup_async(
			ctx.auth_conn, usernames[i], &info,
			test_client_userdb_parallel_callback, uctx);
	}

	io_loop_run(ctx.ioloop);

	auth_master_deinit(&ctx.auth_conn);

	int ret = 1;

	*error_r = NULL;
	for (i = 0; i < usernames_count; i++) {
		struct _userdb_parallel_user_context *uctx = &uctxs[i];

		if (uctx->result < 1) {
			ret = uctx->result;
			if (uctx->result < 0)
				*error_r = t_strdup(uctx->fields[0]);
			break;
		}
	}

	io_loop_destroy(&ctx.ioloop);
	pool_unref(&pool);

	return ret;
}

static int
test_client_user_list_timeout(unsigned int timeout_msecs,
			      unsigned int *count_r)
{
	struct auth_master_connection *auth_conn;
	struct auth_master_user_list_ctx *list_ctx;
	enum auth_master_flags flags = 0;
	struct auth_user_info info;
	unsigned int count = 0;
	int ret;

	i_zero(&info);
	info.protocol = "test";
	info.debug = debug;

	if (debug)
		flags |= AUTH_MASTER_FLAG_DEBUG;

	auth_conn = auth_master_init(TEST_SOCKET, flags);
	auth_master_set_timeout(auth_conn, timeout_msecs);
	list_ctx = auth_master_user_list_init(auth_conn, "*", &info);
	while (auth_master_user_list_next(list_ctx) != NULL)
		count++;
	ret = auth_master_user_list_deinit(&list_ctx);
	auth_master_deinit(&auth_conn);

	if (count_r != NULL)
		*count_r = count;
	return ret;
}

static int test_client_user_list_simple(void)
{
	return test_client_user_list_timeout(1000, NULL);
}

/*
 * Test server
 */

/* client connection */

static void server_connection_input(struct connection *_conn)
{
	struct server_connection *conn = (struct server_connection *)_conn;

	test_server_input(conn);
}

static void server_connection_init(int fd)
{
	struct server_connection *conn;
	pool_t pool;

	net_set_nonblock(fd, TRUE);

	pool = pool_alloconly_create("server connection", 512);
	conn = p_new(pool, struct server_connection, 1);
	conn->pool = pool;

	connection_init_server(server_conn_list, &conn->conn,
			       "server connection", fd, fd);

	if (test_server_init != NULL)
		test_server_init(conn);
}

static void server_connection_deinit(struct server_connection **_conn)
{
	struct server_connection *conn = *_conn;

	*_conn = NULL;

	if (test_server_deinit != NULL)
		test_server_deinit(conn);

	connection_deinit(&conn->conn);
	pool_unref(&conn->pool);
}

static void server_connection_destroy(struct connection *_conn)
{
	struct server_connection *conn =
		(struct server_connection *)_conn;

	server_connection_deinit(&conn);
}

static void server_connection_accept(void *context ATTR_UNUSED)
{
	int fd;

	/* accept new client */
	fd = net_accept(fd_listen, NULL, NULL);
	if (fd == -1) {
		if (!NET_ACCEPT_ENOCONN(errno))
			i_fatal("test server: accept() failed: %m");
		return;
	}

	server_connection_init(fd);
}

/* */

static struct connection_settings server_connection_set = {
	.input_max_size = SIZE_MAX,
	.output_max_size = SIZE_MAX,
	.client = FALSE
};

static const struct connection_vfuncs server_connection_vfuncs = {
	.destroy = server_connection_destroy,
	.input = server_connection_input
};

static void test_server_run(void)
{
	/* open server socket */
	io_listen = io_add(fd_listen,
		IO_READ, server_connection_accept, NULL);

	server_conn_list = connection_list_init(&server_connection_set,
						&server_connection_vfuncs);

	/* notify client that the server is ready */
	test_subprocess_notify_signal_send_parent(SIGUSR1);

	io_loop_run(ioloop);

	/* close server socket */
	io_remove(&io_listen);

	connection_list_deinit(&server_conn_list);
}

/*
 * Tests
 */

static int test_open_server_fd(void)
{
	int fd;
	i_unlink_if_exists(TEST_SOCKET);
	fd = net_listen_unix(TEST_SOCKET, 128);
	if (debug)
		i_debug("server listening on "TEST_SOCKET);
	if (fd == -1)
		i_fatal("listen("TEST_SOCKET") failed: %m");
	return fd;
}

static int test_run_server(test_server_init_t *server_test)
{
	main_deinit();

	i_set_failure_prefix("SERVER: ");

	if (debug)
		i_debug("PID=%s", my_pid);

	ioloop = io_loop_create();
	server_test();
	io_loop_destroy(&ioloop);

	if (debug)
		i_debug("Terminated");

	i_close_fd(&fd_listen);
	return 0;
}

static void test_run_client(test_client_init_t *client_test)
{
	i_set_failure_prefix("CLIENT: ");

	if (debug)
		i_debug("PID=%s", my_pid);

	ioloop = io_loop_create();
	if (client_test())
		io_loop_run(ioloop);
	test_client_deinit();
	io_loop_destroy(&ioloop);

	if (debug)
		i_debug("Terminated");
}

static void
test_run_client_server(test_client_init_t *client_test,
		       test_server_init_t *server_test)
{
	fd_listen = test_open_server_fd();
	if (server_test != NULL) {
		/* Fork server */
		test_subprocess_notify_signal_reset(SIGUSR1);
		test_subprocess_fork(test_run_server, server_test, FALSE);
	}
	i_close_fd(&fd_listen);

	if (server_test != NULL) {
		/* wait until the server is ready before connecting */
		test_subprocess_notify_signal_wait(
			SIGUSR1, TEST_SIGNALS_DEFAULT_TIMEOUT_MS);
	}

	/* Run client */
	test_run_client(client_test);

	i_unset_failure_prefix();
	test_subprocess_kill_all(SERVER_KILL_TIMEOUT_SECS);
}

/*
 * Main
 */

static void main_cleanup(void)
{
	i_unlink_if_exists(TEST_SOCKET);
}

static void main_init(void)
{
	/* nothing yet */
}

static void main_deinit(void)
{
	/* nothing yet; also called from sub-processes */
}

int main(int argc, char *argv[])
{
	int c;
	int ret;

	lib_init();
	main_init();
	/* A bit ugly way to initialize master_service. We just need it to
	   not be NULL for master_service_is_killed(). */
	master_service = t_new(struct master_service, 1);

	while ((c = getopt(argc, argv, "D")) > 0) {
		switch (c) {
		case 'D':
			debug = TRUE;
			break;
		default:
			i_fatal("Usage: %s [-D]", argv[0]);
		}
	}

	test_init();
	event_set_forced_debug(test_event, debug);
	test_set_cleanup_callback(main_cleanup);
	test_subprocesses_init();

	ret = test_run(test_functions);

	main_deinit();
	lib_deinit();
	return ret;
}
