/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "test-common.h"
#include "master-service.h"
#include "imap-client.h"

#include <fcntl.h>

static char *disconnect_log_prefix;

static void ATTR_FORMAT(2, 0)
test_info_handler(const struct failure_context *ctx,
		  const char *format ATTR_UNUSED, va_list args ATTR_UNUSED)
{
	i_free(disconnect_log_prefix);
	disconnect_log_prefix = i_strdup(ctx->log_prefix);
}

static void test_imap_client_log_prefix(void)
{
	static const struct {
		const char *userdb_fields;
		const char *mail_log_prefix;
		const char *expanded;
	} tests[] = {
		{ "x=foo", "<%{user}><%{userdb:x}>", "<testuser><foo>" },
		{ "x=", "<%{userdb:x}>", "<>" },
		{ "x=foo", "<%{userdb:x:bar}>", "<foo>" },
		/* missing field */
		{ "xy=foo", "<%{userdb:x}>", "<>" },
		{ "xy=foo", "<%{userdb:x:}>", "<>" },
		{ "xy=foo", "<%{userdb:x:bar}>", "<bar>" },
		{ "xy=foo", "<%{userdb:x | default('bar')}>", "<bar>" },
		/* no userdb fields */
		{ NULL, "<%{userdb:x}>", "<>" },
	};
	failure_callback_t *fatal_cb, *error_cb, *info_cb, *debug_cb;

	test_begin("imap client log prefix");
	i_get_failure_handlers(&fatal_cb, &error_cb, &info_cb, &debug_cb);
	imap_clients_init();
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		const struct imap_client_state state = {
			.username = "testuser",
			.session_id = "testsession",
			.stats = "",
			.userdb_fields = tests[i].userdb_fields,
			.mail_log_prefix = tests[i].mail_log_prefix,
		};
		struct imap_client *client;
		const char *error;

		int fd = open("/dev/null", O_RDWR);
		i_assert(fd != -1);
		if (imap_client_create(fd, &state, &client, &error) < 0) {
			test_assert_failed_idx(error, __FILE__, __LINE__, i);
			i_close_fd(&fd);
			continue;
		}
		/* the client destroys the connection */
		master_service_client_connection_created(master_service);
		i_set_info_handler(test_info_handler);
		imap_client_destroy(&client, "test");
		i_set_info_handler(info_cb);
		test_assert_strcmp_idx(disconnect_log_prefix,
				       tests[i].expanded, i);
		i_free(disconnect_log_prefix);
	}
	imap_clients_deinit();
	test_end();
}

int main(int argc, char *argv[])
{
	const enum master_service_flags service_flags =
		MASTER_SERVICE_FLAG_CONFIG_BUILTIN |
		MASTER_SERVICE_FLAG_STANDALONE |
		MASTER_SERVICE_FLAG_DONT_SEND_STATS;
	static void (*const test_functions[])(void) = {
		test_imap_client_log_prefix,
		NULL
	};

	master_service = master_service_init("test-imap-client",
					     service_flags, &argc, &argv, "");
	/* by default a standalone service stops after one client */
	master_service_set_restart_request_count(master_service, UINT_MAX);
	master_service_init_finish(master_service);
	int ret = test_run(test_functions);
	master_service_deinit(&master_service);
	return ret;
}
