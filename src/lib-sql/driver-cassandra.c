/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "istream.h"
#include "array.h"
#include "hostpid.h"
#include "hex-binary.h"
#include "guid.h"
#include "str.h"
#include "str-parse.h"
#include "ioloop.h"
#include "net.h"
#include "write-full.h"
#include "time-util.h"
#include "safe-memset.h"
#include "settings.h"
#include "ssl-settings.h"
#include "dns-lookup.h"
#include "sql-api-private.h"

#ifdef BUILD_CASSANDRA
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
/* <settings checks> */
#include <cassandra.h>
/* </settings checks> */
#include <pthread.h>
#include <openssl/crypto.h>

#define IS_CONNECTED(db) \
	((db)->api.state != SQL_DB_STATE_DISCONNECTED && \
	 (db)->api.state != SQL_DB_STATE_CONNECTING)

#define CASSANDRA_FALLBACK_WARN_INTERVAL_SECS 60
#define CASSANDRA_FALLBACK_FIRST_RETRY_MSECS 50
#define CASSANDRA_FALLBACK_MAX_RETRY_MSECS (1000*10)

#define CASS_QUERY_DEFAULT_WARN_TIMEOUT_MSECS (5*1000)

typedef void driver_cassandra_callback_t(CassFuture *future, void *context);

enum cassandra_counter_type {
	CASSANDRA_COUNTER_TYPE_QUERY_SENT,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_OK,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_NO_HOSTS,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_QUEUE_FULL,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_CLIENT_TIMEOUT,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_SERVER_TIMEOUT,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_SERVER_UNAVAILABLE,
	CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_OTHER,
	CASSANDRA_COUNTER_TYPE_QUERY_SLOW,

	CASSANDRA_COUNTER_COUNT
};
static const char *counter_names[] = {
	"sent",
	"recv_ok",
	"recv_err_no_hosts",
	"recv_err_queue_full",
	"recv_err_client_timeout",
	"recv_err_server_timeout",
	"recv_err_server_unavailable",
	"recv_err_other",
	"slow",
};
static_assert_array_size(counter_names, CASSANDRA_COUNTER_COUNT);

enum cassandra_query_type {
	CASSANDRA_QUERY_TYPE_READ,
	CASSANDRA_QUERY_TYPE_READ_MORE,
	CASSANDRA_QUERY_TYPE_WRITE,
	CASSANDRA_QUERY_TYPE_DELETE,

	CASSANDRA_QUERY_TYPE_COUNT
};

static const char *cassandra_query_type_names[] = {
	"read", "read-more", "write", "delete"
};
static_assert_array_size(cassandra_query_type_names,
			 CASSANDRA_QUERY_TYPE_COUNT);

enum cassandra_result_type {
	CASSANDRA_RESULT_TYPE_QUERY,
	CASSANDRA_RESULT_TYPE_PREPARED,
	CASSANDRA_RESULT_TYPE_BATCH,

	CASSANDRA_RESULT_TYPE_COUNT,
};

static const char *cassandra_result_type_prefixes[] = {
	"", "prepared ", "batch ",
};
static_assert_array_size(cassandra_result_type_prefixes,
			 CASSANDRA_RESULT_TYPE_COUNT);

/* <settings checks> */
static bool
cassandra_settings_check(void *_set, pool_t pool, const char **error_r);

struct cassandra_settings {
	pool_t pool;

	ARRAY_TYPE(const_string) hosts;
	in_port_t port;
	const char *keyspace;
	const char *user;
	const char *password;
	const char *local_datacenter;
	const char *source_ip;
	const char *application_name;
	const char *application_version;
	const char *client_id;

	const char *metrics_path;
	const char *log_level;
	bool debug_queries;
	bool log_retries;
	bool latency_aware_routing;
	bool logged_batches;
	bool token_aware_routing;
	bool token_aware_shuffle_replicas;

	const char *read_consistency;
	const char *write_consistency;
	const char *delete_consistency;
	const char *read_fallback_consistency;
	const char *write_fallback_consistency;
	const char *delete_fallback_consistency;

	unsigned int connect_timeout_msecs;
	unsigned int request_timeout_msecs;
	unsigned int warn_timeout_msecs;

	unsigned int protocol_version;
	unsigned int io_thread_count;
	unsigned int connections_per_host;
	unsigned int request_queue_size;
	unsigned int heartbeat_interval_secs;
	unsigned int idle_timeout_secs;
	unsigned int tcp_keepalive_secs;
	unsigned int execution_retry_interval_msecs;
	unsigned int execution_retry_times;
	unsigned int page_size;

	unsigned int fallback_failure_threshold;
	unsigned int fallback_window_msecs;
	unsigned int primary_retry_count;

	const char *ssl;

	const char *reconnect_policy;
	unsigned int reconnect_base_delay_msecs;
	unsigned int reconnect_max_delay_msecs;

	const char *latency_aware_exclusion_threshold;
	unsigned int latency_aware_scale_msecs;
	unsigned int latency_aware_retry_period_msecs;
	unsigned int latency_aware_update_rate_msecs;
	unsigned int latency_aware_min_measured;

	/* generated: */
	CassLogLevel parsed_log_level;
	CassConsistency parsed_read_consistency;
	CassConsistency parsed_write_consistency;
	CassConsistency parsed_delete_consistency;
	CassConsistency parsed_read_fallback_consistency;
	CassConsistency parsed_write_fallback_consistency;
	CassConsistency parsed_delete_fallback_consistency;
	double parsed_latency_aware_exclusion_threshold;
	guid_128_t parsed_client_id;
	struct ip_addr parsed_source_ip;
	bool parsed_use_ssl;
	CassSslVerifyFlags parsed_ssl_verify_flags;
};
/* </settings checks> */

#undef DEF
#define DEF(type, name) \
	SETTING_DEFINE_STRUCT_##type("cassandra_"#name, name, struct cassandra_settings)
#undef DEF_SECS
#define DEF_SECS(name) \
	SETTING_DEFINE_STRUCT_TIME("cassandra_"#name, name##_secs, struct cassandra_settings)
#undef DEF_MSECS
#define DEF_MSECS(name) \
	SETTING_DEFINE_STRUCT_TIME_MSECS("cassandra_"#name, name##_msecs, struct cassandra_settings)
static const struct setting_define cassandra_setting_defines[] = {
	{ .type = SET_FILTER_NAME, .key = "cassandra", },

	DEF(BOOLLIST, hosts),
	DEF(IN_PORT, port),
	DEF(STR, keyspace),
	DEF(STR, user),
	DEF(STR, password),
	DEF(STR, local_datacenter),
	DEF(STR, source_ip),
	DEF(STR, application_name),
	DEF(STR, application_version),
	DEF(STR, client_id),

	DEF(STR, metrics_path),
	DEF(ENUM, log_level),
	DEF(BOOL, debug_queries),
	DEF(BOOL, log_retries),
	DEF(BOOL, latency_aware_routing),
	DEF(BOOL, logged_batches),
	DEF(BOOL, token_aware_routing),
	DEF(BOOL, token_aware_shuffle_replicas),

	DEF(STR, read_consistency),
	DEF(STR, write_consistency),
	DEF(STR, delete_consistency),
	DEF(STR, read_fallback_consistency),
	DEF(STR, write_fallback_consistency),
	DEF(STR, delete_fallback_consistency),

	DEF_MSECS(connect_timeout),
	DEF_MSECS(request_timeout),
	DEF_MSECS(warn_timeout),

	DEF(UINT, protocol_version),
	DEF(UINT, io_thread_count),
	DEF(UINT, connections_per_host),
	DEF(UINT, request_queue_size),
	DEF_SECS(heartbeat_interval),
	DEF_SECS(idle_timeout),
	DEF_SECS(tcp_keepalive),
	DEF_MSECS(execution_retry_interval),
	DEF(UINT, execution_retry_times),
	DEF(UINT, page_size),

	DEF(UINT, fallback_failure_threshold),
	DEF_MSECS(fallback_window),
	DEF(UINT, primary_retry_count),

	DEF(ENUM, ssl),

	DEF(ENUM, reconnect_policy),
	DEF_MSECS(reconnect_base_delay),
	DEF_MSECS(reconnect_max_delay),

	DEF(STR, latency_aware_exclusion_threshold),
	DEF_MSECS(latency_aware_scale),
	DEF_MSECS(latency_aware_retry_period),
	DEF_MSECS(latency_aware_update_rate),
	DEF(UINT, latency_aware_min_measured),

	SETTING_DEFINE_LIST_END
};

static struct cassandra_settings cassandra_default_settings = {
	.hosts = ARRAY_INIT,
	.port = 9042,
	.keyspace = "",
	.user = "",
	.password = "",
	.local_datacenter = "",
	.source_ip = "",
#ifdef HAVE_CASSANDRA_APPLICATION_NAME
	.application_name = DOVECOT_NAME,
#else
	/* Old cpp-driver can't send the application name */
	.application_name = "",
#endif
	.application_version = "",
	.client_id = "",

	.metrics_path = "",
	.log_level = "warn:critical:error:info:debug:trace",
	.debug_queries = FALSE,
	.log_retries = FALSE,
	.latency_aware_routing = FALSE,
	.logged_batches = TRUE,
	.token_aware_routing = TRUE,
#ifdef HAVE_CASSANDRA_SHUFFLE_REPLICAS
	.token_aware_shuffle_replicas = TRUE,
#else
	/* Old cpp-driver doesn't shuffle replicas */
	.token_aware_shuffle_replicas = FALSE,
#endif

	.read_consistency = "local-quorum",
	.write_consistency = "local-quorum",
	.delete_consistency = "local-quorum",
	.read_fallback_consistency = "",
	.write_fallback_consistency = "",
	.delete_fallback_consistency = "",

	.connect_timeout_msecs = SQL_CONNECT_TIMEOUT_SECS * 1000,
	.request_timeout_msecs = SQL_QUERY_TIMEOUT_SECS * 1000,
	.warn_timeout_msecs = CASS_QUERY_DEFAULT_WARN_TIMEOUT_MSECS,

	.protocol_version = 0,
	.io_thread_count = 1,
	.connections_per_host = 1,
	.request_queue_size = 8192,
	.heartbeat_interval_secs = 30,
	.idle_timeout_secs = 60,
	.tcp_keepalive_secs = 0,
	.execution_retry_interval_msecs = 0,
	.execution_retry_times = 0,
	.page_size = 0,

	.fallback_failure_threshold = 3,
	.fallback_window_msecs = 5000,
	.primary_retry_count = 2,

	.ssl = "no:cert-only:cert-ip",

#ifdef HAVE_CASSANDRA_RECONNECT_POLICY
	.reconnect_policy = "exponential:constant",
#else
	/* Old cpp-driver supports only constant delays */
	.reconnect_policy = "constant:exponential",
#endif
	.reconnect_base_delay_msecs = 2 * 1000,
	.reconnect_max_delay_msecs = 60 * 1000,

	.latency_aware_exclusion_threshold = "2.0",
	.latency_aware_scale_msecs = 100,
	.latency_aware_retry_period_msecs = 10 * 1000,
	.latency_aware_update_rate_msecs = 100,
	.latency_aware_min_measured = 50,
};

const struct setting_parser_info cassandra_setting_parser_info = {
	.name = "cassandra",
#ifdef SQL_DRIVER_PLUGINS
	.plugin_dependency = "libdriver_cassandra",
#endif

	.defines = cassandra_setting_defines,
	.defaults = &cassandra_default_settings,

	.struct_size = sizeof(struct cassandra_settings),
	.pool_offset1 = 1 + offsetof(struct cassandra_settings, pool),
	.check_func = cassandra_settings_check,
};

struct cassandra_callback {
	unsigned int id;
	struct timeout *to;
	CassFuture *future;
	struct cassandra_db *db;
	driver_cassandra_callback_t *callback;
	void *context;
};

struct cassandra_db {
	struct sql_db api;

	const struct cassandra_settings *set;
	const struct ssl_settings *ssl_set;
	const struct dns_client_settings *dns_set;
	char *table_prefix;

	CassCluster *cluster;
	CassSession *session;
	CassTimestampGen *timestamp_gen;
	CassSsl *ssl;

	CassRetryPolicy *default_policy, *logging_policy;

	int fd_pipe[2];
	struct io *io_pipe;
	/* incremented every time fd_pipe is closed, so
	   driver_cassandra_input() can tell a stale id apart from one
	   that belongs to the pipe it's currently reading. */
	unsigned int pipe_gen;
	ARRAY(struct cassandra_sql_prepared_statement *) pending_prepares;
	ARRAY(struct cassandra_callback *) callbacks;
	/* Number of futures registered via driver_cassandra_set_callback()
	   whose dispatch (cassandra_callback_run()) hasn't happened yet.
	   Incremented there, decremented in cassandra_callback_run() right
	   after it removes the entry from db->callbacks - the two stay in
	   lockstep at every point either is observed. This, rather than
	   array_count(&db->callbacks) directly, is what
	   driver_cassandra_close_drain() waits for: the array exists for
	   id lookup and for the drain's io_loop_move_timeout_to() migration
	   pass, not as the gate itself. */
	unsigned int callbacks_pending;
	ARRAY(struct cassandra_result *) results;
	unsigned int callback_ids;

	struct timeout *to_metrics;
	uint64_t counters[CASSANDRA_COUNTER_COUNT];

	struct timeval primary_query_last_sent[CASSANDRA_QUERY_TYPE_COUNT];
	time_t last_fallback_warning[CASSANDRA_QUERY_TYPE_COUNT];
	/* >0 means the fallback "circuit breaker" is open for this query type:
	   queries are sent at fallback consistency, with periodic primary
	   consistency probes. The value is 1 when the breaker opens, and it's
	   incremented for each failed primary probe after that. It's also the
	   exponential backoff counter for scheduling the primary probes. */
	unsigned int primary_probe_failures[CASSANDRA_QUERY_TYPE_COUNT];
	/* Number of consecutive primary-consistency queries that have
	   definitively failed within the current window, while the breaker is
	   still closed. A successful primary-consistency query resets it. Once
	   this reaches fallback_failure_threshold, the breaker opens. */
	unsigned int primary_window_failures[CASSANDRA_QUERY_TYPE_COUNT];
	struct timeval primary_failure_window_start[CASSANDRA_QUERY_TYPE_COUNT];

	/* for synchronous queries: */
	struct ioloop *ioloop, *orig_ioloop;
	struct sql_result *sync_result;

	char *error;

	/* TRUE for the duration of driver_cassandra_close(), including
	   while it's waiting inside driver_cassandra_close_drain(). Blocks
	   new work from being started on a session that's going away -
	   see the db->closing checks below. */
	bool closing:1;
	/* TRUE once driver_cassandra_close_drain() has given up waiting for
	   callbacks_pending to reach 0. The session, its two pipe fds and
	   the db itself are then deliberately leaked - see
	   driver_cassandra_close_timeout(). */
	bool broken:1;
};

struct cassandra_result {
	struct sql_result api;
	enum cassandra_result_type type;

	/* either batch or statement is non-NULL */
	CassBatch *batch;
	CassStatement *statement;

	const CassResult *result;
	CassIterator *iterator;
	char *log_query;
	char *error;
	CassConsistency consistency, fallback_consistency;
	/* primary consistency configured for this query type. consistency
	   above is what the current attempt actually used (== primary, or ==
	   fallback once downgraded). */
	CassConsistency primary_consistency;
	CassConsistency error_result_consistency;
	enum cassandra_query_type query_type;
	struct timeval page0_start_time, start_time, finish_time;
	unsigned int row_count, total_row_count, page_num;
	/* number of times this query has been retried at primary consistency
	   after a transient error */
	unsigned int primary_retries;
	cass_int64_t timestamp;

	pool_t row_pool;
	ARRAY_TYPE(const_string) fields;
	ARRAY(size_t) field_sizes;

	sql_query_callback_t *callback;
	void *context;

	bool query_sent:1;
	bool finished:1;
	bool paging_continues:1;
	bool batch_unlogged:1;
	bool any_uncertain:1;
	/* current attempt was sent at fallback consistency */
	bool sent_at_fallback:1;
	/* current attempt is a primary-consistency probe sent while the
	   breaker was open */
	bool primary_probe:1;
};

struct cassandra_transaction_context {
	struct sql_transaction_context ctx;
	int refcount;

	sql_commit_callback_t *callback;
	void *context;

	ARRAY(struct cassandra_sql_statement *) statements;
	enum cassandra_query_type query_type;
	char *error;

	bool begin_succeeded:1;
	bool begin_failed:1;
	bool failed:1;
	bool query_type_set:1;
};

enum cassandra_sql_arg_type {
	CASSANDRA_SQL_ARG_TYPE_STR,
	CASSANDRA_SQL_ARG_TYPE_BINARY,
	CASSANDRA_SQL_ARG_TYPE_INT64,
	CASSANDRA_SQL_ARG_TYPE_DOUBLE,
	CASSANDRA_SQL_ARG_TYPE_UUID,
};

struct cassandra_sql_arg {
	unsigned int column_idx;

	enum cassandra_sql_arg_type type;
	char *value_str;
	const unsigned char *value_binary;
	size_t value_binary_size;
	int64_t value_int64;
	double value_double;
	CassUuid value_uuid;
};

struct cassandra_sql_statement {
	struct sql_statement stmt;

	struct cassandra_sql_prepared_statement *prep;
	CassStatement *cass_stmt;

	ARRAY(struct cassandra_sql_arg) pending_args;
	cass_int64_t timestamp;

	struct cassandra_result *result;
	struct cassandra_transaction_context *pending_transaction;
	/* TRUE from being queued on prep->pending_statements until
	   prepare_finish_statement() has run for this statement. A
	   transaction may free only statements for which this is FALSE -
	   while it's TRUE, the statement is owned by the pending prepare
	   and freeing it here would race prepare_finish_pending_statements()
	   still walking its own snapshot of the same statement. */
	bool prepare_pending;
	/* TRUE if binding directly to an already-prepared cass_stmt (as
	   opposed to a pending_args bind resolved later by
	   prepare_finish_arg()) failed. Checked before the statement is
	   sent, so it's never executed with a column silently left
	   unbound. */
	bool bind_failed;
};
ARRAY_DEFINE_TYPE(cassandra_sql_statement, struct cassandra_sql_statement *);

struct cassandra_sql_prepared_statement {
	struct sql_prepared_statement prep_stmt;

	/* NULL, until the prepare is asynchronously finished */
	const CassPrepared *prepared;
	/* statements waiting for prepare to finish */
	ARRAY_TYPE(cassandra_sql_statement) pending_statements;
	/* an error here will cause the prepare to be retried on the next
	   execution attempt. */
	char *error;

	bool pending;
};

extern const struct sql_db driver_cassandra_db;
extern const struct sql_result driver_cassandra_result;

/* <settings checks> */
static struct {
	CassConsistency consistency;
	const char *name;
} cass_consistency_names[] = {
	{ CASS_CONSISTENCY_ANY, "any" },
	{ CASS_CONSISTENCY_ONE, "one" },
	{ CASS_CONSISTENCY_TWO, "two" },
	{ CASS_CONSISTENCY_THREE, "three" },
	{ CASS_CONSISTENCY_QUORUM, "quorum" },
	{ CASS_CONSISTENCY_ALL, "all" },
	{ CASS_CONSISTENCY_LOCAL_QUORUM, "local-quorum" },
	{ CASS_CONSISTENCY_EACH_QUORUM, "each-quorum" },
	{ CASS_CONSISTENCY_SERIAL, "serial" },
	{ CASS_CONSISTENCY_LOCAL_SERIAL, "local-serial" },
	{ CASS_CONSISTENCY_LOCAL_ONE, "local-one" }
};

static struct {
	CassLogLevel log_level;
	const char *name;
} cass_log_level_names[] = {
	{ CASS_LOG_CRITICAL, "critical" },
	{ CASS_LOG_ERROR, "error" },
	{ CASS_LOG_WARN, "warn" },
	{ CASS_LOG_INFO, "info" },
	{ CASS_LOG_DEBUG, "debug" },
	{ CASS_LOG_TRACE, "trace" }
};
/* </settings checks> */

static struct event_category event_category_cassandra = {
	.parent = &event_category_sql,
	.name = "cassandra"
};

static pthread_t main_thread_id;
static bool main_thread_id_set;
static ARRAY(struct cassandra_db *) cassandra_db_cache;

static void driver_cassandra_prepare_pending(struct cassandra_db *db);
static void
prepare_finish_pending_statements(struct cassandra_sql_prepared_statement *prep_stmt);
static void driver_cassandra_result_send_query(struct cassandra_result *result);
static void driver_cassandra_send_queries(struct cassandra_db *db);
static void result_finish(struct cassandra_result *result);
static void
driver_cassandra_set_callback(CassFuture *future, struct cassandra_db *db,
			      driver_cassandra_callback_t *callback,
			      void *context);

static void log_one_line(const CassLogMessage *message,
			 enum log_type log_type, const char *log_level_str,
			 const char *text, size_t text_len)
{
	/* NOTE: We may not be in the main thread. We can't use the
	   standard Dovecot functions that may use data stack. That's why
	   we can't use i_log_type() in here, but have to re-implement the
	   internal logging protocol. Otherwise preserve Cassandra's own
	   logging format.

	   The line must reach the log process in a single write(). glibc
	   writes an unbuffered stderr in 128 byte pieces, and the main
	   thread's own log lines could then end up between them. A write of
	   at most PIPE_BUF bytes is atomic, so write_full() never needs to
	   continue a partial write. A line that doesn't fit is truncated. */
	char buf[PIPE_BUF];
	int ret = snprintf(buf, sizeof(buf),
			   "\001%c%s %u.%03u %s(%s:%d:%s): %.*s",
			   log_type+1, my_pid,
			   (unsigned int)(message->time_ms / 1000),
			   (unsigned int)(message->time_ms % 1000),
			   log_level_str,
			   message->file, message->line, message->function,
			   (int)text_len, text);
	if (ret < 0)
		return;
	/* @UNSAFE */
	size_t len = (size_t)ret < sizeof(buf) ? (size_t)ret : sizeof(buf) - 1;
	buf[len++] = '\n';

	/* If this fails there is nowhere to log the failure to. */
	(void)write_full(STDERR_FILENO, buf, len);
}

static void
driver_cassandra_log_handler(const CassLogMessage* message,
			     void *data ATTR_UNUSED)
{
	enum log_type log_type = LOG_TYPE_ERROR;
	const char *log_level_str = "";

	switch (message->severity) {
	case CASS_LOG_DISABLED:
	case CASS_LOG_LAST_ENTRY:
		i_unreached();
	case CASS_LOG_CRITICAL:
		log_type = LOG_TYPE_PANIC;
		break;
	case CASS_LOG_ERROR:
		log_type = LOG_TYPE_ERROR;
		break;
	case CASS_LOG_WARN:
		log_type = LOG_TYPE_WARNING;
		break;
	case CASS_LOG_INFO:
		log_type = LOG_TYPE_INFO;
		break;
	case CASS_LOG_TRACE:
		log_level_str = "[TRACE] ";
		/* fall through */
	case CASS_LOG_DEBUG:
		log_type = LOG_TYPE_DEBUG;
		break;
	}

	/* Log message may contain LFs, so log each line separately. */
	const char *p, *line = message->message;
	while ((p = strchr(line, '\n')) != NULL) {
		log_one_line(message, log_type, log_level_str, line, p - line);
		line = p+1;
	}
	log_one_line(message, log_type, log_level_str, line, strlen(line));
}

static void driver_cassandra_init_log(void)
{
	failure_callback_t *fatal_callback, *error_callback;
	failure_callback_t *info_callback, *debug_callback;

	i_get_failure_handlers(&fatal_callback, &error_callback,
			       &info_callback, &debug_callback);
	if (i_failure_handler_is_internal(debug_callback)) {
		/* Using internal logging protocol. Use it ourself to set log
		   levels correctly. */
		cass_log_set_callback(driver_cassandra_log_handler, NULL);
	}
}

/* <settings checks> */
static int consistency_parse(const char *str, CassConsistency *consistency_r)
{
	unsigned int i;

	for (i = 0; i < N_ELEMENTS(cass_consistency_names); i++) {
		if (strcmp(cass_consistency_names[i].name, str) == 0) {
			*consistency_r = cass_consistency_names[i].consistency;
			return 0;
		}
	}
	return -1;
}

static int log_level_parse(const char *str, CassLogLevel *log_level_r)
{
	unsigned int i;

	for (i = 0; i < N_ELEMENTS(cass_log_level_names); i++) {
		if (strcmp(cass_log_level_names[i].name, str) == 0) {
			*log_level_r = cass_log_level_names[i].log_level;
			return 0;
		}
	}
	return -1;
}

static bool
cassandra_settings_check(void *_set, pool_t pool ATTR_UNUSED,
			 const char **error_r)
{
	struct cassandra_settings *set = _set;
	const struct {
		const char *set_name;
		const char *set_value;
		const CassConsistency *empty_default;
		CassConsistency *output;
	} consistencies[] = {
		{ "read_consistency", set->read_consistency, NULL,
		  &set->parsed_read_consistency },
		{ "write_consistency", set->write_consistency, NULL,
		  &set->parsed_write_consistency },
		{ "delete_consistency", set->delete_consistency, NULL,
		  &set->parsed_delete_consistency },
		/* Parse fallback consistencies after the ones above, so
		   empty_default can access already checked consistency
		   values. */
		{ "read_fallback_consistency", set->read_fallback_consistency,
		  &set->parsed_read_consistency,
		  &set->parsed_read_fallback_consistency },
		{ "write_fallback_consistency", set->write_fallback_consistency,
		  &set->parsed_write_consistency,
		  &set->parsed_write_fallback_consistency },
		{ "delete_fallback_consistency", set->delete_fallback_consistency,
		  &set->parsed_delete_consistency,
		  &set->parsed_delete_fallback_consistency },
	};

	for (unsigned int i = 0; i < N_ELEMENTS(consistencies); i++) {
		if (consistencies[i].set_value[0] == '\0' &&
		    consistencies[i].empty_default != NULL) {
			*consistencies[i].output =
				*consistencies[i].empty_default;
		} else if (consistency_parse(consistencies[i].set_value,
					     consistencies[i].output) < 0) {
			*error_r = t_strdup_printf(
				"Unknown cassandra_%s: %s",
				consistencies[i].set_name,
				consistencies[i].set_value);
			return FALSE;
		}
	}
	if (set->fallback_failure_threshold == 0) {
		*error_r = "cassandra_fallback_failure_threshold must not be 0";
		return FALSE;
	}
	if (set->fallback_window_msecs == 0) {
		*error_r = "cassandra_fallback_window must not be 0";
		return FALSE;
	}
	if (set->connections_per_host == 0) {
		*error_r = "cassandra_connections_per_host must not be 0";
		return FALSE;
	}
#ifndef HAVE_CASSANDRA_APPLICATION_NAME
	if (set->application_name[0] != '\0') {
		*error_r = "cassandra_application_name not supported by the cpp-driver version";
		return FALSE;
	}
#endif
	if (set->client_id[0] != '\0') {
#ifdef HAVE_CASSANDRA_CLIENT_ID
		if (guid_128_from_uuid_string(set->client_id,
					      set->parsed_client_id) < 0) {
			*error_r = t_strdup_printf(
				"Invalid cassandra_client_id '%s': Not a valid UUID",
				set->client_id);
			return FALSE;
		}
#else
		*error_r = "cassandra_client_id not supported by the cpp-driver version";
		return FALSE;
#endif
	}
	if (set->source_ip[0] != '\0') {
#ifdef HAVE_CASSANDRA_LOCAL_ADDRESS
		if (net_addr2ip(set->source_ip, &set->parsed_source_ip) < 0) {
			*error_r = t_strdup_printf(
				"Invalid cassandra_source_ip '%s': Not an IP address",
				set->source_ip);
			return FALSE;
		}
#else
		*error_r = "cassandra_source_ip not supported by the cpp-driver version";
		return FALSE;
#endif
	}
	if (set->request_queue_size == 0) {
		*error_r = "cassandra_request_queue_size must not be 0";
		return FALSE;
	}
	if (strcmp(set->reconnect_policy, "exponential") == 0) {
#ifdef HAVE_CASSANDRA_RECONNECT_POLICY
		/* cpp-driver requirements */
		if (set->reconnect_base_delay_msecs <= 1) {
			*error_r = "cassandra_reconnect_base_delay must be larger than 1 ms with exponential cassandra_reconnect_policy";
			return FALSE;
		}
		if (set->reconnect_max_delay_msecs <
		    set->reconnect_base_delay_msecs) {
			*error_r = "cassandra_reconnect_max_delay must not be smaller than cassandra_reconnect_base_delay";
			return FALSE;
		}
#else
		*error_r = "cassandra_reconnect_policy=exponential not supported by the cpp-driver version";
		return FALSE;
#endif
	}
#ifndef HAVE_CASSANDRA_SHUFFLE_REPLICAS
	if (set->token_aware_shuffle_replicas) {
		*error_r = "cassandra_token_aware_shuffle_replicas=yes not supported by the cpp-driver version";
		return FALSE;
	}
#endif
	/* the negated comparison rejects also NaN */
	if (str_to_double(set->latency_aware_exclusion_threshold,
			  &set->parsed_latency_aware_exclusion_threshold) < 0 ||
	    !(set->parsed_latency_aware_exclusion_threshold >= 1.0)) {
		*error_r = t_strdup_printf(
			"Invalid cassandra_latency_aware_exclusion_threshold '%s': "
			"Must be a number >= 1.0",
			set->latency_aware_exclusion_threshold);
		return FALSE;
	}
	if (log_level_parse(set->log_level, &set->parsed_log_level) < 0) {
		*error_r = t_strdup_printf(
			"Unknown cassandra_log_level: %s", set->log_level);
		return FALSE;
	}

	if (strcmp(set->ssl, "no") != 0) {
		set->parsed_use_ssl = TRUE;
		if (strcmp(set->ssl, "cert-only") == 0) {
			set->parsed_ssl_verify_flags =
				CASS_SSL_VERIFY_PEER_CERT;
		} else if (strcmp(set->ssl, "cert-ip") == 0) {
			set->parsed_ssl_verify_flags =
				CASS_SSL_VERIFY_PEER_CERT |
				CASS_SSL_VERIFY_PEER_IDENTITY;
		} else {
			*error_r = t_strdup_printf(
				"Unsupported cassandra_ssl: '%s'", set->ssl);
			return FALSE;
		}
	}
	return TRUE;
}
/* </settings checks> */

static void driver_cassandra_set_state(struct cassandra_db *db,
				       enum sql_db_state state)
{
	/* switch back to original ioloop in case the caller wants to
	   add/remove timeouts */
	if (db->ioloop != NULL)
		io_loop_set_current(db->orig_ioloop);
	sql_db_set_state(&db->api, state);
	if (db->ioloop != NULL)
		io_loop_set_current(db->ioloop);
}

static unsigned int
driver_cassandra_close_timeout_msecs(struct cassandra_db *db)
{
	/* If the cpp-driver honours its own settings, every future
	   registered while connected must complete within this bound: a
	   connect future within connect_timeout_msecs, a request future
	   within request_timeout_msecs, plus whatever speculative execution
	   adds on top of that (up to execution_retry_times retries, each
	   waiting up to execution_retry_interval_msecs before it starts).
	   Exceeding this sum means the driver has violated its own
	   contract, not that the bound is wrong - so this isn't derived
	   from any measured close duration. */
	return db->set->connect_timeout_msecs + db->set->request_timeout_msecs +
		db->set->execution_retry_times *
		db->set->execution_retry_interval_msecs;
}

static void driver_cassandra_close_timeout(struct cassandra_db *db)
{
	db->broken = TRUE;
	e_error(db->api.event,
		"Timed out waiting for Cassandra session close to finish "
		"(%u callback(s) still pending, %u still registered) - "
		"abandoning this connection",
		db->callbacks_pending, array_count(&db->callbacks));
	if (db->ioloop != NULL)
		io_loop_stop(db->ioloop);
}

/* Registered via driver_cassandra_set_callback() like any other callback,
   so it always runs from cassandra_callback_run() - never synchronously
   from inside driver_cassandra_future_callback(), the raw CassFutureCallback.
   It has nothing to do: cassandra_callback_run() already removed this
   entry from db->callbacks and decremented callbacks_pending before
   calling it, and frees the future afterwards. Must not touch
   db->session - it stays alive until driver_cassandra_deinit_v(), long
   after this. */
static void close_callback(CassFuture *future ATTR_UNUSED,
			   void *context ATTR_UNUSED)
{
}

/* Waits for every future registered while this db was connected to be
   fully dispatched (db->callbacks_pending == 0), servicing db->io_pipe the
   whole time. This runs its own ioloop rather than pumping db->ioloop or
   current_ioloop directly: driver_cassandra_close() can be reached from
   inside driver_cassandra_sync_query()'s own io_loop_run(db->ioloop), and
   io_loop_run() asserts !ioloop->iolooping - recursing into an already
   running loop would panic there. */
static void driver_cassandra_close_drain(struct cassandra_db *db)
{
	struct ioloop *prev_ioloop = current_ioloop;
	struct ioloop *prev_db_ioloop = db->ioloop;
	struct ioloop *prev_orig_ioloop = db->orig_ioloop;
	struct cassandra_callback *cb;
	struct timeout *to;

	db->ioloop = io_loop_create();
	/* driver_cassandra_set_state() reads db->orig_ioloop whenever
	   db->ioloop != NULL, and this function is about to call it. */
	db->orig_ioloop = prev_ioloop;
	db->io_pipe = io_loop_move_io(&db->io_pipe);
	/* A callback that took the main-thread-immediate branch in
	   driver_cassandra_future_callback() before this point has its
	   cb->to armed on prev_ioloop - a timeout is bound to its creating
	   ioloop just like the io moved above. This function never runs
	   prev_ioloop again, so that timeout must be moved here explicitly
	   or callbacks_pending never reaches 0 and every close times out.
	   io_loop_move_timeout_to() is a no-op for a NULL cb->to (the
	   normal case - a callback waiting on a pipe id has none) or one
	   already on this ioloop. */
	array_foreach_elem(&db->callbacks, cb)
		cb->to = io_loop_move_timeout_to(db->ioloop, &cb->to);
	to = timeout_add(driver_cassandra_close_timeout_msecs(db),
			 driver_cassandra_close_timeout, db);
	/* Blocking here is bounded by the timeout just armed above, and this
	   only runs on disconnect, deinit and connection-failure paths -
	   never while a session is otherwise handling queries - so it is
	   not on a hot path. */
	while (db->callbacks_pending > 0 && !db->broken)
		io_loop_run(db->ioloop);
	timeout_remove(&to);

	/* On the db->broken path (the close timeout fired), callbacks whose
	   cb->to was moved onto db->ioloop above are still armed here - the
	   loop above exited without ever dispatching them. */
	array_foreach_elem(&db->callbacks, cb)
		timeout_remove(&cb->to);

	io_loop_set_current(prev_ioloop);
	db->io_pipe = io_loop_move_io(&db->io_pipe);
	io_loop_set_current(db->ioloop);
	io_loop_destroy(&db->ioloop);
	db->ioloop = prev_db_ioloop;
	db->orig_ioloop = prev_orig_ioloop;
}

static void driver_cassandra_close(struct cassandra_db *db, const char *error)
{
	struct cassandra_sql_prepared_statement *prep_stmt;
	struct cassandra_result *const *resultp;

	if (db->closing)
		return;
	db->closing = TRUE;
	bool was_connected = db->api.state != SQL_DB_STATE_DISCONNECTED;

	driver_cassandra_set_state(db, SQL_DB_STATE_DISCONNECTED);

	if (was_connected) {
		/* cass_session_connect() was called for this session, so it
		   must be matched with a close before the session can be
		   connected again - otherwise a later cass_session_connect()
		   fails with "Already connecting, closing, or connected".
		   The close future is registered through the ordinary
		   set_callback path and waited on by
		   driver_cassandra_close_drain(), which keeps servicing
		   db->io_pipe - deliberately not cass_future_wait():
		   cass_session_close() forces every in-flight request to
		   complete right away, and fd_pipe is only 64 KiB, so a
		   driver thread blocked writing a callback id into a full,
		   unserviced pipe would hang the wait forever. */
		CassFuture *future = cass_session_close(db->session);
		driver_cassandra_set_callback(future, db, close_callback, db);
		driver_cassandra_close_drain(db);
		/* A future registered before this close started - most
		   notably a connect future still pending from an earlier
		   cass_session_connect() - can resolve during the drain and
		   flip db->api.state again (connect_callback() has its own
		   db->closing gate, but nothing stops some other future's
		   callback from doing the same). Re-assert DISCONNECTED so
		   SQL_DB_IS_READY() can't come out true against a session
		   that cass_session_close() just tore down, which would
		   make a later sql_query() skip sql_connect() entirely and
		   run into the closed session. */
		driver_cassandra_set_state(db, SQL_DB_STATE_DISCONNECTED);
	}

	io_remove(&db->io_pipe);
	if (!db->broken && db->fd_pipe[0] != -1) {
		/* On the broken/abandoned path the fds are left open and
		   unwatched on purpose (see driver_cassandra_close_timeout())
		   - closing them here would let a stray driver thread still
		   holding fd_pipe[1] write into an unrelated, later-reused
		   fd. */
		db->pipe_gen++;
		i_close_fd(&db->fd_pipe[0]);
		i_close_fd(&db->fd_pipe[1]);
	}

	/* A callback invoked below (result_finish() or a prepare finishing)
	   runs synchronously and may itself start new work on this db - the
	   gates further down in this file push that back onto
	   pending_prepares/results instead of sending it, so re-run both
	   loops until neither array is refilled. Without this, e.g. a
	   result callback that prepares a new statement during the results
	   loop below would leave an entry on pending_prepares that nothing
	   drains, tripping deinit_v's array_count() assert. This is safe to
	   run unconditionally, including on the broken path: every future
	   that could still touch one of these results or prepares either
	   already ran (callbacks_pending == 0) or is now orphaned into a
	   pipe nobody reads. */
	do {
		array_foreach_elem(&db->pending_prepares, prep_stmt) {
			prep_stmt->pending = FALSE;
			prep_stmt->error = i_strdup(error);
			prepare_finish_pending_statements(prep_stmt);
		}
		array_clear(&db->pending_prepares);

		while (!array_is_empty(&db->results)) {
			resultp = array_front(&db->results);
			if ((*resultp)->error == NULL)
				(*resultp)->error = i_strdup(error);
			result_finish(*resultp);
		}
	} while (!array_is_empty(&db->pending_prepares));

	if (db->ioloop != NULL) {
		/* running a sync query, stop it */
		io_loop_stop(db->ioloop);
	}
	db->closing = FALSE;
}

static void driver_cassandra_log_error(struct cassandra_db *db,
				       CassFuture *future, const char *str)
{
	const char *message;
	size_t size;

	cass_future_error_message(future, &message, &size);
	e_error(db->api.event, "%s: %.*s", str, (int)size, message);
}

static struct cassandra_callback *
cassandra_callback_find(struct cassandra_db *db, unsigned int id)
{
	struct cassandra_callback *cb;

	/* usually there are only a few callbacks, so don't bother with using
	   a hash table */
	array_foreach_elem(&db->callbacks, cb) {
		if (cb->id == id)
			return cb;
	}
	return NULL;
}

static void cassandra_callback_run(struct cassandra_callback *cb)
{
	struct cassandra_db *db = cb->db;
	unsigned int idx;

	if (!array_lsearch_ptr_idx(&db->callbacks, cb, &idx))
		i_unreached();
	array_delete(&db->callbacks, idx, 1);
	timeout_remove(&cb->to);

	/* Decrement before running the callback, not after: cb->callback()
	   may itself call driver_cassandra_close() (e.g. a failed connect),
	   which registers a close future and blocks in
	   driver_cassandra_close_drain() until callbacks_pending reaches 0.
	   This slot is already fully dispatched by this point, so counting
	   it as still pending until cb->callback() returns would make a
	   nested close wait on a slot that can only clear once that same
	   nested close finishes - a deadlock. */
	i_assert(db->callbacks_pending > 0);
	if (--db->callbacks_pending == 0 && db->closing && db->ioloop != NULL) {
		/* driver_cassandra_close_drain() is waiting for this - wake
		   it the same way result_finish() already wakes it for a
		   normal query result. Without this, a callback that isn't
		   a query result (the session-close future itself, or a
		   prepare with nothing left pending) could be the one that
		   brings callbacks_pending to 0, and the drain would sit in
		   io_loop_run() until its timeout instead of noticing. */
		io_loop_stop(db->ioloop);
	}

	T_BEGIN {
		cb->callback(cb->future, cb->context);
	} T_END;
	cass_future_free(cb->future);
	i_free(cb);
}

/* This is the raw CassFutureCallback for every future registered through
   driver_cassandra_set_callback() - including the session-close future.
   Nothing reached synchronously from here may call any cass_future_*
   accessor (cass_future_wait(), cass_future_error_code(), ...) on "future":
   the cpp-driver only marks a future ready and broadcasts to waiters after
   its callback returns (Future::internal_set(), CPP-987), so a callback
   waiting on its own future would deadlock waiting for a broadcast that
   can't happen until it returns. This function only ever writes an id to
   the pipe or arms a zero-timeout; the actual work, including every
   cass_future_* accessor, happens later from cassandra_callback_run(),
   safely outside this stack. */
static void driver_cassandra_future_callback(CassFuture *future ATTR_UNUSED,
					     void *context)
{
	struct cassandra_callback *cb = context;

	if (pthread_equal(pthread_self(), main_thread_id) != 0) {
		/* Called immediately from the main thread - e.g. the future
		   was already resolved when driver_cassandra_set_callback()
		   attached this callback to it, such as a request rejected
		   synchronously with CASS_ERROR_LIB_REQUEST_QUEUE_FULL.
		   Deferred to a zero-timeout rather than run right here:
		   this may be called from inside cass_session_execute(),
		   still on the stack of whatever loop queued this request,
		   and running cb->callback() synchronously here could
		   re-enter that same, not reentrant-safe code (e.g. a
		   result callback that queries the same db again while
		   driver_cassandra_send_queries() is still iterating
		   db->results). cb stays in db->callbacks - see
		   cassandra_callback_find() above - until the timeout
		   actually runs it. */
		cb->to = timeout_add_short(0, cassandra_callback_run, cb);
		return;
	}

	/* this isn't the main thread - communicate with main thread by
	   writing the callback id to the pipe. note that we must not use
	   almost any dovecot functions here because most of them are using
	   data-stack, which isn't thread-safe. especially don't use
	   i_error() or t_strdup_printf() here - the data stack is a
	   per-process global, and calling into it from another thread
	   corrupts whatever frame the main thread currently has open. */
	if (write_full(cb->db->fd_pipe[1], &cb->id, sizeof(cb->id)) < 0) {
		static const char errmsg[] =
			"cassandra: write(pipe) failed\n";
		(void)write_full(STDERR_FILENO, errmsg, sizeof(errmsg)-1);
	}
}

static void driver_cassandra_input_id(struct cassandra_db *db, unsigned int id)
{
	struct cassandra_callback *cb;

	cb = cassandra_callback_find(db, id);
	if (cb == NULL)
		i_panic("cassandra: Received unknown ID %u", id);
	cassandra_callback_run(cb);
}

static void driver_cassandra_input(struct cassandra_db *db)
{
	unsigned int ids[1024];
	ssize_t ret;

	ret = read(db->fd_pipe[0], ids, sizeof(ids));
	if (ret < 0)
		e_error(db->api.event, "read(pipe) failed: %m");
	else if (ret == 0)
		e_error(db->api.event, "read(pipe) failed: EOF");
	else if (ret % sizeof(ids[0]) != 0)
		e_error(db->api.event, "read(pipe) returned wrong amount of data");
	else {
		/* success */
		unsigned int i, count = ret / sizeof(ids[0]);
		unsigned int gen = db->pipe_gen;

		/* driver_cassandra_input_id() may close and reopen fd_pipe
		   (e.g. a callback disconnecting and reconnecting the db).
		   Any id still left in this batch was read from the fds
		   that are gone now - whoever closed them already accounted
		   for those callbacks - so stop rather than feed a stale id
		   to a db->callbacks lookup that will never find it and
		   i_panic(). db->callback_ids is monotonic and never reset,
		   so a stale id is always unknown, even if the db has since
		   reconnected within this same batch. */
		for (i = 0; i < count && gen == db->pipe_gen; i++)
			driver_cassandra_input_id(db, ids[i]);
		return;
	}
	driver_cassandra_close(db, "IPC pipe closed");
}

static void
driver_cassandra_set_callback(CassFuture *future, struct cassandra_db *db,
			      driver_cassandra_callback_t *callback,
			      void *context)
{
	struct cassandra_callback *cb;

	i_assert(callback != NULL);

	cb = i_new(struct cassandra_callback, 1);
	cb->future = future;
	cb->callback = callback;
	cb->context = context;
	cb->db = db;

	array_push_back(&db->callbacks, &cb);
	db->callbacks_pending++;
	cb->id = ++db->callback_ids;
	if (cb->id == 0)
		cb->id = ++db->callback_ids;

	/* NOTE: The callback may be called immediately by this same thread.
	   This is checked within the callback. It may also be called at any
	   time after this call by another thread. So we must not access "cb"
	   again after this call. */
	cass_future_set_callback(future, driver_cassandra_future_callback, cb);
}

static void connect_callback(CassFuture *future, void *context)
{
	struct cassandra_db *db = context;

	if (cass_future_error_code(future) != CASS_OK) {
		const char *message;
		size_t size;
		string_t *str;
		driver_cassandra_log_error(db, future,
					   "Couldn't connect to Cassandra");
		cass_future_error_message(future, &message, &size);
		i_free(db->api.last_connect_error);
		str = str_new(default_pool, size);
		str_append_data(str, message, size);
		db->api.last_connect_error = str_free_without_data(&str);
		driver_cassandra_close(db, "Couldn't connect to Cassandra");
		return;
	}
	if (db->closing) {
		/* This connect was still in flight when
		   driver_cassandra_close() ran cass_session_close() on the
		   same session - cpp-driver gives no guarantee about which
		   of the two futures resolves first. Leave state and the
		   pending-work queues alone: driver_cassandra_close()
		   re-asserts DISCONNECTED once its drain finishes, and
		   db->ioloop here is that drain's own loop, not a
		   driver_cassandra_sync_init() wait, so stopping it would
		   just be a spurious wakeup. */
		i_free(db->api.last_connect_error);
		db->api.last_connect_error =
			i_strdup("Connection closed while connecting");
		return;
	}
	driver_cassandra_set_state(db, SQL_DB_STATE_IDLE);
	if (db->ioloop != NULL) {
		/* driver_cassandra_sync_init() waiting for connection to
		   finish */
		io_loop_stop(db->ioloop);
	}
	driver_cassandra_prepare_pending(db);
	driver_cassandra_send_queries(db);
}

static const char *driver_cassandra_table_prefix(struct sql_db *_db)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);
	return db->table_prefix == NULL ? "" : db->table_prefix;
}

static int driver_cassandra_connect(struct sql_db *_db)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);
	CassFuture *future;

	i_assert(db->api.state == SQL_DB_STATE_DISCONNECTED);
	/* Catches any db->closing gate this file missed - nothing should
	   ever be starting a fresh connect while driver_cassandra_close()
	   is still tearing this db down. */
	i_assert(!db->closing);

	if (db->broken) {
		/* A previous close's drain timed out with Cassandra
		   callbacks still registered against this session. It stays
		   in cassandra_db_cache (nothing ever removes an entry), so
		   refuse to reconnect on it rather than risk a stray driver
		   thread still holding a reference to it. */
		i_free(db->api.last_connect_error);
		db->api.last_connect_error =
			i_strdup("Session abandoned after close timeout");
		return -1;
	}

	if (pipe(db->fd_pipe) < 0) {
		e_error(_db->event, "pipe() failed: %m");
		return -1;
	}
	db->io_pipe = io_add(db->fd_pipe[0], IO_READ,
			     driver_cassandra_input, db);
	driver_cassandra_set_state(db, SQL_DB_STATE_CONNECTING);

	future = cass_session_connect(db->session, db->cluster);
	driver_cassandra_set_callback(future, db, connect_callback, db);
	return 0;
}

static void driver_cassandra_disconnect(struct sql_db *_db)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);

	driver_cassandra_close(db, "Disconnected");
}

static int
driver_cassandra_escape_string(struct sql_db *db ATTR_UNUSED,
			       const char *string, const char **output_r,
			       const char **error_r ATTR_UNUSED)
{
	string_t *escaped;
	unsigned int i;

	if (strchr(string, '\'') == NULL) {
		*output_r = string;
		return 0;
	}
	escaped = t_str_new(strlen(string)+10);
	for (i = 0; string[i] != '\0'; i++) {
		if (string[i] == '\'')
			str_append_c(escaped, '\'');
		str_append_c(escaped, string[i]);
	}
	*output_r = str_c(escaped);
	return 0;
}

static void
driver_cassandra_get_metrics_json(struct cassandra_db *db, string_t *dest)
{
#define ADD_UINT64(_struct, _field) \
	str_printfa(dest, "\""#_field"\": %llu,", \
		(unsigned long long)metrics._struct._field);
#define ADD_DOUBLE(_struct, _field) \
	str_printfa(dest, "\""#_field"\": %02lf,", metrics._struct._field);
	CassMetrics metrics;

	cass_session_get_metrics(db->session, &metrics);
	str_append(dest, "{ \"requests\": {");
	ADD_UINT64(requests, min);
	ADD_UINT64(requests, max);
	ADD_UINT64(requests, mean);
	ADD_UINT64(requests, stddev);
	ADD_UINT64(requests, median);
	ADD_UINT64(requests, percentile_75th);
	ADD_UINT64(requests, percentile_95th);
	ADD_UINT64(requests, percentile_98th);
	ADD_UINT64(requests, percentile_99th);
	ADD_UINT64(requests, percentile_999th);
	ADD_DOUBLE(requests, mean_rate);
	ADD_DOUBLE(requests, one_minute_rate);
	ADD_DOUBLE(requests, five_minute_rate);
	ADD_DOUBLE(requests, fifteen_minute_rate);
	str_truncate(dest, str_len(dest)-1);

	str_append(dest, "}, \"stats\": {");
	ADD_UINT64(stats, total_connections);
	ADD_UINT64(stats, available_connections);
	ADD_UINT64(stats, exceeded_pending_requests_water_mark);
	ADD_UINT64(stats, exceeded_write_bytes_water_mark);
	str_truncate(dest, str_len(dest)-1);

	str_append(dest, "}, \"errors\": {");
	ADD_UINT64(errors, connection_timeouts);
	ADD_UINT64(errors, pending_request_timeouts);
	ADD_UINT64(errors, request_timeouts);
	str_truncate(dest, str_len(dest)-1);

	str_append(dest, "}, \"queries\": {");
	for (unsigned int i = 0; i < CASSANDRA_COUNTER_COUNT; i++) {
		str_printfa(dest, "\"%s\": %"PRIu64",", counter_names[i],
			    db->counters[i]);
	}
	str_truncate(dest, str_len(dest)-1);
	str_append(dest, "}}");
}

static void driver_cassandra_metrics_write(struct cassandra_db *db)
{
	string_t *path = t_str_new(64);
	string_t *data;
	const char *error;
	int fd;

	const struct var_expand_params params = {
		.event = db->api.event,
	};

	if (var_expand(path, db->set->metrics_path, &params, &error) < 0) {
		e_error(db->api.event, "Failed to expand metrics_path=%s: %s",
			db->set->metrics_path, error);
		return;
	}

	fd = open(str_c(path), O_WRONLY | O_CREAT | O_TRUNC |
		  O_NONBLOCK | O_NOFOLLOW, 0600);
	if (fd == -1) {
		e_error(db->api.event, "creat(%s) failed: %m", str_c(path));
		return;
	}
	data = t_str_new(1024);
	driver_cassandra_get_metrics_json(db, data);
	if (write_full(fd, str_data(data), str_len(data)) < 0)
		e_error(db->api.event, "write(%s) failed: %m", str_c(path));
	i_close_fd(&fd);
}

static void driver_cassandra_free(struct cassandra_db **_db)
{
	struct cassandra_db *db = *_db;
	*_db = NULL;

	event_unref(&db->api.event);
	i_free(db->error);
	i_free(db->table_prefix);
	array_free(&db->api.module_contexts);
	if (db->ssl != NULL)
		cass_ssl_free(db->ssl);
	settings_free(db->set);
	settings_free(db->ssl_set);
	settings_free(db->dns_set);
	i_free(db);
}

static int driver_cassandra_init_ssl(struct cassandra_db *db, const char **error_r)
{
	const struct ssl_settings *ssl_set = db->ssl_set;
	struct settings_file file;
	CassError c_err;

	i_assert(ssl_set != NULL);

	db->ssl = cass_ssl_new();
	i_assert(db->ssl != NULL);

	if (ssl_set->ssl_client_ca_file[0] != '\0') {
		settings_file_get(ssl_set->ssl_client_ca_file,
				  unsafe_data_stack_pool, &file);
		if ((c_err = cass_ssl_add_trusted_cert(db->ssl, file.content)) != CASS_OK) {
			*error_r = cass_error_desc(c_err);
			return -1;
		}
	}

	if (ssl_set->ssl_client_cert_file[0] != '\0') {
		settings_file_get(ssl_set->ssl_client_key_file,
				  unsafe_data_stack_pool, &file);
		c_err = cass_ssl_set_private_key(db->ssl, file.content,
				ssl_set->ssl_client_key_password);
		if (c_err != CASS_OK) {
			*error_r = cass_error_desc(c_err);
			return -1;
		}

		settings_file_get(ssl_set->ssl_client_cert_file,
				  unsafe_data_stack_pool, &file);
		if ((c_err = cass_ssl_set_cert(db->ssl, file.content)) != CASS_OK) {
			*error_r = cass_error_desc(c_err);
			return -1;
		}
	}

	if (!ssl_set->ssl_client_require_valid_cert)
		cass_ssl_set_verify_flags(db->ssl, CASS_SSL_VERIFY_NONE);
	else {
		cass_ssl_set_verify_flags(db->ssl,
					  db->set->parsed_ssl_verify_flags);
	}
	return 0;
}

static struct cassandra_db *
driver_cassandra_db_cache_find(const struct cassandra_settings *set,
			       const struct ssl_settings *ssl_set,
			       const struct dns_client_settings *dns_set)
{
	struct cassandra_db *db;

	array_foreach_elem(&cassandra_db_cache, db) {
		if (settings_equal(&cassandra_setting_parser_info,
				   set, db->set, NULL) &&
		    (strcmp(set->ssl, "no") == 0 ||
		     settings_equal(&ssl_setting_parser_info,
				    ssl_set, db->ssl_set, NULL)) &&
		    settings_equal(&dns_client_setting_parser_info,
				   dns_set, db->dns_set, NULL))
			return db;
	}
	return NULL;
}

static void driver_cassandra_free_cluster(struct cassandra_db *db)
{
	if (db->cluster != NULL)
		cass_cluster_free(db->cluster);
	if (db->default_policy != NULL)
		cass_retry_policy_free(db->default_policy);
	if (db->logging_policy != NULL)
		cass_retry_policy_free(db->logging_policy);
	if (db->timestamp_gen != NULL)
		cass_timestamp_gen_free(db->timestamp_gen);
}

static int
driver_cassandra_init_cluster(struct cassandra_db *db, const char **error_r)
{
	const struct cassandra_settings *set = db->set;
	CassError c_err;

	db->timestamp_gen = cass_timestamp_gen_monotonic_new();
	db->cluster = cass_cluster_new();

	cass_cluster_set_timestamp_gen(db->cluster, db->timestamp_gen);
	cass_cluster_set_connect_timeout(db->cluster, set->connect_timeout_msecs);
	cass_cluster_set_request_timeout(db->cluster, set->request_timeout_msecs);
	cass_cluster_set_resolve_timeout(db->cluster,
					 db->dns_set->timeout_msecs);
	cass_cluster_set_contact_points(db->cluster,
		p_array_const_string_join(unsafe_data_stack_pool,
					  &set->hosts, ","));
	if (set->user[0] != '\0' && set->password[0] != '\0')
		cass_cluster_set_credentials(db->cluster, set->user, set->password);
	cass_cluster_set_port(db->cluster, set->port);
#ifdef HAVE_CASSANDRA_LOCAL_ADDRESS
	if (set->source_ip[0] != '\0') {
		/* cpp-driver accepts only numeric addresses, so pass the
		   parsed IP instead of the setting string. This drops e.g.
		   the [] around an IPv6 address. */
		c_err = cass_cluster_set_local_address(db->cluster,
			net_ip2addr(&set->parsed_source_ip));
		if (c_err != CASS_OK) {
			*error_r = t_strdup_printf(
				"Invalid cassandra_source_ip '%s': %s",
				set->source_ip, cass_error_desc(c_err));
			return -1;
		}
	}
#endif
#ifdef HAVE_CASSANDRA_APPLICATION_NAME
	if (set->application_name[0] != '\0') {
		cass_cluster_set_application_name(db->cluster,
						  set->application_name);
		cass_cluster_set_application_version(db->cluster,
			set->application_version[0] != '\0' ?
			set->application_version : PACKAGE_VERSION);
	}
#endif
#ifdef HAVE_CASSANDRA_CLIENT_ID
	if (set->client_id[0] != '\0') {
		CassUuid client_id;

		c_err = cass_uuid_from_string(
			guid_128_to_uuid_string(set->parsed_client_id,
						FORMAT_RECORD), &client_id);
		if (c_err != CASS_OK) {
			*error_r = t_strdup_printf(
				"Invalid cassandra_client_id '%s': %s",
				set->client_id, cass_error_desc(c_err));
			return -1;
		}
		cass_cluster_set_client_id(db->cluster, client_id);
	}
#endif
	if (set->protocol_version != 0)
		cass_cluster_set_protocol_version(db->cluster, set->protocol_version);
	cass_cluster_set_num_threads_io(db->cluster, set->io_thread_count);
	c_err = cass_cluster_set_core_connections_per_host(db->cluster,
		set->connections_per_host);
	if (c_err != CASS_OK) {
		*error_r = t_strdup_printf(
			"Invalid cassandra_connections_per_host %u: %s",
			set->connections_per_host, cass_error_desc(c_err));
		return -1;
	}
	c_err = cass_cluster_set_queue_size_io(db->cluster,
					       set->request_queue_size);
	if (c_err != CASS_OK) {
		*error_r = t_strdup_printf(
			"Invalid cassandra_request_queue_size %u: %s",
			set->request_queue_size, cass_error_desc(c_err));
		return -1;
	}
	if (set->local_datacenter[0] != '\0') {
		/* Keep the driver's default DC-aware policy settings: no
		   remote DC hosts are used. Only the local DC changes from
		   being auto-detected to being explicitly configured. */
		c_err = cass_cluster_set_load_balance_dc_aware(db->cluster,
			set->local_datacenter, 0, cass_false);
		if (c_err != CASS_OK) {
			*error_r = t_strdup_printf(
				"Invalid cassandra_local_datacenter '%s': %s",
				set->local_datacenter, cass_error_desc(c_err));
			return -1;
		}
	}
	if (set->latency_aware_routing) {
		cass_cluster_set_latency_aware_routing(db->cluster, cass_true);
		cass_cluster_set_latency_aware_routing_settings(db->cluster,
			set->parsed_latency_aware_exclusion_threshold,
			set->latency_aware_scale_msecs,
			set->latency_aware_retry_period_msecs,
			set->latency_aware_update_rate_msecs,
			set->latency_aware_min_measured);
	}
	cass_cluster_set_token_aware_routing(db->cluster,
		set->token_aware_routing ? cass_true : cass_false);
#ifdef HAVE_CASSANDRA_SHUFFLE_REPLICAS
	cass_cluster_set_token_aware_routing_shuffle_replicas(db->cluster,
		set->token_aware_shuffle_replicas ? cass_true : cass_false);
#endif
	cass_cluster_set_connection_heartbeat_interval(db->cluster,
		set->heartbeat_interval_secs);
	if (set->log_retries) {
		db->default_policy = cass_retry_policy_default_new();
		db->logging_policy = cass_retry_policy_logging_new(db->default_policy);
		cass_cluster_set_retry_policy(db->cluster, db->logging_policy);
	}
	cass_cluster_set_connection_idle_timeout(db->cluster,
						 set->idle_timeout_secs);
#ifdef HAVE_CASSANDRA_PREPARE_ON_UP
	/* Workaround for cpp-driver bug CPP-953: freeing the session can crash
	   while the driver is still preparing statements on a host that came
	   up or was added. With it disabled, a statement missing on such a
	   host is prepared on its first execution there, after an UNPREPARED
	   reply. */
	c_err = cass_cluster_set_prepare_on_up_or_add_host(db->cluster,
							   cass_false);
	if (c_err != CASS_OK) {
		*error_r = t_strdup_printf(
			"Failed to disable cassandra prepare on host up: %s",
			cass_error_desc(c_err));
		return -1;
	}
#endif
	cass_cluster_set_tcp_keepalive(db->cluster,
		set->tcp_keepalive_secs > 0 ? cass_true : cass_false,
		set->tcp_keepalive_secs);
#ifdef HAVE_CASSANDRA_SPECULATIVE_POLICY
	if (set->execution_retry_times > 0 && set->execution_retry_interval_msecs > 0)
		cass_cluster_set_constant_speculative_execution_policy(
			db->cluster, set->execution_retry_interval_msecs,
			set->execution_retry_times);
#endif
#ifdef HAVE_CASSANDRA_RECONNECT_POLICY
	if (strcmp(set->reconnect_policy, "constant") == 0) {
		cass_cluster_set_constant_reconnect(db->cluster,
			set->reconnect_base_delay_msecs);
	} else if (strcmp(set->reconnect_policy, "exponential") == 0) {
		c_err = cass_cluster_set_exponential_reconnect(db->cluster,
			set->reconnect_base_delay_msecs,
			set->reconnect_max_delay_msecs);
		if (c_err != CASS_OK) {
			*error_r = t_strdup_printf(
				"Invalid cassandra_reconnect_base_delay=%u ms / "
				"cassandra_reconnect_max_delay=%u ms: %s",
				set->reconnect_base_delay_msecs,
				set->reconnect_max_delay_msecs,
				cass_error_desc(c_err));
			return -1;
		}
	} else {
		i_unreached();
	}
#else
	/* Old cpp-driver has only the constant policy */
	i_assert(strcmp(set->reconnect_policy, "constant") == 0);
	cass_cluster_set_reconnect_wait_time(db->cluster,
					     set->reconnect_base_delay_msecs);
#endif
	if (set->parsed_use_ssl) {
		e_debug(db->api.event, "Enabling TLS for cluster");
		cass_cluster_set_ssl(db->cluster, db->ssl);
	}
	return 0;
}

/* Takes ownership of set and ssl_set: both are freed before returning on
   every failure path, and transferred into *db_r on success. */
static int
driver_cassandra_init_from_set(struct event *event_parent,
			       const struct cassandra_settings *set,
			       const struct ssl_settings *ssl_set,
			       const struct dns_client_settings *dns_set,
			       struct cassandra_db **db_r, const char **error_r)
{
	struct cassandra_db *db;

	if (array_is_empty(&set->hosts)) {
		*error_r = "cassandra_hosts is empty";
		settings_free(set);
		settings_free(ssl_set);
		return -1;
	}
	if (set->keyspace[0] == '\0') {
		*error_r = "cassandra_keyspace is empty";
		settings_free(set);
		settings_free(ssl_set);
		return -1;
	}

	db = i_new(struct cassandra_db, 1);
	db->api = driver_cassandra_db;
	db->set = set;
	db->ssl_set = ssl_set;
	db->dns_set = dns_set;
	db->fd_pipe[0] = db->fd_pipe[1] = -1;
	db->api.event = event_create(event_parent);
	event_add_category(db->api.event, &event_category_cassandra);
	event_add_str(db->api.event, "sql_driver", "cassandra");
	event_set_append_log_prefix(db->api.event, "cassandra: ");

	if (set->parsed_use_ssl && driver_cassandra_init_ssl(db, error_r) < 0) {
		driver_cassandra_free(&db);
		return -1;
	}

	driver_cassandra_init_log();
	cass_log_set_level(set->parsed_log_level);
	if (set->parsed_log_level >= CASS_LOG_DEBUG)
		event_set_forced_debug(db->api.event, TRUE);

	if (set->protocol_version > 0 && set->protocol_version < 4) {
		/* binding with column indexes requires v4 */
		db->api.v.prepared_statement_init = NULL;
		db->api.v.prepared_statement_deinit = NULL;
		db->api.v.statement_init_prepared = NULL;
	}

	if (driver_cassandra_init_cluster(db, error_r) < 0) {
		driver_cassandra_free_cluster(db);
		driver_cassandra_free(&db);
		return -1;
	}
	db->session = cass_session_new();
	if (set->metrics_path[0] != '\0')
		db->to_metrics = timeout_add(1000, driver_cassandra_metrics_write,
					     db);
	i_array_init(&db->results, 16);
	i_array_init(&db->callbacks, 16);
	i_array_init(&db->pending_prepares, 16);
	db->table_prefix = i_strdup_printf("%s.", set->keyspace);
	if (!main_thread_id_set) {
		main_thread_id = pthread_self();
		main_thread_id_set = TRUE;
	}

	*db_r = db;
	return 0;
}

static int
driver_cassandra_init_v(struct event *event, struct sql_db **db_r,
			const char **error_r)
{
	const struct cassandra_settings *set;
	const struct ssl_settings *ssl_set = NULL;
	const struct dns_client_settings *dns_set;
	struct event *dns_event;
	int ret;

	if (settings_get(event, &cassandra_setting_parser_info, 0,
			 &set, error_r) < 0)
		return -1;

	if (strcmp(set->ssl, "no") != 0) {
		if (ssl_client_settings_get(event, &ssl_set, error_r) < 0) {
			settings_free(set);
			return -1;
		}
	}
	/* Allow overriding the DNS settings inside cassandra { } filter */
	dns_event = event_create(event);
	settings_event_add_filter_name(dns_event, "cassandra");
	ret = settings_get(dns_event, &dns_client_setting_parser_info, 0,
			   &dns_set, error_r);
	event_unref(&dns_event);
	if (ret < 0) {
		settings_free(set);
		settings_free(ssl_set);
		return -1;
	}

	struct cassandra_db *db =
		driver_cassandra_db_cache_find(set, ssl_set, dns_set);
	if (db != NULL) {
		settings_free(set);
		settings_free(ssl_set);
		settings_free(dns_set);
	} else {
		if (driver_cassandra_init_from_set(event, set, ssl_set, dns_set,
						   &db, error_r) < 0)
			return -1;
		sql_init_common(&db->api);
		array_push_back(&cassandra_db_cache, &db);
		/* Add an extra reference to the db, so it won't be freed while
		   it's still in the cache array. */
	}
	db->api.refcount++;
	*db_r = &db->api;
	return 0;
}

static void driver_cassandra_deinit_v(struct sql_db *_db)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);

	driver_cassandra_close(db, "Deinitialized");

	if (db->broken) {
		/* The close drain above (or an earlier sql_disconnect())
		   timed out with Cassandra callbacks still registered
		   against a closed session. Freeing db->session or
		   db->cluster here would race whatever driver thread
		   eventually delivers those - leak the db, its session and
		   its two pipe fds instead. */
		return;
	}

	i_assert(array_count(&db->callbacks) == 0);
	i_assert(db->callbacks_pending == 0);
	array_free(&db->callbacks);
	i_assert(array_count(&db->results) == 0);
	array_free(&db->results);
	i_assert(array_count(&db->pending_prepares) == 0);
	array_free(&db->pending_prepares);

	cass_session_free(db->session);
	driver_cassandra_free_cluster(db);
	timeout_remove(&db->to_metrics);
	sql_connection_log_finished(_db);
	driver_cassandra_free(&db);
}

static void driver_cassandra_result_unlink(struct cassandra_db *db,
					   struct cassandra_result *result)
{
	unsigned int i;

	if (!array_lsearch_ptr_idx(&db->results, result, &i))
		i_unreached();
	array_delete(&db->results, i, 1);
}

static void driver_cassandra_log_result(struct cassandra_result *result,
					bool all_pages, long long reply_usecs)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	struct timeval now;
	int duration ATTR_UNUSED;
	unsigned int row_count;

	i_gettimeofday(&now);

	string_t *str = t_str_new(128);
	str_printfa(str, "Finished %s%squery '%s' (",
		    result->batch_unlogged ? "unlogged " : "",
		    cassandra_result_type_prefixes[result->type],
		    result->log_query);
	if (result->timestamp != 0)
		str_printfa(str, "timestamp=%"PRId64", ", result->timestamp);
	if (all_pages) {
		str_printfa(str, "%u pages in total, ", result->page_num);
		row_count = result->total_row_count;
	} else {
		if (result->page_num > 0 || result->paging_continues)
			str_printfa(str, "page %u, ", result->page_num);
		row_count = result->row_count;
	}
	if (result->query_sent) {
		str_printfa(str, "%u rows, %lld+%lld us, %s requested consistency",
			    row_count, reply_usecs,
			    timeval_diff_usecs(&now, &result->finish_time),
			    cass_consistency_string(result->consistency));
	} else {
		str_append(str, "request not sent");
	}
	str_printfa(str, "): %s", result->error != NULL ?
		    result->error : "success");

	struct event_passthrough *e =
		sql_query_finished_event(&db->api, result->api.event,
					 result->log_query, result->error == NULL,
					 &duration);
	if (result->query_sent) {
		e->add_str("consistency",
			   cass_consistency_string(result->consistency));
	}
	if (result->error_result_consistency != CASS_CONSISTENCY_UNKNOWN) {
		e->add_str("error_consistency",
			   cass_consistency_string(result->error_result_consistency));
	}
	if (result->error != NULL)
		e->add_str("error", result->error);

	struct event *event = e->event();
	if (db->set->debug_queries)
		event_set_forced_debug(event, TRUE);
	if (!result->query_sent) {
		/* start_time is unset, so reply_usecs is meaningless */
		e_debug(event, "%s", str_c(str));
	} else if (reply_usecs/1000 >= db->set->warn_timeout_msecs) {
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_SLOW]++;
		e_warning(event, "%s (query took longer than %ums)", str_c(str),
			  db->set->warn_timeout_msecs);
	} else {
		e_debug(event, "%s", str_c(str));
	}
}

static void driver_cassandra_result_free(struct sql_result *_result)
{
	struct cassandra_db *db = container_of(_result->db,struct cassandra_db, api);
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);
	long long reply_usecs;

	i_assert(!result->api.callback);
	i_assert(result->callback == NULL);

	if (_result == db->sync_result)
		db->sync_result = NULL;

	reply_usecs = timeval_diff_usecs(&result->finish_time,
					 &result->start_time);
	driver_cassandra_log_result(result, FALSE, reply_usecs);

	if (result->page_num > 0 && !result->paging_continues) {
		/* Multi-page query finishes now. Log a debug/warning summary
		   message about it separate from the per-page messages. */
		reply_usecs = timeval_diff_usecs(&result->finish_time,
						 &result->page0_start_time);
		driver_cassandra_log_result(result, TRUE, reply_usecs);
	}

	if (result->result != NULL)
		cass_result_free(result->result);
	if (result->iterator != NULL)
		cass_iterator_free(result->iterator);
	if (result->batch != NULL)
		cass_batch_free(result->batch);
	if (result->statement != NULL)
		cass_statement_free(result->statement);
	pool_unref(&result->row_pool);
	event_unref(&result->api.event);
	i_free(result->log_query);
	i_free(result->error);
	i_free(result);
}

static void result_finish(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	bool free_result = TRUE;

	result->finished = TRUE;
	result->finish_time = ioloop_timeval;
	driver_cassandra_result_unlink(db, result);

	i_assert((result->error != NULL) == (result->iterator == NULL));

	result->api.callback = TRUE;
	T_BEGIN {
		result->callback(&result->api, result->context);
	} T_END;
	result->api.callback = FALSE;

	free_result = db->sync_result != &result->api;
	if (db->ioloop != NULL)
		io_loop_stop(db->ioloop);

	i_assert(!free_result || result->api.refcount > 0);
	result->callback = NULL;
	if (free_result)
		sql_result_unref(&result->api);
}

static void
cassandra_fallback_warn(struct cassandra_db *db, struct cassandra_result *result,
			bool rate_limit, const char *reason)
{
	time_t last_warning =
		ioloop_time - db->last_fallback_warning[result->query_type];

	if (rate_limit && last_warning < CASSANDRA_FALLBACK_WARN_INTERVAL_SECS)
		return;
	e_warning(db->api.event, "%s - %s", result->error, reason);
	db->last_fallback_warning[result->query_type] = ioloop_time;
}

/* A primary-consistency query has definitively failed while the breaker was
   closed. Count it within the window and open the breaker once the threshold
   of consecutive failures is reached. */
static void
cassandra_breaker_record_failure(struct cassandra_db *db,
				 struct cassandra_result *result)
{
	enum cassandra_query_type query_type = result->query_type;
	struct timeval *window_start =
		&db->primary_failure_window_start[query_type];

	if (window_start->tv_sec == 0 ||
	    timeval_diff_msecs(&ioloop_timeval, window_start) >
	    (long long)db->set->fallback_window_msecs) {
		/* start a fresh window */
		*window_start = ioloop_timeval;
		db->primary_window_failures[query_type] = 0;
	}
	db->primary_window_failures[query_type]++;
	if (db->primary_window_failures[query_type] <
	    db->set->fallback_failure_threshold) {
		cassandra_fallback_warn(db, result, TRUE, t_strdup_printf(
			"retrying the query with consistency %s (instead of %s), "
			"fallback breaker still closed (%u/%u failures)",
			cass_consistency_string(result->fallback_consistency),
			cass_consistency_string(result->primary_consistency),
			db->primary_window_failures[query_type],
			db->set->fallback_failure_threshold));
		return;
	}

	/* open the breaker */
	db->primary_probe_failures[query_type] = 1;
	db->primary_window_failures[query_type] = 0;
	window_start->tv_sec = 0;
	cassandra_fallback_warn(db, result, FALSE, t_strdup_printf(
		"fallback breaker opened, retrying future %s queries with "
		"consistency %s (instead of %s)",
		cassandra_query_type_names[query_type],
		cass_consistency_string(result->fallback_consistency),
		cass_consistency_string(result->primary_consistency)));
}

/* A primary-consistency probe failed while the breaker was already open. Grow
   the exponential backoff so probes are attempted less frequently. */
static void
cassandra_breaker_probe_failed(struct cassandra_db *db,
			       struct cassandra_result *result)
{
	db->primary_probe_failures[result->query_type]++;
	cassandra_fallback_warn(db, result, TRUE, t_strdup_printf(
		"fallback breaker still open, retrying future %s queries with "
		"consistency %s (instead of %s)",
		cassandra_query_type_names[result->query_type],
		cass_consistency_string(result->fallback_consistency),
		cass_consistency_string(result->primary_consistency)));
}

static void query_resend_with_fallback(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);

	if (db->closing) {
		/* Don't resend onto a session that's closing - result->error
		   is already set by the caller, so just finish it. Resending
		   here could otherwise pick up a "session is closing" style
		   error that query_error_want_fallback() itself classifies
		   as fallback-worthy, looping. */
		result_finish(result);
		return;
	}

	i_free_and_null(result->error);
	result->consistency = result->fallback_consistency;
	result->sent_at_fallback = TRUE;
	driver_cassandra_result_send_query(result);
}

static void counters_inc_error(struct cassandra_db *db, CassError error)
{
	switch (error) {
	case CASS_ERROR_LIB_NO_HOSTS_AVAILABLE:
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_NO_HOSTS]++;
		break;
	case CASS_ERROR_LIB_REQUEST_QUEUE_FULL:
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_QUEUE_FULL]++;
		break;
	case CASS_ERROR_LIB_REQUEST_TIMED_OUT:
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_CLIENT_TIMEOUT]++;
		break;
	case CASS_ERROR_SERVER_WRITE_TIMEOUT:
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_SERVER_TIMEOUT]++;
		break;
	case CASS_ERROR_SERVER_UNAVAILABLE:
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_SERVER_UNAVAILABLE]++;
		break;
	default:
		db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_ERR_OTHER]++;
		break;
	}
}

static bool query_error_want_fallback(CassError error)
{
	switch (error) {
	case CASS_ERROR_LIB_WRITE_ERROR:
	case CASS_ERROR_LIB_REQUEST_TIMED_OUT:
		/* Communication problems on client side. Maybe it will work
		   with fallback consistency? */
		return TRUE;
	case CASS_ERROR_LIB_NO_HOSTS_AVAILABLE:
		/* The client library couldn't connect to enough Cassandra
		   nodes. The error message text is the same as for
		   CASS_ERROR_SERVER_UNAVAILABLE. */
		return TRUE;
	case CASS_ERROR_SERVER_SERVER_ERROR:
	case CASS_ERROR_SERVER_OVERLOADED:
	case CASS_ERROR_SERVER_IS_BOOTSTRAPPING:
	case CASS_ERROR_SERVER_READ_TIMEOUT:
	case CASS_ERROR_SERVER_READ_FAILURE:
	case CASS_ERROR_SERVER_WRITE_FAILURE:
		/* Servers are having trouble. Maybe with fallback consistency
		   we can reach non-troubled servers? */
		return TRUE;
	case CASS_ERROR_SERVER_UNAVAILABLE:
		/* Cassandra server knows that there aren't enough nodes
		   available. "All hosts in current policy attempted and were
		   either unavailable or failed". */
		return TRUE;
	case CASS_ERROR_SERVER_WRITE_TIMEOUT:
		/* Cassandra server couldn't reach all the needed nodes.
		   This may be because it hasn't yet detected that the servers
		   are down, or because the servers are just too busy. We'll
		   try the fallback consistency to avoid unnecessary temporary
		   errors. */
		return TRUE;
	default:
		return FALSE;
	}
}

/* Returns TRUE if a fallback-eligible error is likely transient, so the query
   could succeed by retrying it at primary consistency. */
static bool query_error_want_primary_retry(CassError error)
{
	switch (error) {
	case CASS_ERROR_SERVER_UNAVAILABLE:
	case CASS_ERROR_LIB_NO_HOSTS_AVAILABLE:
		/* Strong evidence that a datacenter (or enough replicas) is
		   actually unreachable. The coordinator already knows the
		   required replicas can't be reached. */
		return FALSE;
	case CASS_ERROR_LIB_REQUEST_TIMED_OUT:
		/* The full cassandra_request_timeout was already spent waiting
		   for this query. Retrying would most likely only delay the
		   reply beyond the caller's own timeout. */
		return FALSE;
	default:
		return TRUE;
	}
}

static CassErrorSource driver_cassandra_error_source(CassError error)
{
	/* The public CASS_ERROR() macro defines the encoding as
	   (source << 24) | code, but the driver exposes no accessor to get the
	   source back out, so undo it here. */
	return (CassErrorSource)((unsigned int)error >> 24);
}

/* Returns TRUE if the mutation may already have been applied despite the error.

   Unrecognized server errors intentionally end up here as uncertain. The two
   ways of being wrong are not symmetric: a wrong TRUE at worst makes the caller
   keep data that turns out to be unreferenced, while a wrong FALSE lets the
   caller undo or clean up after a write that did commit. So an error code
   whose meaning we don't know, including any added by a future cpp-driver or
   Cassandra release, has to be treated as uncertain. */
static bool
driver_cassandra_error_is_uncertain(CassError error)
{
	switch (error) {
	case CASS_ERROR_SERVER_WRITE_FAILURE:
		/* This happens when some of the replicas that were contacted
		 * by the coordinator replied with an error. */
	case CASS_ERROR_SERVER_WRITE_TIMEOUT:
		/* A Cassandra timeout during a write query. */
	case CASS_ERROR_SERVER_UNAVAILABLE:
		/* The coordinator knows there are not enough replicas alive
		 * to perform a query with the requested consistency level. */
	case CASS_ERROR_LIB_REQUEST_TIMED_OUT:
		/* A request sent from the driver has timed out. */
	case CASS_ERROR_LIB_WRITE_ERROR:
		/* A write error occurred. */
	case CASS_ERROR_SERVER_SERVER_ERROR:
		/* The coordinator accepted the request and then hit an internal
		 * error. The mutation may already have been applied before the
		 * error, so this is ambiguous rather than a definite failure.
		 * Callers must not treat it as "the write did not happen". */
	case CASS_ERROR_SERVER_OVERLOADED:
		/* The coordinator can throw this while it is already sending
		 * the mutations to the replicas (when there are too many
		 * hints in progress). For a logged batch the batchlog has
		 * already been written by then and will be replayed, and for
		 * an unlogged batch the earlier mutations have already been
		 * sent. */
	case CASS_ERROR_LIB_UNEXPECTED_RESPONSE:
	case CASS_ERROR_LIB_INVALID_DATA:
	case CASS_ERROR_LIB_NOT_ENOUGH_DATA:
	case CASS_ERROR_LIB_INVALID_ERROR_RESULT_TYPE:
		/* The server replied, but the driver couldn't decode the
		 * reply. The request reached the coordinator, so the
		 * mutation may have been applied. */
	case CASS_ERROR_LIB_NO_HOSTS_AVAILABLE:
		/* The driver ran out of hosts in the query plan. The hosts
		 * that were already tried count too: e.g. a coordinator may
		 * have answered UNAVAILABLE, or the connection may have
		 * dropped while the request was in flight, after which the
		 * driver retried the next host. So the request may have
		 * reached a coordinator and the mutation may have been
		 * applied. */
		return TRUE;

	/* Server errors that the coordinator answered with before it could have
	 * applied anything: rejected while parsing, authenticating or routing the
	 * request, or refused outright. Also the read-side failures, which can't
	 * be the result of a mutation at all. */
	case CASS_ERROR_SERVER_PROTOCOL_ERROR:
	case CASS_ERROR_SERVER_BAD_CREDENTIALS:
	case CASS_ERROR_SERVER_IS_BOOTSTRAPPING:
	case CASS_ERROR_SERVER_TRUNCATE_ERROR:
	case CASS_ERROR_SERVER_READ_TIMEOUT:
	case CASS_ERROR_SERVER_READ_FAILURE:
	case CASS_ERROR_SERVER_FUNCTION_FAILURE:
	case CASS_ERROR_SERVER_SYNTAX_ERROR:
	case CASS_ERROR_SERVER_UNAUTHORIZED:
	case CASS_ERROR_SERVER_INVALID_QUERY:
	case CASS_ERROR_SERVER_CONFIG_ERROR:
	case CASS_ERROR_SERVER_ALREADY_EXISTS:
	case CASS_ERROR_SERVER_UNPREPARED:
		return FALSE;
	default:
		break;
	}

	/* Anything else that isn't a server error comes from the client library
	   or the TLS layer. These are certain only because the client-library
	   errors that mean the request was already in flight, or that the
	   server's reply couldn't be decoded, are listed above. The rest mean
	   the request was never built or never left the driver. Enumerating them
	   would tie this to one cpp-driver version's error list. */
	if (driver_cassandra_error_source(error) != CASS_ERROR_SOURCE_SERVER)
		return FALSE;

	/* An unrecognized server error: the coordinator saw the request, so we
	   can't rule out that the mutation was applied. */
	return TRUE;
}

static const char *
get_consistency_error(struct cassandra_result *result,
		      CassFuture *future, CassError error)
{
	switch (error) {
	case CASS_ERROR_SERVER_READ_TIMEOUT:
	case CASS_ERROR_SERVER_WRITE_TIMEOUT:
	case CASS_ERROR_SERVER_READ_FAILURE:
	case CASS_ERROR_SERVER_WRITE_FAILURE:
	case CASS_ERROR_SERVER_UNAVAILABLE:
		break;
	default:
		return t_strdup_printf(", %s requested consistency",
			cass_consistency_string(result->consistency));
	}
	const CassErrorResult *error_result =
		cass_future_get_error_result(future);
	CassConsistency consistency =
		cass_error_result_consistency(error_result);
	result->error_result_consistency = consistency;

	string_t *str = t_str_new(128);
	str_printfa(str, ", %s consistency, %u of minimum %u responses received",
		    cass_consistency_string(consistency),
		    cass_error_result_responses_received(error_result),
		    cass_error_result_responses_required(error_result));
	if (consistency != result->consistency) {
		str_printfa(str, ", %s requested consistency",
			    cass_consistency_string(result->consistency));
	}
	if (error == CASS_ERROR_SERVER_READ_FAILURE ||
	    error == CASS_ERROR_SERVER_WRITE_FAILURE) {
		str_printfa(str, ", %u Cassandra node failures",
			    cass_error_result_num_failures(error_result));
	}
	if (error == CASS_ERROR_SERVER_READ_FAILURE ||
	    error == CASS_ERROR_SERVER_READ_TIMEOUT) {
		str_printfa(str, ", data present=%s",
			    cass_error_result_data_present(error_result) == 1 ?
			    "yes" : "no");
	}

	cass_error_result_free(error_result);
	return str_c(str);
}

static void query_callback(CassFuture *future, void *context)
{
	struct cassandra_result *result = context;
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	CassError error = cass_future_error_code(future);

	if (error != CASS_OK) {
		const char *errmsg;
		size_t errsize;
		long long msecs;
		bool is_write;

		cass_future_error_message(future, &errmsg, &errsize);
		i_free(result->error);

		msecs = timeval_diff_msecs(&ioloop_timeval, &result->start_time);
		counters_inc_error(db, error);
		/* Timeouts bring uncertainty whether the query succeeded or
		   not. Also _SERVER_UNAVAILABLE could have actually written
		   enough copies of the data for the query to succeed. Once
		   any attempt has been uncertain, the result stays uncertain
		   even if a later fallback attempt fails with a non-uncertain
		   error - the original write may have applied. */
		if (driver_cassandra_error_is_uncertain(error))
			result->any_uncertain = TRUE;
		result->api.error_type = result->any_uncertain ?
			SQL_RESULT_ERROR_TYPE_WRITE_UNCERTAIN :
			SQL_RESULT_ERROR_TYPE_UNKNOWN;
		/* Include the error code: several distinct errors share the
		   same message text (e.g. LIB_NO_HOSTS_AVAILABLE and
		   SERVER_UNAVAILABLE are both "All hosts in current policy
		   attempted and were either unavailable or failed"), although
		   they mean different things. Without the code a log can't tell
		   afterwards which one happened. */
		is_write = result->query_type == CASSANDRA_QUERY_TYPE_WRITE ||
			result->query_type == CASSANDRA_QUERY_TYPE_DELETE;
		result->error = i_strdup_printf(
			"Query '%s' failed: %.*s (in %lld.%03lld secs, code 0x%08x (%s)%s%s%s)",
			result->log_query, (int)errsize, errmsg, msecs/1000, msecs%1000,
			(unsigned int)error, cass_error_desc(error),
			result->any_uncertain && is_write ? ", write uncertain" : "",
			result->page_num == 0 ?
				"" :
				t_strdup_printf(", page %u", result->page_num),
			get_consistency_error(result, future, error));

		if (!query_error_want_fallback(error) ||
		    result->sent_at_fallback ||
		    result->fallback_consistency == result->primary_consistency) {
			/* Not a fallback-eligible error, the fallback attempt
			   itself failed or there's no distinct fallback
			   consistency configured. */
			result_finish(result);
			return;
		}
		/* a primary-consistency attempt failed */
		if (!db->closing &&
		    db->primary_probe_failures[result->query_type] == 0 &&
		    query_error_want_primary_retry(error) &&
		    result->primary_retries < db->set->primary_retry_count) {
			/* Transient error while the breaker is closed - the
			   primary consistency may well succeed on a retry, so
			   don't degrade durability yet. When the breaker is
			   already open, the query isn't retried: probes are
			   kept cheap, and queries sent before the breaker
			   opened are downgraded right away. */
			result->primary_retries++;
			i_free_and_null(result->error);
			driver_cassandra_result_send_query(result);
			return;
		}
		if (db->primary_probe_failures[result->query_type] == 0) {
			/* breaker is closed: count this failure towards the
			   threshold for opening it. */
			cassandra_breaker_record_failure(db, result);
		} else if (result->primary_probe) {
			/* a primary probe failed while the breaker is open.
			   Grow the backoff. A query that was sent at primary
			   consistency before the breaker opened isn't a probe,
			   so it doesn't affect the backoff. */
			cassandra_breaker_probe_failed(db, result);
		}
		/* Either way, downgrade this individual query so it still has
		   a chance to apply. */
		query_resend_with_fallback(result);
		return;
	}
	db->counters[CASSANDRA_COUNTER_TYPE_QUERY_RECV_OK]++;

	if (!result->sent_at_fallback) {
		/* a primary-consistency query finished successfully. Close
		   the breaker and reset the windowed failure counter. */
		db->primary_probe_failures[result->query_type] = 0;
		db->primary_window_failures[result->query_type] = 0;
		db->primary_failure_window_start[result->query_type].tv_sec = 0;
	}

	result->result = cass_future_get_result(future);
	result->iterator = cass_iterator_from_result(result->result);
	result_finish(result);
}

static void driver_cassandra_init_statement(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	CassError rc;

	if (result->batch != NULL) {
		rc = cass_batch_set_consistency(result->batch,
						result->consistency);
	} else {
		rc = cass_statement_set_consistency(result->statement,
						    result->consistency);
	}
	if (rc != CASS_OK) {
		e_error(db->api.event,
			"Failed to set consistency %s for query '%s': %s",
			cass_consistency_string(result->consistency),
			result->log_query, cass_error_desc(rc));
	}


#ifdef HAVE_CASSANDRA_SPECULATIVE_POLICY
	if (result->batch != NULL)
		cass_batch_set_is_idempotent(result->batch, cass_true);
	else
		cass_statement_set_is_idempotent(result->statement, cass_true);
#endif
	if (db->set->page_size > 0 && result->batch == NULL) {
		cass_statement_set_paging_size(result->statement,
					       db->set->page_size);
	}
}

static void driver_cassandra_result_send_query(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	CassFuture *future;

	i_assert(result->batch != NULL || result->statement != NULL);

	db->counters[CASSANDRA_COUNTER_TYPE_QUERY_SENT]++;
	if (result->query_type != CASSANDRA_QUERY_TYPE_READ_MORE)
		driver_cassandra_init_statement(result);

	if (result->batch != NULL)
		future = cass_session_execute_batch(db->session, result->batch);
	else
		future = cass_session_execute(db->session, result->statement);
	driver_cassandra_set_callback(future, db, query_callback, result);
}

static bool
driver_cassandra_want_fallback_query(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	unsigned int failure_count = db->primary_probe_failures[result->query_type];
	unsigned int i, msecs = CASSANDRA_FALLBACK_FIRST_RETRY_MSECS;
	struct timeval tv;

	if (failure_count == 0)
		return FALSE;
	/* double the retries every time. */
	for (i = 1; i < failure_count; i++) {
		msecs *= 2;
		if (msecs >= CASSANDRA_FALLBACK_MAX_RETRY_MSECS) {
			msecs = CASSANDRA_FALLBACK_MAX_RETRY_MSECS;
			break;
		}
	}
	/* If last primary query sent timestamp + msecs is older than current
	   time, we need to retry the primary query. Note that this practically
	   prevents multiple primary queries from being attempted
	   simultaneously, because the caller updates primary_query_last_sent
	   immediately when returning.

	   The only time when multiple primary queries can be running in
	   parallel is when the earlier query is being slow and hasn't finished
	   early enough. This could even be a wanted feature, since while the
	   first query might have to wait for a timeout, Cassandra could have
	   been fixed in the meantime and the second query finishes
	   successfully. */
	tv = db->primary_query_last_sent[result->query_type];
	timeval_add_msecs(&tv, msecs);
	return timeval_cmp(&ioloop_timeval, &tv) < 0;
}

static int
cassandra_result_connect_and_send_query(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);
	int ret;

	if (db->closing) {
		/* Leave the result on db->results unsent, with row_pool
		   still NULL (pool_unref() on it later is NULL-safe) - the
		   force-completion loop in driver_cassandra_close() will
		   finish it with an error once this returns. */
		return 0;
	}

	if (!SQL_DB_IS_READY(&db->api)) {
		if ((ret = sql_connect(&db->api)) <= 0) {
			if (ret < 0)
				driver_cassandra_close(db,
					"Couldn't connect to Cassandra");
			return ret;
		}
	}

	if (result->page0_start_time.tv_sec == 0)
		result->page0_start_time = ioloop_timeval;
	result->start_time = ioloop_timeval;
	result->row_pool = pool_alloconly_create("cassandra result", 512);
	switch (result->query_type) {
	case CASSANDRA_QUERY_TYPE_READ:
		result->primary_consistency = db->set->parsed_read_consistency;
		result->fallback_consistency =
			db->set->parsed_read_fallback_consistency;
		break;
	case CASSANDRA_QUERY_TYPE_READ_MORE:
		/* consistency is already set and we don't want to fallback
		   at this point anymore. */
		result->primary_consistency = result->consistency;
		result->fallback_consistency = result->consistency;
		break;
	case CASSANDRA_QUERY_TYPE_WRITE:
		result->primary_consistency = db->set->parsed_write_consistency;
		result->fallback_consistency =
			db->set->parsed_write_fallback_consistency;
		break;
	case CASSANDRA_QUERY_TYPE_DELETE:
		result->primary_consistency = db->set->parsed_delete_consistency;
		result->fallback_consistency =
			db->set->parsed_delete_fallback_consistency;
		break;
	case CASSANDRA_QUERY_TYPE_COUNT:
		i_unreached();
	}

	if (driver_cassandra_want_fallback_query(result)) {
		result->consistency = result->fallback_consistency;
		result->sent_at_fallback = TRUE;
		result->primary_probe = FALSE;
	} else {
		result->consistency = result->primary_consistency;
		result->sent_at_fallback = FALSE;
		result->primary_probe =
			db->primary_probe_failures[result->query_type] > 0;
		db->primary_query_last_sent[result->query_type] = ioloop_timeval;
	}

	driver_cassandra_result_send_query(result);
	result->query_sent = TRUE;
	return 1;
}

static void driver_cassandra_send_queries(struct cassandra_db *db)
{
	struct cassandra_result *const *results;
	unsigned int i, count;

	results = array_get(&db->results, &count);
	for (i = 0; i < count; i++) {
		if (!results[i]->query_sent &&
		    (results[i]->batch != NULL ||
		     results[i]->statement != NULL)) {
			if (cassandra_result_connect_and_send_query(results[i]) <= 0)
				break;
		}
	}
}

static void exec_callback(struct sql_result *_result ATTR_UNUSED,
			  void *context ATTR_UNUSED)
{
}

static struct cassandra_result *
driver_cassandra_result_init(struct cassandra_db *db, const char *log_query,
			     enum cassandra_query_type query_type,
			     enum cassandra_result_type result_type,
			     sql_query_callback_t *callback, void *context)
{
	struct cassandra_result *result;

	result = i_new(struct cassandra_result, 1);
	result->api = driver_cassandra_result;
	result->api.db = &db->api;
	result->api.refcount = 1;
	result->callback = callback;
	result->context = context;
	result->query_type = query_type;
	result->log_query = i_strdup(log_query);
	result->type = result_type;
	result->error_result_consistency = CASS_CONSISTENCY_UNKNOWN;
	result->api.event = event_create(db->api.event);
	array_push_back(&db->results, &result);
	return result;
}

static void
driver_cassandra_query_full(struct sql_db *_db, const char *query,
			    enum cassandra_query_type query_type,
			    sql_query_callback_t *callback, void *context)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);
	struct cassandra_result *result;

	result = driver_cassandra_result_init(db, query, query_type,
					      CASSANDRA_RESULT_TYPE_QUERY,
					      callback, context);
	result->statement = cass_statement_new(query, 0);
	(void)cassandra_result_connect_and_send_query(result);
}

static void driver_cassandra_exec(struct sql_db *db, const char *query)
{
	driver_cassandra_query_full(db, query, CASSANDRA_QUERY_TYPE_WRITE,
				    exec_callback, NULL);
}

static void driver_cassandra_query(struct sql_db *db, const char *query,
				   sql_query_callback_t *callback, void *context)
{
	driver_cassandra_query_full(db, query, CASSANDRA_QUERY_TYPE_READ,
				    callback, context);
}

static void cassandra_query_s_callback(struct sql_result *result, void *context)
{
	struct cassandra_db *db = context;

	db->sync_result = result;
}

static void driver_cassandra_sync_init(struct cassandra_db *db)
{
	if (sql_connect(&db->api) < 0)
		return;
	db->orig_ioloop = current_ioloop;
	db->ioloop = io_loop_create();
	if (IS_CONNECTED(db))
		return;
	i_assert(db->api.state == SQL_DB_STATE_CONNECTING);

	db->io_pipe = io_loop_move_io(&db->io_pipe);
	/* wait for connecting to finish */
	io_loop_run(db->ioloop);
}

static void driver_cassandra_sync_deinit(struct cassandra_db *db)
{
	if (db->orig_ioloop == NULL)
		return;
	if (db->io_pipe != NULL) {
		io_loop_set_current(db->orig_ioloop);
		db->io_pipe = io_loop_move_io(&db->io_pipe);
		io_loop_set_current(db->ioloop);
	}
	io_loop_destroy(&db->ioloop);
}

static struct sql_result *
driver_cassandra_sync_query(struct cassandra_db *db, const char *query,
			    enum cassandra_query_type query_type)
{
	struct sql_result *result;

	i_assert(db->sync_result == NULL);

	switch (db->api.state) {
	case SQL_DB_STATE_CONNECTING:
	case SQL_DB_STATE_BUSY:
		i_unreached();
	case SQL_DB_STATE_DISCONNECTED:
		sql_not_connected_result.refcount++;
		return &sql_not_connected_result;
	case SQL_DB_STATE_IDLE:
		break;
	}

	driver_cassandra_query_full(&db->api, query, query_type,
				    cassandra_query_s_callback, db);
	if (db->sync_result == NULL) {
		db->io_pipe = io_loop_move_io(&db->io_pipe);
		io_loop_run(db->ioloop);
	}

	result = db->sync_result;
	if (result == &sql_not_connected_result) {
		/* we don't end up in cassandra's free function, so sync_result
		   won't be set to NULL if we don't do it here. */
		db->sync_result = NULL;
	} else if (result == NULL) {
		result = &sql_not_connected_result;
		result->refcount++;
	}
	return result;
}

static struct sql_result *
driver_cassandra_query_s(struct sql_db *_db, const char *query)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);
	struct sql_result *result;

	driver_cassandra_sync_init(db);
	result = driver_cassandra_sync_query(db, query,
					     CASSANDRA_QUERY_TYPE_READ);
	driver_cassandra_sync_deinit(db);
	return result;
}

static int
driver_cassandra_get_value(struct cassandra_result *result,
			   const CassValue *value, const char **str_r,
			   size_t *len_r)
{
	const unsigned char *output;
	void *output_dup;
	size_t output_size;
	CassError rc;
	const char *type;

	if (cass_value_is_null(value) != 0) {
		*str_r = NULL;
		*len_r = 0;
		return 0;
	}

	switch (cass_data_type_type(cass_value_data_type(value))) {
	case CASS_VALUE_TYPE_INT: {
		cass_int32_t num;

		rc = cass_value_get_int32(value, &num);
		if (rc == CASS_OK) {
			const char *str = t_strdup_printf("%d", num);
			output_size = strlen(str);
			output = (const void *)str;
		}
		type = "int32";
		break;
	}
	case CASS_VALUE_TYPE_DOUBLE: {
		cass_double_t num;

		rc = cass_value_get_double(value, &num);
		if (rc == CASS_OK) {
			const char *str = t_strdup_printf("%f", num);
			output_size = strlen(str);
			output = (const void *)str;
		}
		type = "double";
		break;
	}
	case CASS_VALUE_TYPE_TIMESTAMP:
	case CASS_VALUE_TYPE_BIGINT: {
		cass_int64_t num;

		rc = cass_value_get_int64(value, &num);
		if (rc == CASS_OK) {
			const char *str = t_strdup_printf("%lld", (long long)num);
			output_size = strlen(str);
			output = (const void *)str;
		}
		type = "int64";
		break;
	}
	case CASS_VALUE_TYPE_UUID: {
		CassUuid uuid;

		rc = cass_value_get_uuid(value, &uuid);
		if (rc == CASS_OK) {
			char *str = t_malloc_no0(CASS_UUID_STRING_LENGTH);
			cass_uuid_string(uuid, str);
			output_size = strlen(str);
			output = (const void *)str;
		}
		type = "uuid";
		break;
	}
	default:
		rc = cass_value_get_bytes(value, &output, &output_size);
		type = "bytes";
		break;
	}
	if (rc != CASS_OK) {
		i_free(result->error);
		result->error = i_strdup_printf("Couldn't get value as %s: %s",
						type, cass_error_desc(rc));
		return -1;
	}
	output_dup = p_malloc(result->row_pool, output_size + 1);
	if (output_size > 0)
		memcpy(output_dup, output, output_size);
	*str_r = output_dup;
	*len_r = output_size;
	return 0;
}

static int driver_cassandra_result_next_page(struct cassandra_result *result)
{
	struct cassandra_db *db = container_of(result->api.db, struct cassandra_db, api);

	if (db->set->page_size == 0) {
		/* no paging */
		return 0;
	}
	if (cass_result_has_more_pages(result->result) == cass_false)
		return 0;

	/* callers that don't support sql_query_more() will still get a useful
	   error message. */
	i_free(result->error);
	result->error = i_strdup(
		"Paged query has more results, but not supported by the caller");
	return SQL_RESULT_NEXT_MORE;
}

static int driver_cassandra_result_next_row(struct sql_result *_result)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);
	const CassRow *row;
	const CassValue *value;
	const char *str;
	size_t size;
	unsigned int i;
	int ret = 1;

	if (result->iterator == NULL)
		return -1;

	if (cass_iterator_next(result->iterator) == 0)
		return driver_cassandra_result_next_page(result);
	result->row_count++;
	result->total_row_count++;

	p_clear(result->row_pool);
	p_array_init(&result->fields, result->row_pool, 8);
	p_array_init(&result->field_sizes, result->row_pool, 8);

	row = cass_iterator_get_row(result->iterator);
	for (i = 0; (value = cass_row_get_column(row, i)) != NULL; i++) {
		if (driver_cassandra_get_value(result, value, &str, &size) < 0) {
			ret = -1;
			break;
		}
		array_push_back(&result->fields, &str);
		array_push_back(&result->field_sizes, &size);
	}
	return ret;
}

static void
driver_cassandra_result_more(struct sql_result **_result, bool async,
			     sql_query_callback_t *callback, void *context)
{
	struct cassandra_db *db = container_of((*_result)->db, struct cassandra_db, api);
	struct cassandra_result *new_result;
	struct cassandra_result *old_result =
		container_of(*_result, struct cassandra_result, api);

	i_assert(old_result->statement != NULL);

	/* Initialize the next page as a new sql_result */
	new_result = driver_cassandra_result_init(db, old_result->log_query,
						 CASSANDRA_QUERY_TYPE_READ_MORE,
						 old_result->type,
						 callback, context);

	/* Preserve the statement and update its paging state */
	new_result->statement = old_result->statement;
	old_result->statement = NULL;
	cass_statement_set_paging_state(new_result->statement,
					old_result->result);
	old_result->paging_continues = TRUE;
	/* The caller did support paging. Clear out the "...not supported by
	   the caller" error text, so it won't be in the debug log output. */
	i_free_and_null(old_result->error);

	new_result->timestamp = old_result->timestamp;
	new_result->consistency = old_result->consistency;
	new_result->page_num = old_result->page_num + 1;
	new_result->page0_start_time = old_result->page0_start_time;
	new_result->total_row_count = old_result->total_row_count;

	sql_result_unref(*_result);
	*_result = NULL;

	if (async)
		(void)cassandra_result_connect_and_send_query(new_result);
	else if (db->closing) {
		/* Don't start a nested connect loop on a closing db - state
		   is already DISCONNECTED, so the IDLE assert just below
		   would fire. result_finish() invokes the same callback
		   this function was given, satisfying sql_result_more_s()'s
		   "the callback must have been called" requirement. */
		new_result->error = i_strdup("Disconnecting");
		result_finish(new_result);
		return;
	} else {
		i_assert(db->api.state == SQL_DB_STATE_IDLE);
		driver_cassandra_sync_init(db);
		(void)cassandra_result_connect_and_send_query(new_result);
		if (new_result->result == NULL) {
			db->io_pipe = io_loop_move_io(&db->io_pipe);
			io_loop_run(db->ioloop);
		}
		driver_cassandra_sync_deinit(db);

		callback(&new_result->api, context);
	}
}

static unsigned int
driver_cassandra_result_get_fields_count(struct sql_result *_result)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);

	/* result->fields is only p_array_init()'d once a row has been
	   fetched - a result whose query never got that far (e.g. it
	   failed before sending) has no fields yet. */
	if (!array_is_created(&result->fields))
		return 0;
	return array_count(&result->fields);
}

static const char *
driver_cassandra_result_get_field_name(struct sql_result *_result,
				       unsigned int idx)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);
	const char *name;
	size_t name_len;
	int rc = cass_result_column_name(result->result, idx, &name, &name_len);
	if (rc != CASS_OK) {
		i_panic("cass_result_column_name() unexpectedly failed: %s",
			cass_error_desc(rc));
	}
	return name;
}

static int
driver_cassandra_result_find_field(struct sql_result *_result,
				   const char *field_name)
{
	for (unsigned int i = 0;
	     i < driver_cassandra_result_get_fields_count(_result); i++) {
		const char *idx_name =
			driver_cassandra_result_get_field_name(_result, i);
		if (strcmp(idx_name, field_name) == 0)
			return i;
	}
	return -1;
}

static const char *
driver_cassandra_result_get_field_value(struct sql_result *_result,
					unsigned int idx)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);

	if (!array_is_created(&result->fields))
		return NULL;
	return array_idx_elem(&result->fields, idx);
}

static const unsigned char *
driver_cassandra_result_get_field_value_binary(struct sql_result *_result ATTR_UNUSED,
					       unsigned int idx ATTR_UNUSED,
					       size_t *size_r ATTR_UNUSED)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);
	const char *str;
	const size_t *sizep;

	if (!array_is_created(&result->fields)) {
		*size_r = 0;
		return NULL;
	}
	str = array_idx_elem(&result->fields, idx);
	sizep = array_idx(&result->field_sizes, idx);
	*size_r = *sizep;
	return (const void *)str;
}

static const char *
driver_cassandra_result_find_field_value(struct sql_result *result ATTR_UNUSED,
					 const char *field_name ATTR_UNUSED)
{
	i_unreached();
}

static const char *const *
driver_cassandra_result_get_values(struct sql_result *_result)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);

	if (!array_is_created(&result->fields))
		return NULL;
	return array_front(&result->fields);
}

static const char *driver_cassandra_result_get_error(struct sql_result *_result)
{
	struct cassandra_result *result =
		container_of(_result, struct cassandra_result, api);

	if (result->error != NULL)
		return result->error;
	return "FIXME";
}

static struct sql_transaction_context *
driver_cassandra_transaction_begin(struct sql_db *db)
{
	struct cassandra_transaction_context *ctx;

	ctx = i_new(struct cassandra_transaction_context, 1);
	ctx->ctx.db = db;
	ctx->ctx.event = event_create(db->event);
	ctx->refcount = 1;
	i_array_init(&ctx->statements, 8);
	return &ctx->ctx;
}

static void
cassandra_prepared_statement_remove_pending(struct cassandra_sql_statement *stmt)
{
	struct cassandra_sql_prepared_statement *prep = stmt->prep;
	unsigned int idx;

	if (prep == NULL)
		return;

	if (array_lsearch_ptr_idx(&prep->pending_statements, stmt, &idx))
		array_delete(&prep->pending_statements, idx, 1);
}

static void cassandra_sql_statement_free(struct cassandra_sql_statement *stmt)
{
	cassandra_prepared_statement_remove_pending(stmt);
	if (stmt->cass_stmt != NULL)
		cass_statement_free(stmt->cass_stmt);
	pool_unref(&stmt->stmt.pool);
}

static void
driver_cassandra_transaction_unref(struct cassandra_transaction_context **_ctx)
{
	struct cassandra_transaction_context *ctx = *_ctx;
	struct cassandra_sql_statement *stmt;

	*_ctx = NULL;
	i_assert(ctx->refcount > 0);
	if (--ctx->refcount > 0)
		return;

	array_foreach_elem(&ctx->statements, stmt) {
		if (stmt->prepare_pending) {
			/* still owned by its pending prepare - it will free
			   itself in prepare_finish_statement() once that
			   resolves. This transaction is gone, so make sure
			   it doesn't try to report back to it. */
			stmt->pending_transaction = NULL;
			continue;
		}
		cassandra_sql_statement_free(stmt);
	}
	array_free(&ctx->statements);
	event_unref(&ctx->ctx.event);
	i_free(ctx->error);
	i_free(ctx);
}

static void
transaction_set_failed(struct cassandra_transaction_context *ctx,
		       const char *error)
{
	if (ctx->failed) {
		i_assert(ctx->error != NULL);
	} else {
		i_assert(ctx->error == NULL);
		ctx->failed = TRUE;
		ctx->error = i_strdup(error);
	}
}

static void
transaction_commit_callback(struct sql_result *result, void *context)
{
	struct cassandra_transaction_context *ctx = context;
	struct sql_commit_result commit_result;

	i_zero(&commit_result);
	if (sql_result_next_row(result) < 0) {
		commit_result.error = sql_result_get_error(result);
		commit_result.error_type = sql_result_get_error_type(result);
		e_debug(sql_transaction_finished_event(&ctx->ctx)->
			add_str("error", commit_result.error)->event(),
			"Transaction failed");
	} else {
		e_debug(sql_transaction_finished_event(&ctx->ctx)->event(),
			"Transaction committed");
	}
	ctx->callback(&commit_result, ctx->context);
	driver_cassandra_transaction_unref(&ctx);
}

static void
cassandra_statement_send_query(struct cassandra_sql_statement *stmt)
{
	stmt->result->statement = stmt->cass_stmt;
	stmt->cass_stmt = NULL;
	stmt->result->timestamp = stmt->timestamp;
	(void)cassandra_result_connect_and_send_query(stmt->result);
}

static void cassandra_transaction_finish(struct cassandra_transaction_context *ctx,
					 const char *error)
{
	struct cassandra_db *db =
		container_of(ctx->ctx.db, struct cassandra_db, api);

	if (error != NULL) {
		struct sql_commit_result result = {
			.error = error,
		};
		e_error(sql_transaction_finished_event(&ctx->ctx)->
			add_str("error", error)->event(),
			"Transaction failed: %s", error);
		ctx->callback(&result, ctx->context);
		driver_cassandra_transaction_unref(&ctx);
		return;
	}

	struct cassandra_sql_statement *stmt;
	bool have_nonprepared = FALSE;
	bool waiting_for_prepare = FALSE;
	const char *log_query = NULL;
	array_foreach_elem(&ctx->statements, stmt) {
		if (stmt->bind_failed) {
			const char *error = t_strdup_printf(
				"Statement '%s': Failed to bind arguments",
				sql_statement_get_log_query(&stmt->stmt));
			cassandra_transaction_finish(ctx, error);
			return;
		}
		if (stmt->prep != NULL && stmt->cass_stmt == NULL) {
			/* Wait for prepare to finish in
			   prepare_finish_statement(), which will resume this
			   sweep. The rest of the statements are still checked,
			   so one that can't be sent fails the transaction
			   without waiting for the prepare. */
			i_assert(stmt->prepare_pending);
			i_assert(stmt->pending_transaction == ctx);
			waiting_for_prepare = TRUE;
			continue;
		}
		stmt->pending_transaction = NULL;

		if (stmt->prep == NULL)
			have_nonprepared = TRUE;
		if (stmt->cass_stmt == NULL) {
			const char *query, *error;
			if (sql_statement_get_query(&stmt->stmt,
						    &query, &error) < 0) {
				cassandra_transaction_finish(ctx, error);
				return;
			}
			stmt->cass_stmt = cass_statement_new(query, 0);
			if (stmt->timestamp != 0) {
				cass_statement_set_timestamp(stmt->cass_stmt,
							     stmt->timestamp);
			}
		}
		if (log_query == NULL)
			log_query = sql_statement_get_log_query(&stmt->stmt);
		else
			log_query = "<batch query>";
	}
	if (waiting_for_prepare)
		return;

	enum cassandra_result_type result_type;
	if (array_count(&ctx->statements) > 1)
		result_type = CASSANDRA_RESULT_TYPE_BATCH;
	else if (have_nonprepared)
		result_type = CASSANDRA_RESULT_TYPE_QUERY;
	else
		result_type = CASSANDRA_RESULT_TYPE_PREPARED;

	struct cassandra_result *cass_result =
		driver_cassandra_result_init(db, log_query,
			ctx->query_type, result_type,
			transaction_commit_callback, ctx);
	switch (result_type) {
	case CASSANDRA_RESULT_TYPE_BATCH: {
		struct cassandra_sql_statement *stmt;
		cass_result->batch_unlogged = ctx->ctx.non_atomic ||
			!db->set->logged_batches;
		cass_result->batch = cass_batch_new(cass_result->batch_unlogged ?
						    CASS_BATCH_TYPE_UNLOGGED :
						    CASS_BATCH_TYPE_LOGGED);
		array_foreach_elem(&ctx->statements, stmt) {
			i_assert(stmt->cass_stmt != NULL);
			cass_batch_add_statement(cass_result->batch,
						 stmt->cass_stmt);
			cass_statement_free(stmt->cass_stmt);
			stmt->cass_stmt = NULL;
		}
		(void)cassandra_result_connect_and_send_query(cass_result);
		break;
	}
	case CASSANDRA_RESULT_TYPE_QUERY:
	case CASSANDRA_RESULT_TYPE_PREPARED: {
		struct cassandra_sql_statement *stmt =
			array_idx_elem(&ctx->statements, 0);
		stmt->result = cass_result;
		cassandra_statement_send_query(stmt);
		break;
	}
	case CASSANDRA_RESULT_TYPE_COUNT:
		i_unreached();
	}
}

static void
driver_cassandra_transaction_commit(struct sql_transaction_context *_ctx,
				    sql_commit_callback_t *callback, void *context)
{
	struct cassandra_transaction_context *ctx =
		container_of(_ctx, struct cassandra_transaction_context, ctx);
	struct sql_commit_result result;

	i_zero(&result);
	ctx->callback = callback;
	ctx->context = context;

	if (ctx->failed || array_count(&ctx->statements) == 0) {
		if (ctx->failed)
			result.error = ctx->error;

		e_debug(sql_transaction_finished_event(_ctx)->
			add_str("error", "Rolled back")->event(),
			"Transaction rolled back");
		callback(&result, context);
		driver_cassandra_transaction_unref(&ctx);
		return;
	}

	cassandra_transaction_finish(ctx, NULL);
}

static void
driver_cassandra_try_commit_s(struct cassandra_transaction_context *ctx)
{
	struct sql_transaction_context *_ctx = &ctx->ctx;
	struct cassandra_db *db = container_of(_ctx->db, struct cassandra_db, api);
	struct sql_result *result = NULL;

	/* simplify the code for now: these aren't currently needed */
	if (array_count(&ctx->statements) != 1)
		i_panic("cassandra: sql_transaction_commit_s() not supported for multiple statements");
	struct cassandra_sql_statement *stmt =
		array_idx_elem(&ctx->statements, 0);
	if (stmt->prep != NULL) {
		/* nothing should be using this - don't bother implementing */
		i_panic("cassandra: sql_transaction_commit_s() not supported for prepared statements");
	}

	const char *query, *error;
	if (sql_statement_get_query(&stmt->stmt, &query, &error) < 0) {
		transaction_set_failed(ctx, error);
		return;
	}

	/* just a single query, send it */
	driver_cassandra_sync_init(db);
	result = driver_cassandra_sync_query(db, query, ctx->query_type);
	driver_cassandra_sync_deinit(db);

	if (sql_result_next_row(result) < 0)
		transaction_set_failed(ctx, sql_result_get_error(result));
	sql_result_unref(result);
}

static int
driver_cassandra_transaction_commit_s(struct sql_transaction_context *_ctx,
				      const char **error_r)
{
	struct cassandra_transaction_context *ctx =
		container_of(_ctx, struct cassandra_transaction_context, ctx);

	if (array_count(&ctx->statements) > 0 && !ctx->failed)
		driver_cassandra_try_commit_s(ctx);
	*error_r = t_strdup(ctx->error);

	i_assert(ctx->refcount == 1);
	i_assert((*error_r != NULL) == ctx->failed);
	driver_cassandra_transaction_unref(&ctx);
	return *error_r == NULL ? 0 : -1;
}

static void
driver_cassandra_transaction_rollback(struct sql_transaction_context *_ctx)
{
	struct cassandra_transaction_context *ctx =
		container_of(_ctx, struct cassandra_transaction_context, ctx);

	i_assert(ctx->refcount == 1);
	driver_cassandra_transaction_unref(&ctx);
}

static bool
driver_cassandra_update_query_type(struct cassandra_transaction_context *ctx,
				   const char *query)
{
	enum cassandra_query_type query_type;

	if (str_begins_icase_with(query, "DELETE "))
		query_type = CASSANDRA_QUERY_TYPE_DELETE;
	else
		query_type = CASSANDRA_QUERY_TYPE_WRITE;
	if (ctx->query_type_set && ctx->query_type != query_type) {
		transaction_set_failed(ctx, t_strdup_printf(
			"Mixed types of queries in transaction not supported "
			"(%d -> %d)", ctx->query_type, query_type));
		return FALSE;
	}
	ctx->query_type = query_type;
	ctx->query_type_set = TRUE;
	return TRUE;
}

static void
driver_cassandra_update(struct sql_transaction_context *_ctx, const char *query,
			unsigned int *affected_rows)
{
	struct cassandra_transaction_context *ctx =
		container_of(_ctx, struct cassandra_transaction_context, ctx);

	i_assert(affected_rows == NULL);

	if (!driver_cassandra_update_query_type(ctx, query))
		return;

	struct sql_statement *_stmt = sql_statement_init(_ctx->db, query);
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);
	array_push_back(&ctx->statements, &stmt);
}

static const char *
driver_cassandra_escape_blob(struct sql_db *_db ATTR_UNUSED,
			     const unsigned char *data, size_t size)
{
	string_t *str = t_str_new(128);

	str_append(str, "0x");
	binary_to_hex_append(str, data, size);
	return str_c(str);
}

static CassError
driver_cassandra_bind_int(struct cassandra_sql_statement *stmt,
			  unsigned int column_idx, int64_t value)
{
	const CassDataType *data_type;
	CassValueType value_type;

	i_assert(stmt->prep != NULL);

	/* statements require exactly correct value type */
	data_type = cass_prepared_parameter_data_type(stmt->prep->prepared,
						      column_idx);
	value_type = cass_data_type_type(data_type);

	switch (value_type) {
	case CASS_VALUE_TYPE_INT:
		if (value < INT32_MIN || value > INT32_MAX)
			return CASS_ERROR_LIB_INVALID_VALUE_TYPE;
		return cass_statement_bind_int32(stmt->cass_stmt, column_idx,
						 value);
	case CASS_VALUE_TYPE_TIMESTAMP:
	case CASS_VALUE_TYPE_BIGINT:
		return cass_statement_bind_int64(stmt->cass_stmt, column_idx,
						 value);
	case CASS_VALUE_TYPE_SMALL_INT:
		if (value < INT16_MIN || value > INT16_MAX)
			return CASS_ERROR_LIB_INVALID_VALUE_TYPE;
		return cass_statement_bind_int16(stmt->cass_stmt, column_idx,
						 value);
	case CASS_VALUE_TYPE_TINY_INT:
		if (value < INT8_MIN || value > INT8_MAX)
			return CASS_ERROR_LIB_INVALID_VALUE_TYPE;
		return cass_statement_bind_int8(stmt->cass_stmt, column_idx,
						value);
	default:
		return CASS_ERROR_LIB_INVALID_VALUE_TYPE;
	}
}

static bool prepare_finish_arg(struct cassandra_sql_statement *stmt,
			       const struct cassandra_sql_arg *arg)
{
	CassError rc;

	switch (arg->type) {
	case CASSANDRA_SQL_ARG_TYPE_STR:
		rc = cass_statement_bind_string(stmt->cass_stmt, arg->column_idx,
						arg->value_str);
		break;
	case CASSANDRA_SQL_ARG_TYPE_BINARY:
		rc = cass_statement_bind_bytes(stmt->cass_stmt, arg->column_idx,
					       arg->value_binary,
					       arg->value_binary_size);
		break;
	case CASSANDRA_SQL_ARG_TYPE_INT64:
		rc = driver_cassandra_bind_int(stmt, arg->column_idx,
					       arg->value_int64);
		break;
	case CASSANDRA_SQL_ARG_TYPE_DOUBLE:
		rc = cass_statement_bind_double(stmt->cass_stmt,
						arg->column_idx,
						arg->value_double);
		break;
	case CASSANDRA_SQL_ARG_TYPE_UUID:
		rc = cass_statement_bind_uuid(stmt->cass_stmt,
					      arg->column_idx,
					      arg->value_uuid);
		break;
	default:
		i_unreached();
	}
	if (rc != CASS_OK) {
		e_error(stmt->stmt.db->event,
			"Statement '%s': Failed to bind column %u: %s",
			stmt->stmt.query_template, arg->column_idx,
			cass_error_desc(rc));
		return FALSE;
	}
	return TRUE;
}

/* The prepare of a statement in a transaction has finished. */
static void
prepare_finish_transaction(struct cassandra_transaction_context *ctx,
			   const char *error)
{
	if (ctx->callback == NULL) {
		/* The transaction hasn't been committed yet. The statement
		   stays in it, and the commit sends it or fails with the
		   error. */
		if (error != NULL)
			transaction_set_failed(ctx, error);
		return;
	}
	/* the commit is waiting for the prepare */
	cassandra_transaction_finish(ctx, error);
}

static void prepare_finish_statement(struct cassandra_sql_statement *stmt)
{
	const struct cassandra_sql_arg *arg;

	/* this statement is no longer waiting on the prepare - from here on
	   it's either sent, handed back to its transaction/result, or freed
	   directly below. */
	stmt->prepare_pending = FALSE;

	if (stmt->prep->prepared == NULL) {
		i_assert(stmt->prep->error != NULL);

		if (stmt->pending_transaction != NULL) {
			const char *error = t_strdup_printf(
				"Failed to prepare statement '%s': %s",
				sql_statement_get_log_query(&stmt->stmt),
				stmt->prep->error);
			prepare_finish_transaction(stmt->pending_transaction,
						   error);
		} else if (stmt->result != NULL) {
			stmt->result->error = i_strdup(stmt->prep->error);
			result_finish(stmt->result);
			cassandra_sql_statement_free(stmt);
		} else {
			/* not part of a live transaction and not a direct
			   query result - see the matching branch below for
			   why that means it's safe to free here. */
			cassandra_sql_statement_free(stmt);
		}
		return;
	}
	stmt->cass_stmt = cass_prepared_bind(stmt->prep->prepared);

	if (stmt->timestamp != 0)
		cass_statement_set_timestamp(stmt->cass_stmt, stmt->timestamp);

	bool bind_failed = FALSE;
	if (array_is_created(&stmt->pending_args)) {
		array_foreach(&stmt->pending_args, arg) {
			if (!prepare_finish_arg(stmt, arg))
				bind_failed = TRUE;
		}
	}
	if (bind_failed) {
		const char *error = t_strdup_printf(
			"Statement '%s': Failed to bind arguments",
			sql_statement_get_log_query(&stmt->stmt));
		if (stmt->pending_transaction != NULL) {
			prepare_finish_transaction(stmt->pending_transaction,
						   error);
		} else if (stmt->result != NULL) {
			stmt->result->error = i_strdup(error);
			result_finish(stmt->result);
			cassandra_sql_statement_free(stmt);
		} else {
			cassandra_sql_statement_free(stmt);
		}
		return;
	}
	if (stmt->pending_transaction != NULL)
		prepare_finish_transaction(stmt->pending_transaction, NULL);
	else if (stmt->result != NULL) {
		cassandra_statement_send_query(stmt);
		cassandra_sql_statement_free(stmt);
	} else {
		/* its transaction already finished without it (the
		   transaction failed on an earlier statement while this one
		   was still pending its own prepare) - nothing else is
		   waiting on it. pending_transaction is set when the
		   statement is added to a transaction, so a statement
		   belonging to a still-live transaction always has it set
		   here; NULL means the transaction is gone. */
		cassandra_sql_statement_free(stmt);
	}
}

static void
prepare_finish_pending_statements(struct cassandra_sql_prepared_statement *prep_stmt)
{
	struct cassandra_sql_statement *stmt;
	ARRAY_TYPE(cassandra_sql_statement) copy;

	/* clear pending_statements first before iterating, so any
	   cassandra_sql_statement_free() calls won't break the iteration */
	t_array_init(&copy, array_count(&prep_stmt->pending_statements));
	array_append_array(&copy, &prep_stmt->pending_statements);
	array_clear(&prep_stmt->pending_statements);

	array_foreach_elem(&copy, stmt) T_BEGIN {
		prepare_finish_statement(stmt);
	} T_END;
}

static void prepare_callback(CassFuture *future, void *context)
{
	struct cassandra_sql_prepared_statement *prep_stmt = context;
	CassError error = cass_future_error_code(future);

	if (error != CASS_OK) {
		const char *errmsg;
		size_t errsize;

		cass_future_error_message(future, &errmsg, &errsize);
		i_free(prep_stmt->error);
		prep_stmt->error = i_strndup(errmsg, errsize);
	} else {
		prep_stmt->prepared = cass_future_get_prepared(future);
	}

	prepare_finish_pending_statements(prep_stmt);
}

static void prepare_start(struct cassandra_sql_prepared_statement *prep_stmt)
{
	struct cassandra_db *db = container_of(prep_stmt->prep_stmt.db, struct cassandra_db, api);
	CassFuture *future;

	if (db->closing) {
		/* Don't call sql_connect() on a closing db - queue this on
		   pending_prepares (if not already there) and let the loop
		   in driver_cassandra_close() set the error and finish it
		   once this returns. */
		if (!prep_stmt->pending) {
			prep_stmt->pending = TRUE;
			array_push_back(&db->pending_prepares, &prep_stmt);
		}
		return;
	}

	if (!SQL_DB_IS_READY(&db->api)) {
		if (!prep_stmt->pending) {
			prep_stmt->pending = TRUE;
			array_push_back(&db->pending_prepares, &prep_stmt);

			if (sql_connect(&db->api) < 0)
				i_unreached();
		}
		return;
	}

	/* clear the current error in case we're retrying */
	i_free_and_null(prep_stmt->error);

	future = cass_session_prepare(db->session,
				      prep_stmt->prep_stmt.query_template);
	driver_cassandra_set_callback(future, db, prepare_callback, prep_stmt);
}

static void driver_cassandra_prepare_pending(struct cassandra_db *db)
{
	struct cassandra_sql_prepared_statement *prep_stmt;

	i_assert(SQL_DB_IS_READY(&db->api));

	array_foreach_elem(&db->pending_prepares, prep_stmt) {
		prep_stmt->pending = FALSE;
		prepare_start(prep_stmt);
	}
	array_clear(&db->pending_prepares);
}

static struct sql_prepared_statement *
driver_cassandra_prepared_statement_init(struct sql_db *db,
					 const char *query_template)
{
	struct cassandra_sql_prepared_statement *prep_stmt =
		i_new(struct cassandra_sql_prepared_statement, 1);
	prep_stmt->prep_stmt.db = db;
	prep_stmt->prep_stmt.refcount = 1;
	prep_stmt->prep_stmt.query_template = i_strdup(query_template);
	i_array_init(&prep_stmt->pending_statements, 4);
	prepare_start(prep_stmt);
	return &prep_stmt->prep_stmt;
}

static void
driver_cassandra_prepared_statement_deinit(struct sql_prepared_statement *_prep_stmt)
{
	struct cassandra_sql_prepared_statement *prep_stmt =
		container_of(_prep_stmt, struct cassandra_sql_prepared_statement, prep_stmt);

	i_assert(array_count(&prep_stmt->pending_statements) == 0);
	if (prep_stmt->prepared != NULL)
		cass_prepared_free(prep_stmt->prepared);
	array_free(&prep_stmt->pending_statements);
	i_free(prep_stmt->error);
	i_free(prep_stmt->prep_stmt.query_template);
	i_free(prep_stmt);
}

static struct sql_statement *
driver_cassandra_statement_init(struct sql_db *db ATTR_UNUSED,
				const char *query_template ATTR_UNUSED)
{
	pool_t pool = pool_alloconly_create("cassandra sql statement", 1024);
	struct cassandra_sql_statement *stmt =
		p_new(pool, struct cassandra_sql_statement, 1);
	stmt->stmt.pool = pool;
	return &stmt->stmt;
}

static struct sql_statement *
driver_cassandra_statement_init_prepared(struct sql_prepared_statement *_prep_stmt)
{
	struct cassandra_sql_prepared_statement *prep_stmt =
		container_of(_prep_stmt, struct cassandra_sql_prepared_statement, prep_stmt);
	pool_t pool = pool_alloconly_create("cassandra prepared sql statement", 1024);
	struct cassandra_sql_statement *stmt =
		p_new(pool, struct cassandra_sql_statement, 1);

	stmt->stmt.pool = pool;
	stmt->stmt.query_template =
		p_strdup(stmt->stmt.pool, prep_stmt->prep_stmt.query_template);
	stmt->prep = prep_stmt;

	if (prep_stmt->prepared != NULL) {
		/* statement is already prepared. we can use it immediately. */
		stmt->cass_stmt = cass_prepared_bind(prep_stmt->prepared);
	} else {
		if (prep_stmt->error != NULL)
			prepare_start(prep_stmt);
		/* need to wait until prepare is finished */
		stmt->prepare_pending = TRUE;
		array_push_back(&prep_stmt->pending_statements, &stmt);
	}
	return &stmt->stmt;
}

static void
driver_cassandra_statement_abort(struct sql_statement *_stmt)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);

	if (stmt->cass_stmt != NULL)
		cass_statement_free(stmt->cass_stmt);
}

static void
driver_cassandra_statement_set_timestamp(struct sql_statement *_stmt,
					 const struct timespec *ts)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);
	cass_int64_t ts_usecs =
		(cass_int64_t)ts->tv_sec * 1000000ULL +
		ts->tv_nsec / 1000;

	i_assert(stmt->result == NULL);

	if (stmt->cass_stmt != NULL)
		cass_statement_set_timestamp(stmt->cass_stmt, ts_usecs);
	stmt->timestamp = ts_usecs;
}

static struct cassandra_sql_arg *
driver_cassandra_add_pending_arg(struct cassandra_sql_statement *stmt,
				 unsigned int column_idx,
				 enum cassandra_sql_arg_type value_type)
{
	struct cassandra_sql_arg *arg;

	if (!array_is_created(&stmt->pending_args))
		p_array_init(&stmt->pending_args, stmt->stmt.pool, 8);
	arg = array_append_space(&stmt->pending_args);
	arg->type = value_type;
	arg->column_idx = column_idx;
	return arg;
}

static void
driver_cassandra_immediate_bind_failed(struct cassandra_sql_statement *stmt,
				       unsigned int column_idx, CassError rc)
{
	e_error(stmt->stmt.db->event,
		"Statement '%s': Failed to bind column %u: %s",
		stmt->stmt.query_template, column_idx, cass_error_desc(rc));
	stmt->bind_failed = TRUE;
}

static void
driver_cassandra_statement_bind_str(struct sql_statement *_stmt,
				    unsigned int column_idx,
				    const char *value)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);
	if (stmt->cass_stmt != NULL) {
		CassError rc = cass_statement_bind_string(stmt->cass_stmt,
							  column_idx, value);
		if (rc != CASS_OK)
			driver_cassandra_immediate_bind_failed(stmt, column_idx, rc);
	} else if (stmt->prep != NULL) {
		struct cassandra_sql_arg *arg =
			driver_cassandra_add_pending_arg(stmt, column_idx,
				CASSANDRA_SQL_ARG_TYPE_STR);
		arg->value_str = p_strdup(_stmt->pool, value);
	}
}

static void
driver_cassandra_statement_bind_binary(struct sql_statement *_stmt,
				       unsigned int column_idx,
				       const void *value, size_t value_size)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);

	if (stmt->cass_stmt != NULL) {
		CassError rc = cass_statement_bind_bytes(stmt->cass_stmt, column_idx,
							 value, value_size);
		if (rc != CASS_OK)
			driver_cassandra_immediate_bind_failed(stmt, column_idx, rc);
	} else if (stmt->prep != NULL) {
		struct cassandra_sql_arg *arg =
			driver_cassandra_add_pending_arg(stmt, column_idx,
				CASSANDRA_SQL_ARG_TYPE_BINARY);
		arg->value_binary = value_size == 0 ? &uchar_nul :
			p_memdup(_stmt->pool, value, value_size);
		arg->value_binary_size = value_size;
	}
}

static void
driver_cassandra_statement_bind_int64(struct sql_statement *_stmt,
				      unsigned int column_idx, int64_t value)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);

	if (stmt->cass_stmt != NULL) {
		CassError rc = driver_cassandra_bind_int(stmt, column_idx, value);
		if (rc != CASS_OK)
			driver_cassandra_immediate_bind_failed(stmt, column_idx, rc);
	} else if (stmt->prep != NULL) {
		struct cassandra_sql_arg *arg =
			driver_cassandra_add_pending_arg(stmt, column_idx,
				CASSANDRA_SQL_ARG_TYPE_INT64);
		arg->value_int64 = value;
	}
}

static void
driver_cassandra_statement_bind_double(struct sql_statement *_stmt,
				       unsigned int column_idx, double value)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);

	if (stmt->cass_stmt != NULL) {
		CassError rc = cass_statement_bind_double(stmt->cass_stmt,
							  column_idx, value);
		if (rc != CASS_OK)
			driver_cassandra_immediate_bind_failed(stmt, column_idx, rc);
	} else if (stmt->prep != NULL) {
		struct cassandra_sql_arg *arg =
			driver_cassandra_add_pending_arg(stmt, column_idx,
				CASSANDRA_SQL_ARG_TYPE_DOUBLE);
		arg->value_double = value;
	}
}

static void
driver_cassandra_statement_bind_uuid(struct sql_statement *_stmt,
				     unsigned int column_idx, const guid_128_t uuid)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);
	CassUuid cuuid;
	CassError err =
		cass_uuid_from_string(guid_128_to_uuid_string(uuid, FORMAT_RECORD), &cuuid);
	i_assert(err == CASS_OK);
	if (stmt->cass_stmt != NULL) {
		CassError rc = cass_statement_bind_uuid(stmt->cass_stmt,
							column_idx, cuuid);
		if (rc != CASS_OK)
			driver_cassandra_immediate_bind_failed(stmt, column_idx, rc);
	} else if (stmt->prep != NULL) {
		struct cassandra_sql_arg *arg =
			driver_cassandra_add_pending_arg(stmt, column_idx,
				CASSANDRA_SQL_ARG_TYPE_UUID);
		memcpy(&arg->value_uuid, &cuuid, sizeof(CassUuid));
	}
}


static void
driver_cassandra_statement_query(struct sql_statement *_stmt,
				 sql_query_callback_t *callback, void *context)
{
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);
	struct cassandra_db *db = container_of(_stmt->db, struct cassandra_db, api);
	enum cassandra_result_type result_type =
		stmt->cass_stmt != NULL || stmt->prep != NULL ?
		CASSANDRA_RESULT_TYPE_PREPARED : CASSANDRA_RESULT_TYPE_QUERY;

	stmt->result = driver_cassandra_result_init(db,
				sql_statement_get_log_query(_stmt),
				CASSANDRA_QUERY_TYPE_READ,
				result_type, callback, context);
	if (stmt->bind_failed) {
		stmt->result->error = i_strdup(t_strdup_printf(
			"Statement '%s': Failed to bind arguments",
			sql_statement_get_log_query(_stmt)));
		result_finish(stmt->result);
		cassandra_sql_statement_free(stmt);
		return;
	}
	if (stmt->cass_stmt != NULL) {
		stmt->result->statement = stmt->cass_stmt;
		stmt->cass_stmt = NULL;
		stmt->result->timestamp = stmt->timestamp;
	} else if (stmt->prep != NULL) {
		/* wait for prepare to finish */
		return;
	} else {
		/* Not a prepared statement. Generate a statement from
		   the query string. */
		const char *query, *error;
		if (sql_statement_get_query(_stmt, &query, &error) < 0) {
			stmt->result->error = i_strdup(error);
			result_finish(stmt->result);
			cassandra_sql_statement_free(stmt);
			return;
		}
		stmt->result->statement = cass_statement_new(query, 0);
		stmt->result->timestamp = stmt->timestamp;
		if (stmt->timestamp != 0) {
			cass_statement_set_timestamp(stmt->result->statement,
						     stmt->timestamp);
		}
	}
	(void)cassandra_result_connect_and_send_query(stmt->result);
	cassandra_sql_statement_free(stmt);
}

static struct sql_result *
driver_cassandra_statement_query_s(struct sql_statement *_stmt ATTR_UNUSED)
{
	i_panic("cassandra: sql_statement_query_s() not supported");
}

static void
driver_cassandra_update_stmt(struct sql_transaction_context *_ctx,
			     struct sql_statement *_stmt,
			     unsigned int *affected_rows)
{
	struct cassandra_transaction_context *ctx =
		container_of(_ctx, struct cassandra_transaction_context, ctx);
	struct cassandra_sql_statement *stmt =
		container_of(_stmt, struct cassandra_sql_statement, stmt);

	i_assert(affected_rows == NULL);

	const char *query, *error;
	if (sql_statement_get_query(_stmt, &query, &error) < 0) {
		transaction_set_failed(ctx, error);
		cassandra_sql_statement_free(stmt);
		return;
	}
	if (!driver_cassandra_update_query_type(ctx, query)) {
		cassandra_sql_statement_free(stmt);
		return;
	}

	/* prepare_finish_statement() needs this, if the statement is still
	   waiting for its prepare */
	stmt->pending_transaction = ctx;
	array_push_back(&ctx->statements, &stmt);
}

static bool driver_cassandra_have_work(struct cassandra_db *db)
{
	return array_not_empty(&db->pending_prepares) ||
		array_not_empty(&db->callbacks) ||
		array_not_empty(&db->results);
}

static void driver_cassandra_wait(struct sql_db *_db)
{
	struct cassandra_db *db = container_of(_db, struct cassandra_db, api);

	if (!driver_cassandra_have_work(db))
		return;

	struct ioloop *prev_ioloop = current_ioloop;
	db->ioloop = io_loop_create();
	db->io_pipe = io_loop_move_io(&db->io_pipe);
	while (driver_cassandra_have_work(db))
		io_loop_run(db->ioloop);

	io_loop_set_current(prev_ioloop);
	db->io_pipe = io_loop_move_io(&db->io_pipe);
	io_loop_set_current(db->ioloop);
	io_loop_destroy(&db->ioloop);
}

const struct sql_db driver_cassandra_db = {
	.name = "cassandra",
	.flags = SQL_DB_FLAG_PREP_STATEMENTS,

	.v = {
		.init = driver_cassandra_init_v,
		.deinit = driver_cassandra_deinit_v,
		.connect = driver_cassandra_connect,
		.disconnect = driver_cassandra_disconnect,
		.escape_string = driver_cassandra_escape_string,
		.exec = driver_cassandra_exec,
		.query = driver_cassandra_query,
		.query_s = driver_cassandra_query_s,
		.wait = driver_cassandra_wait,

		.transaction_begin = driver_cassandra_transaction_begin,
		.transaction_commit = driver_cassandra_transaction_commit,
		.transaction_commit_s = driver_cassandra_transaction_commit_s,
		.transaction_rollback = driver_cassandra_transaction_rollback,

		.update = driver_cassandra_update,

		.escape_blob = driver_cassandra_escape_blob,

		.prepared_statement_init = driver_cassandra_prepared_statement_init,
		.prepared_statement_deinit = driver_cassandra_prepared_statement_deinit,
		.statement_init = driver_cassandra_statement_init,
		.statement_init_prepared = driver_cassandra_statement_init_prepared,
		.statement_abort = driver_cassandra_statement_abort,
		.statement_set_timestamp = driver_cassandra_statement_set_timestamp,
		.statement_bind_str = driver_cassandra_statement_bind_str,
		.statement_bind_binary = driver_cassandra_statement_bind_binary,
		.statement_bind_int64 = driver_cassandra_statement_bind_int64,
		.statement_bind_double = driver_cassandra_statement_bind_double,
		.statement_bind_uuid = driver_cassandra_statement_bind_uuid,
		.statement_query = driver_cassandra_statement_query,
		.statement_query_s = driver_cassandra_statement_query_s,
		.update_stmt = driver_cassandra_update_stmt,
		.table_prefix = driver_cassandra_table_prefix,
	}
};

const struct sql_result driver_cassandra_result = {
	.v = {
		.free = driver_cassandra_result_free,
		.next_row = driver_cassandra_result_next_row,
		.get_fields_count = driver_cassandra_result_get_fields_count,
		.get_field_name = driver_cassandra_result_get_field_name,
		.find_field = driver_cassandra_result_find_field,
		.get_field_value = driver_cassandra_result_get_field_value,
		.get_field_value_binary = driver_cassandra_result_get_field_value_binary,
		.find_field_value = driver_cassandra_result_find_field_value,
		.get_values = driver_cassandra_result_get_values,
		.get_error = driver_cassandra_result_get_error,
		.more = driver_cassandra_result_more,
	}
};

const char *driver_cassandra_version = DOVECOT_ABI_VERSION;

void driver_cassandra_init(void)
{
	/* Suppress libcrypto's own atexit handler.  libcassandra initializes
	   libcrypto lazily on first SSL use; if that init happens before
	   anyone else passes OPENSSL_INIT_NO_ATEXIT, libcrypto registers
	   atexit(OPENSSL_cleanup).  That handler runs after main() returns,
	   which is after Dovecot has dlclose()d libdriver_cassandra.so and
	   its libcassandra dependency.  OPENSSL_cleanup() then walks
	   per-thread OpenSSL state holding method pointers into unmapped
	   libcassandra/libuv code, crashing the process at exit. */
	OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, NULL);

	i_array_init(&cassandra_db_cache, 4);
	sql_driver_register(&driver_cassandra_db);
}

void driver_cassandra_deinit(void)
{
	struct cassandra_db *db;

	if (!array_is_created(&cassandra_db_cache))
		return;

	array_foreach_elem(&cassandra_db_cache, db) {
		struct sql_db *_db = &db->api;
		sql_unref(&_db);
	}
	array_free(&cassandra_db_cache);
	sql_driver_unregister(&driver_cassandra_db);
}

#endif
