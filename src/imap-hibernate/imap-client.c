/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "ioloop.h"
#include "fdpass.h"
#include "fd-util.h"
#include "hostpid.h"
#include "connection.h"
#include "iostream.h"
#include "istream.h"
#include "ostream.h"
#include "ostream-multiplex.h"
#include "llist.h"
#include "priorityq.h"
#include "base64.h"
#include "str.h"
#include "strescape.h"
#include "str-table.h"
#include "time-util.h"
#include "var-expand.h"
#include "master-service.h"
#include "master-service-settings.h"
#include "imap-keepalive.h"
#include "imap-master-connection.h"
#include "imap-reply.h"
#include "imap-client-input.h"
#include "imap-client.h"

#include <unistd.h>

#define IMAP_MASTER_SOCKET_NAME "imap-master"

/* Enough for a few pipelined commands handled by imap-hibernate, e.g.
   "DONE\r\n<tag> NOOP\r\n<tag> IDLE\r\n", or a single line with a long tag.
   Other input is passed to the new imap process, and the rest stays in the
   socket. */
#define IMAP_MAX_INBUF 256
#define IMAP_MAX_OUTBUF 1024

/* If client has sent input and we can't recreate imap process in this
   many seconds, disconnect the client. */
#define IMAP_CLIENT_MOVE_BACK_WITH_INPUT_TIMEOUT_SECS 10
/* If there's a change notification and we can't recreate imap process in this
   many seconds, disconnect the client. */
#define IMAP_CLIENT_MOVE_BACK_WITHOUT_INPUT_TIMEOUT_SECS (60*5)

/* How often to try to unhibernate clients. */
#define IMAP_UNHIBERNATE_RETRY_MSECS 100

#define IMAP_CLIENT_BUFFER_FULL_ERROR "Client output buffer is full"
#define IMAP_CLIENT_UNHIBERNATE_ERROR "Failed to unhibernate client"

struct imap_client_input_line {
	enum imap_client_input_cmd cmd;
	const char *tag;
	/* Command name as the client typed it */
	const char *name;
	/* Size of the line including the LF */
	size_t size;
};
ARRAY_DEFINE_TYPE(imap_client_input_line, struct imap_client_input_line);

struct imap_client_notify {
	int fd;
	struct io *io;
};

struct imap_client {
	struct priorityq_item item;

	struct imap_client *prev, *next;
	pool_t pool;
	struct event *event;
	struct imap_client_state state;
	ARRAY(struct imap_client_notify) notifys;

	time_t move_back_start;
	struct timeout *to_move_back;

	int fd;
	struct io *io;
	struct istream *input;
	struct ostream *output;
	struct timeout *to_keepalive;
	struct timeout *to_inactivity;
	struct imap_master_connection *master_conn;
	struct ioloop_context *ioloop_ctx;
	/* Points to imap_hibernate_client.imap_client. Set to NULL when this
	   client is destroyed. */
	struct imap_client **destroy_ref;
	const char *log_prefix;
	/* Replies to client input that was handled locally, but which must
	   be sent by the imap process because the rest of the input is
	   forwarded to it. */
	buffer_t *pending_output;
	unsigned int next_read_threshold;
	bool bad_done, idle_done;
	bool unhibernate_queued;
	bool input_pending;
	bool shutdown_fd_on_destroy;
	/* A change notification arrived while the client wasn't in IDLE */
	bool mailbox_changed;
};

static struct imap_client *imap_clients;
/* The CAPABILITY strings are usually the same for most clients */
static struct str_table *capability_table;
static struct priorityq *unhibernate_queue;
static struct timeout *to_unhibernate;
static const char imap_still_here_text[] = IMAP_REPLY_IDLE_STILL_HERE"\r\n";

static struct event_category event_category_imap = {
	.name = "imap",
};
static struct event_category event_category_imap_hibernate = {
	.name = "imap-hibernate",
	.parent = &event_category_imap,
};

static void imap_client_stop(struct imap_client *client);
void imap_client_destroy(struct imap_client **_client, const char *reason);
static void imap_client_add_idle_keepalive_timeout(struct imap_client *client);
static void imap_client_add_inactivity_timeout(struct imap_client *client);
static void imap_clients_unhibernate(void *context);
static void imap_client_stop_notify_listening(struct imap_client *client);

static void imap_client_disconnected(struct imap_client **_client)
{
	struct imap_client *client = *_client;
	const char *reason;

	reason = io_stream_get_disconnect_reason(client->input, client->output);
	imap_client_destroy(_client, reason);
}

static void
imap_client_unhibernate_failed(struct imap_client **_client, const char *error)
{
	struct imap_client *client = *_client;
	struct timeval created;
	event_get_create_time(client->event, &created);

	struct event_passthrough *e =
		event_create_passthrough(client->event)->
		set_name("imap_client_unhibernated")->
		add_int("hibernation_usecs",
			timeval_diff_usecs(&ioloop_timeval, &created))->
		add_str("error", error);
	e_error(e->event(), IMAP_CLIENT_UNHIBERNATE_ERROR": %s", error);
	imap_client_destroy(_client, IMAP_CLIENT_UNHIBERNATE_ERROR);
}

static void
imap_client_parse_userdb_fields(struct imap_client *client,
				const char **auth_user_r)
{
	const char *const *field;
	unsigned int i;

	*auth_user_r = NULL;

	if (client->state.userdb_fields == NULL)
		return;

	field = t_strsplit_tabescaped(client->state.userdb_fields);
	for (i = 0; field[i] != NULL; i++) {
		if (str_begins(field[i], "auth_user=", auth_user_r))
			break;
	}
}

static int
imap_client_move_back_send_callback(void *context, struct ostream *output)
{
	struct imap_client *client = context;
	const struct imap_client_state *state = &client->state;
	string_t *str = t_str_new(256);
	struct timeval created;
	const unsigned char *input_data;
	size_t input_size;
	ssize_t ret;

	str_append_tabescaped(str, state->username);
	event_get_create_time(client->event, &created);
	str_printfa(str, "\thibernation_started=%"PRIdTIME_T".%06u",
		    created.tv_sec, (unsigned int)created.tv_usec);

	if (state->session_id != NULL) {
		str_append(str, "\tsession=");
		str_append_tabescaped(str, state->session_id);
	}
	if (state->session_created != 0) {
		str_printfa(str, "\tsession_created=%s",
			    dec2str(state->session_created));
	}
	if (state->autoexpunge_next_check != 0) {
		str_printfa(str, "\tautoexpunge_next_check=%"PRIdTIME_T,
			    state->autoexpunge_next_check);
	}
	if (state->tag != NULL)
		str_printfa(str, "\ttag=%s", client->state.tag);
	if (state->local_ip.family != 0)
		str_printfa(str, "\tlip=%s", net_ip2addr(&state->local_ip));
	if (state->local_port != 0)
		str_printfa(str, "\tlport=%u", state->local_port);
	if (state->remote_ip.family != 0)
		str_printfa(str, "\trip=%s", net_ip2addr(&state->remote_ip));
	if (state->remote_port != 0)
		str_printfa(str, "\trport=%u", state->remote_port);
	if (state->multiplex_ostream)
		str_append(str, "\tmultiplex_ostream");
	if (state->userdb_fields != NULL) {
		str_append(str, "\tuserdb_fields=");
		str_append_tabescaped(str, state->userdb_fields);
	}
	if (major(state->peer_dev) != 0 || minor(state->peer_dev) != 0) {
		str_printfa(str, "\tpeer_dev_major=%lu\tpeer_dev_minor=%lu",
			    (unsigned long)major(state->peer_dev),
			    (unsigned long)minor(state->peer_dev));
	}
	if (state->peer_ino != 0)
		str_printfa(str, "\tpeer_ino=%llu", (unsigned long long)state->peer_ino);
	if (state->state_size > 0) {
		str_append(str, "\tstate=");
		base64_encode(state->state, state->state_size, str);
	}
	if (state->auth_token != NULL) {
		str_append(str, "\tauth_token=");
		str_append_tabescaped(str, state->auth_token);
	}
	if (state->session_pid != NULL) {
		str_append(str, "\tsession_pid=");
		str_append_tabescaped(str, state->session_pid);
	}
	if (state->capability != NULL) {
		str_append(str, "\tcapability=");
		str_append_tabescaped(str, state->capability);
	}
	input_data = i_stream_get_data(client->input, &input_size);
	if (input_size > 0) {
		str_append(str, "\tclient_input=");
		base64_encode(input_data, input_size, str);
	}
	if (client->pending_output != NULL &&
	    client->pending_output->used > 0) {
		str_append(str, "\tclient_output=");
		base64_encode(client->pending_output->data,
			      client->pending_output->used, str);
	}
	i_assert(o_stream_get_buffer_used_size(client->output) == 0);
	if (client->idle_done) {
		if (client->bad_done)
			str_append(str, "\tbad-done");
	} else if (client->state.idle_cmd) {
		/* IDLE continues after sending changes */
		str_append(str, "\tidle-continue");
	}
	/* For imap_logout_format statistics: */
	str_printfa(str,
		   "\tfetch_hdr_count=%u\tfetch_hdr_bytes=%"PRIu64
		   "\tfetch_body_count=%u\tfetch_body_bytes=%"PRIu64
		   "\tdeleted_count=%u\texpunged_count=%u\ttrashed_count=%u"
		   "\tautoexpunged_count=%u\tappend_count=%u"
		   "\tinput_bytes_extra=%"PRIuUOFF_T
		   "\toutput_bytes_extra=%"PRIuUOFF_T,
		   client->state.logout_stats.fetch_hdr_count,
		   client->state.logout_stats.fetch_hdr_bytes,
		   client->state.logout_stats.fetch_body_count,
		   client->state.logout_stats.fetch_body_bytes,
		   client->state.logout_stats.deleted_count,
		   client->state.logout_stats.expunged_count,
		   client->state.logout_stats.trashed_count,
		   client->state.logout_stats.autoexpunged_count,
		   client->state.logout_stats.append_count,
		   i_stream_get_absolute_offset(client->input) + client->state.logout_stats.input_bytes_extra,
		   client->output->offset + client->state.logout_stats.output_bytes_extra);
	str_append_c(str, '\n');

	/* send the fd first */
	ret = fd_send(o_stream_get_fd(output), client->fd, str_data(str), 1);
	if (ret < 0) {
		const char *error = t_strdup_printf(
			"fd_send(%s) failed: %m", o_stream_get_name(output));
		imap_client_unhibernate_failed(&client, error);
		return -1;
	}
	/* If unhibernation fails after this, shutdown() the fd to make sure
	   the imap process won't later on finish unhibernation after all and
	   cause confusion. */
	client->shutdown_fd_on_destroy = TRUE;
	i_assert(ret > 0);
	o_stream_nsend(output, str_data(str) + 1, str_len(str) - 1);
	return 0;
}

static void
imap_client_move_back_read_callback(void *context, const char *line)
{
	struct imap_client *client = context;

	if (line[0] != '+') {
		/* failed - FIXME: retry later? */
		imap_client_unhibernate_failed(&client, line+1);
	} else {
		client->shutdown_fd_on_destroy = FALSE;
		imap_client_destroy(&client, NULL);
	}
}

static bool imap_move_has_reached_timeout(struct imap_client *client)
{
	int max_secs = client->input_pending ?
		IMAP_CLIENT_MOVE_BACK_WITH_INPUT_TIMEOUT_SECS :
		IMAP_CLIENT_MOVE_BACK_WITHOUT_INPUT_TIMEOUT_SECS;
	return client->move_back_start != 0 &&
		ioloop_time - client->move_back_start > max_secs;
}

static bool imap_client_try_move_back(struct imap_client *client)
{
	const struct master_service_settings *master_set;
	const char *path, *error;
	int ret;

	if (o_stream_get_buffer_used_size(client->output) > 0) {
		/* there is data buffered, so we have to disconnect you */
		imap_client_destroy(&client, IMAP_CLIENT_BUFFER_FULL_ERROR);
		return TRUE;
	}

	master_set = master_service_get_service_settings(master_service);
	path = t_strconcat(master_set->base_dir,
			   "/"IMAP_MASTER_SOCKET_NAME, NULL);
	ret = imap_master_connection_init(path,
					  imap_client_move_back_send_callback,
					  imap_client_move_back_read_callback,
					  client, &client->master_conn, &error);
	if (ret > 0) {
		/* success */
		imap_client_stop(client);
		return TRUE;
	} else if (ret < 0 || imap_move_has_reached_timeout(client)) {
		/* failed to connect to the imap-master socket */
		imap_client_unhibernate_failed(&client, error);
		return TRUE;
	}

	e_debug(event_create_passthrough(client->event)->
		set_name("imap_client_unhibernate_retried")->
		add_str("error", error)->event(),
		"Unhibernation failed: %s - retrying", error);
	/* Stop listening for client's IOs while waiting for the next
	   reconnection attempt. However if we got here because of an external
	   notification keep waiting to see if client sends any IO, since that
	   will cause the unhibernation to be aborted earlier. */
	if (client->input_pending)
		io_remove(&client->io);
	imap_client_stop_notify_listening(client);
	return FALSE;
}

static void imap_client_move_back(struct imap_client *client)
{
	if (imap_client_try_move_back(client))
		return;

	/* imap-master socket is busy. retry in a while. */
	if (client->move_back_start == 0)
		client->move_back_start = ioloop_time;
	if (!client->unhibernate_queued) {
		client->unhibernate_queued = TRUE;
		priorityq_add(unhibernate_queue, &client->item);
	}
	if (to_unhibernate == NULL) {
		to_unhibernate = timeout_add_short(IMAP_UNHIBERNATE_RETRY_MSECS,
						   imap_clients_unhibernate, NULL);
	}
}

static void
imap_client_input_get_lines(const unsigned char *data, size_t size,
			    ARRAY_TYPE(imap_client_input_line) *lines,
			    size_t *partial_size_r)
{
	struct imap_client_input_line *line;
	const unsigned char *lf;
	size_t line_size;

	while ((lf = memchr(data, '\n', size)) != NULL) {
		line_size = lf - data;
		line = array_append_space(lines);
		line->cmd = imap_client_input_parse_line(data, line_size,
							 &line->tag,
							 &line->name);
		line->size = line_size + 1;
		data += line->size;
		size -= line->size;
	}
	*partial_size_r = size;
}

/* Returns TRUE if nothing can have changed in the selected mailbox since
   the hibernation, i.e. the imap process would have nothing to send. */
static bool imap_client_is_unchanged(struct imap_client *client)
{
	const struct imap_client_notify *notify;

	if (client->mailbox_changed)
		return FALSE;
	if (client->state.mailbox_vname == NULL)
		return TRUE;
	/* without a notify fd the changes wouldn't be noticed */
	if (array_count(&client->notifys) == 0)
		return FALSE;
	/* The notify fd may have become readable in the same ioloop run as
	   the client input, before its callback was called. */
	array_foreach(&client->notifys, notify) {
		if (fd_is_readable_now(notify->fd))
			return FALSE;
	}
	return TRUE;
}

static bool
imap_client_input_nonidle_line_is_local(
	struct imap_client *client, const struct imap_client_input_line *line)
{
	if (client->unhibernate_queued) {
		/* already waiting to be moved back to an imap process */
		return FALSE;
	}
	switch (line->cmd) {
	case IMAP_CLIENT_INPUT_CMD_IDLE:
	case IMAP_CLIENT_INPUT_CMD_NOOP:
		return imap_client_is_unchanged(client);
	case IMAP_CLIENT_INPUT_CMD_CHECK:
		/* without a selected mailbox the imap process replies BAD */
		return client->state.mailbox_vname != NULL &&
			imap_client_is_unchanged(client);
	case IMAP_CLIENT_INPUT_CMD_LOGOUT:
		return TRUE;
	case IMAP_CLIENT_INPUT_CMD_OTHER:
	case IMAP_CLIENT_INPUT_CMD_DONE:
		break;
	}
	return FALSE;
}

/* Returns TRUE if DONE in lines[0] can be answered locally. This requires
   that all the following lines can also be answered locally. Otherwise the
   whole input is forwarded to the imap process, which can then still send
   any pending changes (e.g. EXPUNGEs) before finishing the IDLE. */
static bool
imap_client_input_done_is_local(struct imap_client *client,
				const struct imap_client_input_line *lines,
				unsigned int count, size_t partial_size)
{
	bool idle_mode = TRUE;
	unsigned int i;

	i_assert(count > 0 && lines[0].cmd == IMAP_CLIENT_INPUT_CMD_DONE);

	if (partial_size > 0 || client->unhibernate_queued)
		return FALSE;
	for (i = 0; i < count; i++) {
		if (idle_mode) {
			if (lines[i].cmd != IMAP_CLIENT_INPUT_CMD_DONE)
				return FALSE;
			/* Unless the imap process allowed it, don't leave the
			   client hibernated without IDLE. */
			if (!client->state.nonidle_allowed &&
			    (i + 1 == count ||
			     (lines[i + 1].cmd != IMAP_CLIENT_INPUT_CMD_IDLE &&
			      lines[i + 1].cmd != IMAP_CLIENT_INPUT_CMD_LOGOUT)))
				return FALSE;
			idle_mode = FALSE;
			continue;
		}
		if (!imap_client_input_nonidle_line_is_local(client, &lines[i]))
			return FALSE;
		if (lines[i].cmd == IMAP_CLIENT_INPUT_CMD_LOGOUT) {
			/* the rest of the input is ignored */
			break;
		}
		if (lines[i].cmd == IMAP_CLIENT_INPUT_CMD_IDLE)
			idle_mode = TRUE;
	}
	return TRUE;
}

/* Add a tagged reply for a command that imap-hibernate finished. The
   command did no work, so its timing is always zero. The timing is appended
   the same way as the imap process's client_cmd_append_timing_stats() does,
   so the reply looks the same as when the imap process finishes a command
   immediately. */
static void
imap_client_add_tagged_reply(string_t *replies, const char *tag,
			     const char *tagged_reply)
{
	size_t len = strlen(tagged_reply);

	if (len > 0 && tagged_reply[len-1] == '.')
		len--;
	str_printfa(replies, "%s %.*s (0.000 + 0.000 secs).\r\n",
		    tag, (int)len, tagged_reply);
}

/* Add the tagged reply for a command finished by imap-hibernate and send
   the imap_command_finished event for it. The command's output started at
   replies' reply_start offset. cmd_input_name is the command name as the
   client typed it. If add_timing is TRUE, the (zero) timing information is
   added to the tagged reply. */
static void
imap_client_cmd_finished(struct imap_client *client, string_t *replies,
			 size_t reply_start, const char *tag,
			 const char *cmd_name, const char *cmd_input_name,
			 const char *tagged_reply, bool add_timing,
			 size_t input_size)
{
	if (add_timing)
		imap_client_add_tagged_reply(replies, tag, tagged_reply);
	else
		str_printfa(replies, "%s %s\r\n", tag, tagged_reply);

	struct event_passthrough *e =
		event_create_passthrough(client->event)->
		set_name("imap_command_finished")->
		add_str("cmd_tag", tag)->
		add_str("cmd_name", cmd_name)->
		add_str("cmd_input_name", cmd_input_name)->
		add_str("tagged_reply_state", t_strcut(tagged_reply, ' '))->
		add_str("tagged_reply", tagged_reply)->
		add_timeval("last_run_time", &ioloop_timeval)->
		add_int("running_usecs", 0)->
		add_int("lock_wait_usecs", 0)->
		add_int("net_in_bytes", input_size)->
		add_int("net_out_bytes", str_len(replies) - reply_start);
	e_debug(e->event(), "Command finished: %s: %s", cmd_name, tagged_reply);
}

static void
imap_client_input_done(struct imap_client *client,
		       const struct imap_client_input_line *line,
		       string_t *replies)
{
	i_assert(client->state.idle_cmd);

	/* The IDLE command may have been started by the imap process, so the
	   name the client typed isn't known. The imap process doesn't add
	   timing information to the tagged reply when it finishes IDLE after
	   unhibernation either. */
	imap_client_cmd_finished(client, replies, str_len(replies),
				 client->state.tag, "IDLE", "IDLE",
				 "OK "IMAP_REPLY_IDLE_COMPLETED, FALSE,
				 line->size);
	i_free(client->state.tag);
	client->state.idle_cmd = FALSE;
}

static void
imap_client_input_idle(struct imap_client *client,
		       const struct imap_client_input_line *line,
		       string_t *replies)
{
	i_assert(!client->state.idle_cmd);
	i_assert(client->state.tag == NULL);

	str_append(replies, IMAP_REPLY_IDLE_CONTINUE"\r\n");
	client->state.tag = i_strdup(line->tag);
	client->state.idle_cmd = TRUE;
}

/* Handle the line locally if possible. Returns TRUE if it was handled,
   FALSE if it needs to be forwarded to the imap process. */
static bool
imap_client_input_line(struct imap_client *client,
		       const struct imap_client_input_line *lines,
		       unsigned int count, size_t partial_size,
		       string_t *replies)
{
	const struct imap_client_input_line *line = &lines[0];

	if (client->state.idle_cmd) {
		if (line->cmd != IMAP_CLIENT_INPUT_CMD_DONE) {
			/* invalid input - return this to the imap process */
			client->bad_done = TRUE;
			client->idle_done = TRUE;
			return FALSE;
		}
		if (!imap_client_input_done_is_local(client, lines, count,
						     partial_size)) {
			/* The imap process finishes the IDLE */
			i_stream_skip(client->input, line->size);
			client->idle_done = TRUE;
			return FALSE;
		}
		imap_client_input_done(client, line, replies);
		return TRUE;
	}

	if (!imap_client_input_nonidle_line_is_local(client, line))
		return FALSE;
	switch (line->cmd) {
	case IMAP_CLIENT_INPUT_CMD_IDLE:
		imap_client_input_idle(client, line, replies);
		break;
	case IMAP_CLIENT_INPUT_CMD_NOOP:
		imap_client_cmd_finished(client, replies, str_len(replies),
					 line->tag, "NOOP", line->name,
					 IMAP_REPLY_NOOP_COMPLETED, TRUE,
					 line->size);
		break;
	case IMAP_CLIENT_INPUT_CMD_CHECK:
		imap_client_cmd_finished(client, replies, str_len(replies),
					 line->tag, "CHECK", line->name,
					 IMAP_REPLY_CHECK_COMPLETED, TRUE,
					 line->size);
		break;
	case IMAP_CLIENT_INPUT_CMD_LOGOUT: {
		size_t reply_start = str_len(replies);

		str_append(replies, IMAP_REPLY_LOGOUT_BYE"\r\n");
		imap_client_cmd_finished(client, replies, reply_start,
					 line->tag, "LOGOUT", line->name,
					 IMAP_REPLY_LOGOUT_COMPLETED, TRUE,
					 line->size);
		break;
	}
	case IMAP_CLIENT_INPUT_CMD_OTHER:
	case IMAP_CLIENT_INPUT_CMD_DONE:
		i_unreached();
	}
	return TRUE;
}

static void
imap_client_input_forward(struct imap_client *client, const string_t *replies)
{
	if (str_len(replies) > 0) {
		i_assert(client->pending_output == NULL);
		client->pending_output =
			buffer_create_dynamic(default_pool, str_len(replies));
		buffer_append_buf(client->pending_output, replies, 0, SIZE_MAX);
	}
	timeout_remove(&client->to_inactivity);
	client->input_pending = TRUE;
	imap_client_move_back(client);
}

static int
imap_client_input_send_replies(struct imap_client *client,
			       const string_t *replies)
{
	ssize_t ret;

	if (str_len(replies) == 0)
		return 0;
	ret = o_stream_flush(client->output);
	if (ret > 0)
		ret = o_stream_send(client->output, str_data(replies),
				    str_len(replies));
	if (ret < 0) {
		imap_client_disconnected(&client);
		return -1;
	}
	if ((size_t)ret != str_len(replies)) {
		imap_client_destroy(&client, IMAP_CLIENT_BUFFER_FULL_ERROR);
		return -1;
	}
	return 0;
}

static void imap_client_input(struct imap_client *client)
{
	ARRAY_TYPE(imap_client_input_line) lines_arr;
	const struct imap_client_input_line *lines;
	const unsigned char *data;
	size_t size, partial_size;
	unsigned int i, count;
	bool forward = FALSE, logout = FALSE;
	int ret;

	ret = i_stream_read_bytes(client->input, &data, &size,
				  client->next_read_threshold + 1);
	if (size == 0) {
		if (ret < 0)
			imap_client_disconnected(&client);
		return;
	}
	client->next_read_threshold = 0;
	client->state.last_input = ioloop_time;

	t_array_init(&lines_arr, 4);
	imap_client_input_get_lines(data, size, &lines_arr, &partial_size);
	string_t *replies = t_str_new(128);

	lines = array_get(&lines_arr, &count);
	for (i = 0; i < count; i++) {
		if (!imap_client_input_line(client, &lines[i], count - i,
					    partial_size, replies)) {
			forward = TRUE;
			break;
		}
		i_stream_skip(client->input, lines[i].size);
		if (lines[i].cmd == IMAP_CLIENT_INPUT_CMD_LOGOUT) {
			/* the rest of the input is ignored */
			logout = TRUE;
			break;
		}
	}
	if (!forward && count == 0 && ret == -2) {
		/* the buffer is full without a full line */
		if (client->state.idle_cmd) {
			client->bad_done = TRUE;
			client->idle_done = TRUE;
		}
		forward = TRUE;
	}
	if (forward) {
		imap_client_input_forward(client, replies);
		return;
	}

	/* everything was handled locally */
	if (imap_client_input_send_replies(client, replies) < 0)
		return;
	if (logout) {
		/* The imap process would also run autoexpunge at logout.
		   That's skipped here - it needs to be done when the client
		   is hibernated instead. */
		imap_client_destroy(&client, "Logged out");
		return;
	}
	if (ret == -1) {
		imap_client_disconnected(&client);
		return;
	}
	/* wait for the rest of the partial line */
	client->next_read_threshold = partial_size;

	if (client->state.idle_cmd) {
		timeout_remove(&client->to_inactivity);
		imap_client_add_idle_keepalive_timeout(client);
	} else {
		timeout_remove(&client->to_keepalive);
		timeout_remove(&client->to_inactivity);
		imap_client_add_inactivity_timeout(client);
	}
}

static void imap_client_inactivity_timeout(struct imap_client *client)
{
	o_stream_nsend_str(client->output,
			   IMAP_REPLY_BYE_INACTIVITY"\r\n");
	imap_client_destroy(&client, t_strdup_printf(
		"Inactivity - no input for %"PRIdTIME_T" secs",
		ioloop_time - client->state.last_input));
}

static void imap_client_add_inactivity_timeout(struct imap_client *client)
{
	time_t last_input = client->state.last_input;
	time_t timeout_secs;

	/* last_input is the time of the client's last input in the imap
	   process, sent in the hibernation state. The timeout counts from it,
	   so the time the client was already inactive before hibernation is
	   included. If it's missing (or in the future), the timeout starts
	   from now. */
	if (last_input == 0 || last_input > ioloop_time)
		last_input = ioloop_time;
	timeout_secs = last_input + IMAP_CLIENT_INACTIVITY_TIMEOUT_SECS -
		ioloop_time;
	if (timeout_secs < 0)
		timeout_secs = 0;
	client->state.last_input = last_input;
	client->to_inactivity = timeout_add(timeout_secs * 1000,
					    imap_client_inactivity_timeout,
					    client);
}

static void imap_client_input_notify(struct imap_client *client)
{
	if (client->state.idle_cmd) {
		imap_client_move_back(client);
		return;
	}
	/* Nobody is waiting for the changes. Remember that something may have
	   changed, so commands that would have to send the changes are
	   forwarded to the imap process. The notify fds aren't needed after
	   this. */
	e_debug(client->event, "Mailbox changed while not in IDLE");
	client->mailbox_changed = TRUE;
	imap_client_stop_notify_listening(client);
	array_clear(&client->notifys);
}

static void keepalive_timeout(struct imap_client *client)
{
	ssize_t ret;

	/* do not send this if there is data buffered */
	if ((ret = o_stream_flush(client->output)) < 0) {
		imap_client_disconnected(&client);
		return;
	} else if (ret == 0)
		return;

	ret = o_stream_send_str(client->output, imap_still_here_text);
	if (ret < 0) {
		imap_client_disconnected(&client);
		return;
	}
	/* ostream buffer size is definitely large enough for this text */
	i_assert((size_t)ret == strlen(imap_still_here_text));
	imap_client_add_idle_keepalive_timeout(client);
}

static void imap_client_add_idle_keepalive_timeout(struct imap_client *client)
{
	unsigned int interval = client->state.imap_idle_notify_interval;

	if (interval == 0)
		return;

	interval = imap_keepalive_interval_msecs(client->state.username,
						 &client->state.remote_ip,
						 interval);

	timeout_remove(&client->to_keepalive);
	client->to_keepalive = timeout_add(interval, keepalive_timeout, client);
}

static const struct var_expand_table *
imap_client_get_var_expand_table(struct imap_client *client)
{
	const char *local_ip = client->state.local_ip.family == 0 ? NULL :
		net_ip2addr(&client->state.local_ip);
	const char *remote_ip = client->state.remote_ip.family == 0 ? NULL :
		net_ip2addr(&client->state.remote_ip);

	const char *auth_user;
	imap_client_parse_userdb_fields(client, &auth_user);
	if (auth_user == NULL)
		auth_user = client->state.username;


	const char *local_port = "";
	const char *remote_port = "";

	if (client->state.local_port != 0)
		local_port = dec2str(client->state.local_port);
	if (client->state.remote_port != 0)
		remote_port = dec2str(client->state.remote_port);

	const struct var_expand_table stack_tab[] = {
		{ .key = "user", .value = client->state.username },
		{ .key = "service", .value = "imap-hibernate" },
		{ .key = "home", .value = NULL /* we shouldn't need this */ },
		{ .key = "local_ip", .value = local_ip },
		{ .key = "remote_ip", .value = remote_ip },
		{ .key = "local_port", .value = local_port },
		{ .key = "remote_port", .value = remote_port },
		{ .key = "uid", .value = dec2str(client->state.uid) },
		{ .key = "gid", .value = dec2str(client->state.gid) },
		{ .key = "session", .value = client->state.session_id },
		{ .key = "auth_user", .value = auth_user },

		/* NOTE: keep this synced with lib-storage's
		   mail_user_var_expand_params() */
		VAR_EXPAND_TABLE_END
	};
	struct var_expand_table *tab;

	tab = t_malloc_no0(sizeof(stack_tab));
	memcpy(tab, stack_tab, sizeof(stack_tab));
	return tab;
}

static int
imap_client_var_expand_func_userdb(const char *data, const char **value_r,
				   void *context, const char **error_r ATTR_UNUSED)
{
	const char *const *fields = context;
	const char *field_name = t_strdup_printf("%s=",t_strcut(data, ':'));
	const char *default_value = i_strchr_to_next(data, ':');
	const char *value = NULL;

	/* expand a missing field to an empty string, like the imap process */
	if (default_value == NULL)
		default_value = "";

	for(;*fields != NULL; fields++) {
		if (str_begins(*fields, field_name, &value))
			break;
	}

	*value_r = value != NULL ? value : default_value;

	return 0;
}

static void imap_client_io_activate_user(struct imap_client *client)
{
	i_set_failure_prefix("%s", client->log_prefix);
}

static void imap_client_io_deactivate_user(struct imap_client *client ATTR_UNUSED)
{
	i_set_failure_prefix("imap-hibernate: ");
}

static const char *const *
userdb_fields_get_alt_usernames(const char *const *userdb_fields)
{
	ARRAY_TYPE(const_string) alt_usernames;
	t_array_init(&alt_usernames, 4);
	for (unsigned int i = 0; userdb_fields[i] != NULL; i++) {
		const char *key, *value;
		if (t_split_key_value_eq(userdb_fields[i], &key, &value) &&
		    *value != '\0' && str_begins_with(key, "user_")) {
			array_push_back(&alt_usernames, &key);
			array_push_back(&alt_usernames, &value);
		}
	}
	if (array_count(&alt_usernames) == 0)
		return NULL;

	array_append_zero(&alt_usernames);
	return array_front(&alt_usernames);
}

int imap_client_create(int fd, const struct imap_client_state *state,
		       struct imap_client **client_r, const char **error_r)
{
	const struct var_expand_provider funcs[] = {
		{ "userdb", imap_client_var_expand_func_userdb },
		{ NULL, NULL }
	};
	struct imap_client *client;
	pool_t pool = pool_alloconly_create("imap client", 256);
	const char *error;

	i_assert(state->username != NULL);
	i_assert(state->mail_log_prefix != NULL);

	client = p_new(pool, struct imap_client, 1);
	client->pool = pool;
	client->state.username = p_strdup(pool, state->username);
	client->state.session_id = p_strdup(pool, state->session_id);
	client->state.mailbox_vname = p_strdup(pool, state->mailbox_vname);
	client->state.userdb_fields = p_strdup(pool, state->userdb_fields);
	client->state.stats = p_strdup(pool, state->stats);
	client->state.auth_token = p_strdup(pool, state->auth_token);
	client->state.session_pid = p_strdup(pool, state->session_pid);
	client->state.local_ip = state->local_ip;
	client->state.remote_ip = state->remote_ip;
	client->state.local_port = state->local_port;
	client->state.remote_port = state->remote_port;
	client->state.session_created = state->session_created;
	client->state.autoexpunge_next_check = state->autoexpunge_next_check;
	client->state.last_input = state->last_input;

	client->state.uid = state->uid;
	client->state.gid = state->gid;

	client->state.peer_dev = state->peer_dev;
	client->state.peer_ino = state->peer_ino;

	client->state.logout_stats = state->logout_stats;

	guid_128_copy(client->state.anvil_conn_guid, state->anvil_conn_guid);
	client->state.imap_idle_notify_interval =
		state->imap_idle_notify_interval;
	client->state.idle_cmd = state->idle_cmd;
	/* a client hibernated without IDLE is obviously allowed to stay so */
	client->state.nonidle_allowed = state->nonidle_allowed ||
		!state->idle_cmd;
	client->state.have_notify_fd = state->have_notify_fd;
	client->state.anvil_sent = state->anvil_sent;
	client->state.multiplex_ostream = state->multiplex_ostream;

	client->event = event_create(NULL);
	event_add_category(client->event, &event_category_imap_hibernate);
	event_add_str(client->event, "user", state->username);
	event_add_str(client->event, "session", state->session_id);
	if (state->mailbox_vname != NULL)
		event_add_str(client->event, "mailbox", state->mailbox_vname);
	if (state->local_ip.family != 0)
		event_add_ip(client->event, "local_ip", &state->local_ip);
	if (state->local_port != 0)
		event_add_int(client->event, "local_port", state->local_port);
	if (state->remote_ip.family != 0)
		event_add_ip(client->event, "remote_ip", &state->remote_ip);
	if (state->remote_port != 0)
		event_add_int(client->event, "remote_port", state->remote_port);

	if (state->state_size > 0) {
		/* Allocate the state separately from the pool. It can be
		   relatively large, and allocating it from the pool would
		   often grow the pool to its next (doubled) block size,
		   which wastes memory for each hibernated client. */
		client->state.state = i_memdup(state->state, state->state_size);
		client->state.state_size = state->state_size;
	}
	if (state->capability != NULL) {
		client->state.capability =
			str_table_ref(capability_table, state->capability);
	}

	struct master_service_anvil_session anvil_session = {
		.username = client->state.username,
		.service_name = master_service_get_name(master_service),
		.ip = client->state.remote_ip,
	};
	int ret = 0;
	T_BEGIN {
		/* the imap process sends userdb_fields only if it has any */
		const char *const *fields = client->state.userdb_fields == NULL ?
			empty_str_array :
			t_strsplit_tabescaped(client->state.userdb_fields);
		const struct var_expand_params params = {
			.table = imap_client_get_var_expand_table(client),
			.providers = funcs,
			.context = (void *)fields,
			.event = client->event,
		};
		string_t *str;

		str = t_str_new(256);
		if (var_expand(str, state->mail_log_prefix, &params, &error) < 0) {
			*error_r = t_strdup_printf(
				"Failed to expand mail_log_prefix=%s: %s",
				state->mail_log_prefix, error);
			ret = -1;
		} else {
			client->log_prefix = p_strdup(pool, str_c(str));
			/* the ioloop context isn't active for all of the
			   logging, e.g. when the client is kicked before it's
			   finished */
			event_replace_log_prefix(client->event,
						 client->log_prefix);
			anvil_session.alt_usernames =
				userdb_fields_get_alt_usernames(fields);
			if (master_service_anvil_connect(master_service,
					&anvil_session, TRUE,
					client->state.anvil_conn_guid))
				client->state.anvil_sent = TRUE;
		}
	} T_END_PASS_STR_IF(ret < 0, error_r);
	if (ret < 0) {
		e_error(client->event, "%s", *error_r);
		event_unref(&client->event);
		i_free(client->state.state);
		if (client->state.capability != NULL) {
			str_table_unref(capability_table,
					&client->state.capability);
		}
		pool_unref(&pool);
		return -1;
	}

	fd_set_nonblock(fd, TRUE); /* it should already be, but be sure */
	client->fd = fd;
	client->input = i_stream_create_fd(fd, IMAP_MAX_INBUF);
	client->output = o_stream_create_fd(fd, IMAP_MAX_OUTBUF);
	o_stream_set_no_error_handling(client->output, TRUE);
	if (state->multiplex_ostream) {
		struct ostream *output =
			o_stream_create_multiplex(client->output,
				IMAP_MAX_OUTBUF,
				OSTREAM_MULTIPLEX_FORMAT_STREAM_CONTINUE);
		o_stream_unref(&client->output);
		client->output = output;
	}
	client->state.tag = i_strdup(state->tag);

	p_array_init(&client->notifys, pool, 2);
	DLLIST_PREPEND(&imap_clients, client);
	*client_r = client;
	return 0;
}

static void imap_client_stop_notify_listening(struct imap_client *client)
{
	struct imap_client_notify *notify;

	array_foreach_modifiable(&client->notifys, notify) {
		io_remove(&notify->io);
		i_close_fd(&notify->fd);
	}
}

static void imap_client_stop(struct imap_client *client)
{
	if (client->unhibernate_queued) {
		priorityq_remove(unhibernate_queue, &client->item);
		client->unhibernate_queued = FALSE;
	}
	io_remove(&client->io);
	timeout_remove(&client->to_keepalive);
	timeout_remove(&client->to_inactivity);
	imap_client_stop_notify_listening(client);
}

void imap_client_destroy(struct imap_client **_client, const char *reason)
{
	struct imap_client *client = *_client;

	*_client = NULL;
	if (client->destroy_ref != NULL)
		*client->destroy_ref = NULL;

	if (reason != NULL) {
		/* the client input/output bytes don't count the DONE+IDLE by
		   imap-hibernate, but that shouldn't matter much. */
		e_info(client->event, "Disconnected: %s %s",
		       reason, client->state.stats);
	}

	if (client->state.anvil_sent) {
		struct master_service_anvil_session anvil_session = {
			.username = client->state.username,
			.service_name = master_service_get_name(master_service),
			.ip = client->state.remote_ip,
		};
		master_service_anvil_disconnect(master_service, &anvil_session,
						client->state.anvil_conn_guid);
	}

	if (client->master_conn != NULL)
		imap_master_connection_free(&client->master_conn);
	if (client->ioloop_ctx != NULL) {
		io_loop_context_remove_callbacks(client->ioloop_ctx,
						 imap_client_io_activate_user,
						 imap_client_io_deactivate_user, client);
		imap_client_io_deactivate_user(client);
		io_loop_context_unref(&client->ioloop_ctx);
	}

	if (client->state.tag != NULL)
		i_free(client->state.tag);
	buffer_free(&client->pending_output);
	i_free(client->state.state);
	if (client->state.capability != NULL)
		str_table_unref(capability_table, &client->state.capability);

	if (client->shutdown_fd_on_destroy) {
		if (shutdown(client->fd, SHUT_RDWR) < 0)
			e_error(client->event, "shutdown() failed: %m");
	}

	DLLIST_REMOVE(&imap_clients, client);
	imap_client_stop(client);
	i_stream_destroy(&client->input);
	o_stream_destroy(&client->output);
	i_close_fd(&client->fd);
	event_unref(&client->event);
	pool_unref(&client->pool);

	master_service_client_connection_destroyed(master_service);
}

void imap_client_set_destroy_ref(struct imap_client *client,
				 struct imap_client **ref)
{
	client->destroy_ref = ref;
}

void imap_client_add_notify_fd(struct imap_client *client, int fd)
{
	struct imap_client_notify *notify;

	notify = array_append_space(&client->notifys);
	notify->fd = fd;
}

void imap_client_create_finish(struct imap_client *client)
{
	struct imap_client_notify *notify;

	client->ioloop_ctx = io_loop_context_new(current_ioloop);
	io_loop_context_add_callbacks(client->ioloop_ctx,
				      imap_client_io_activate_user,
				      imap_client_io_deactivate_user, client);
	io_loop_context_switch(client->ioloop_ctx);

	client->io = io_add(client->fd, IO_READ, imap_client_input, client);
	if (client->state.idle_cmd)
		imap_client_add_idle_keepalive_timeout(client);
	else {
		/* No command is running, so the client isn't expecting any
		   keepalives. The imap process doesn't send them either. */
		imap_client_add_inactivity_timeout(client);
	}

	array_foreach_modifiable(&client->notifys, notify) {
		notify->io = io_add(notify->fd, IO_READ,
				    imap_client_input_notify, client);
	}
}

static int client_unhibernate_cmp(const void *p1, const void *p2)
{
	const struct imap_client *c1 = p1, *c2 = p2;
	time_t t1, t2;

	t1 = c1->move_back_start +
		(c1->input_pending ?
		 IMAP_CLIENT_MOVE_BACK_WITH_INPUT_TIMEOUT_SECS :
		 IMAP_CLIENT_MOVE_BACK_WITHOUT_INPUT_TIMEOUT_SECS);
	t2 = c2->move_back_start +
		(c2->input_pending ?
		 IMAP_CLIENT_MOVE_BACK_WITH_INPUT_TIMEOUT_SECS :
		 IMAP_CLIENT_MOVE_BACK_WITHOUT_INPUT_TIMEOUT_SECS);
	if (t1 < t2)
		return -1;
	if (t1 > t2)
		return 1;
	return 0;
}

static void imap_clients_unhibernate(void *context ATTR_UNUSED)
{
	struct priorityq_item *item;

	while ((item = priorityq_peek(unhibernate_queue)) != NULL) {
		struct imap_client *client = (struct imap_client *)item;

		if (!imap_client_try_move_back(client))
			return;
	}
	timeout_remove(&to_unhibernate);
}

static void imap_client_kick(struct imap_client *client, bool shutdown)
{
	o_stream_nsend_str(client->output,
			   "* BYE "MASTER_SERVICE_SHUTTING_DOWN_MSG".\r\n");
	imap_client_destroy(&client, shutdown ?
			    MASTER_SERVICE_SHUTTING_DOWN_MSG :
			    MASTER_SERVICE_USER_KICKED_MSG);
}

unsigned int imap_clients_kick(const char *user, const guid_128_t conn_guid)
{
	struct imap_client *client, *next;
	unsigned int count = 0;

	for (client = imap_clients; client != NULL; client = next) {
		next = client->next;
		if (strcmp(client->state.username, user) == 0 &&
		    (guid_128_is_empty(conn_guid) ||
		     guid_128_cmp(client->state.anvil_conn_guid, conn_guid) == 0)) {
			imap_client_kick(client, FALSE);
			count++;
		}
	}
	return count;
}

void imap_clients_init(void)
{
	unhibernate_queue = priorityq_init(client_unhibernate_cmp, 64);
	capability_table = str_table_init();
}

void imap_clients_deinit(void)
{
	while (imap_clients != NULL)
		imap_client_kick(imap_clients, TRUE);

	timeout_remove(&to_unhibernate);
	priorityq_deinit(&unhibernate_queue);
	str_table_deinit(&capability_table);
}
