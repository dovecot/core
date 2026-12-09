/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "str.h"
#include "istream.h"
#include "istream-crlf.h"
#include "ostream.h"
#include "imap-date.h"
#include "imap-util.h"
#include "imap-seqset.h"
#include "imap-quote.h"
#include "index-mail.h"
#include "mail-copy.h"
#include "mailbox-list-private.h"
#include "imapc-msgmap.h"
#include "imapc-storage.h"
#include "imapc-sync.h"
#include "imapc-mail.h"
#include "seq-set-builder.h"

struct imapc_save_context {
	struct mail_save_context ctx;

	struct imapc_mailbox *mbox;
	struct imapc_mailbox *src_mbox;
	struct mail_index_transaction *trans;

	int fd;
	char *temp_path;
	struct istream *input;

	uint32_t dest_uid_validity;
	ARRAY_TYPE(seq_range) dest_saved_uids;
	unsigned int save_count;

	bool failed:1;
	bool finished:1;
};

struct imapc_save_cmd_context {
	struct imapc_save_context *ctx;
	int ret;
};

#define IMAPC_SAVECTX(s)	container_of(s, struct imapc_save_context, ctx)
#define IMAPC_SERVER_CMDLINE_MAX_LEN 	8000

void imapc_transaction_save_rollback(struct mail_save_context *_ctx);
static void imapc_mail_copy_bulk_flush(struct imapc_mailbox *mbox);
static bool imapc_is_mail_expunged(struct imapc_mailbox *mbox, uint32_t uid);

struct mail_save_context *
imapc_save_alloc(struct mailbox_transaction_context *t)
{
	struct imapc_mailbox *mbox = IMAPC_MAILBOX(t->box);
	struct imapc_save_context *ctx;

	i_assert((t->flags & MAILBOX_TRANSACTION_FLAG_EXTERNAL) != 0);

	if (t->save_ctx == NULL) {
		ctx = i_new(struct imapc_save_context, 1);
		ctx->ctx.transaction = t;
		ctx->mbox = mbox;
		ctx->src_mbox = NULL;
		ctx->trans = t->itrans;
		ctx->fd = -1;
		t->save_ctx = &ctx->ctx;
	}
	return t->save_ctx;
}

int imapc_save_begin(struct mail_save_context *_ctx, struct istream *input)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);
	const char *path;

	i_assert(ctx->fd == -1);

	if (imapc_storage_client_handle_auth_failure(ctx->mbox->storage->client))
		return -1;

	ctx->fd = imapc_client_create_temp_fd(ctx->mbox->storage->client->client,
					      &path);
	if (ctx->fd == -1) {
		mail_set_critical(_ctx->dest_mail,
				  "Couldn't create temp file %s", path);
		ctx->failed = TRUE;
		return -1;
	}
	/* we may not know the size of the input, or be sure that it contains
	   only CRLFs. so we'll always first write the mail to a temp file and
	   upload it from there to remote server. */
	ctx->finished = FALSE;
	ctx->temp_path = i_strdup(path);
	ctx->input = i_stream_create_crlf(input);
	_ctx->data.output = o_stream_create_fd_file(ctx->fd, 0, FALSE);
	o_stream_cork(_ctx->data.output);
	return 0;
}

int imapc_save_continue(struct mail_save_context *_ctx)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);

	if (ctx->failed)
		return -1;

	if (index_storage_save_continue(_ctx, ctx->input, NULL) < 0) {
		ctx->failed = TRUE;
		return -1;
	}
	return 0;
}

static void imapc_save_appenduid(struct imapc_save_context *ctx,
				 const struct imapc_command_reply *reply,
				 uint32_t *uid_r)
{
	const char *const *args;
	uint32_t uid_validity, dest_uid;

	*uid_r = 0;

	/* <uidvalidity> <dest uid-set> */
	args = t_strsplit(reply->resp_text_value, " ");
	if (str_array_length(args) != 2)
		return;

	if (str_to_uint32(args[0], &uid_validity) < 0)
		return;
	if (ctx->dest_uid_validity == 0)
		ctx->dest_uid_validity = uid_validity;
	else if (ctx->dest_uid_validity != uid_validity)
		return;

	if (str_to_uint32(args[1], &dest_uid) == 0) {
		seq_range_array_add_with_init(&ctx->dest_saved_uids,
					      32, dest_uid);
		*uid_r = dest_uid;
	}
}

static void
imapc_save_add_to_index(struct imapc_save_context *ctx, uint32_t uid)
{
	struct mail *_mail = ctx->ctx.dest_mail;
	struct index_mail *imail = INDEX_MAIL(_mail);
	uint32_t seq;

	/* we'll temporarily append messages and at commit time expunge
	   them all, since we can't guarantee that no one else has saved
	   messages to remote server during our transaction */
	mail_index_append(ctx->trans, uid, &seq);
	mail_set_seq_saving(_mail, seq);
	imail->data.no_caching = TRUE;
	imail->data.forced_no_caching = TRUE;

	if (ctx->fd != -1) {
		struct imapc_mail *imapc_mail = IMAPC_MAIL(_mail);
		imail->data.stream = i_stream_create_fd_autoclose(&ctx->fd, 0);
		imapc_mail->header_fetched = TRUE;
		imapc_mail->body_fetched = TRUE;
		/* The saved stream wasn't actually read, but it needs to be
		   set accessed to avoid assert-crash. */
		_mail->mail_stream_accessed = TRUE;
		imapc_mail_init_stream(imapc_mail);
	}

	ctx->save_count++;
}

static void imapc_save_callback(const struct imapc_command_reply *reply,
				void *context)
{
	struct imapc_save_cmd_context *ctx = context;
	uint32_t uid = 0;

	if (reply->state == IMAPC_COMMAND_STATE_OK) {
		if (reply->resp_text_key != NULL &&
		    strcasecmp(reply->resp_text_key, "APPENDUID") == 0)
			imapc_save_appenduid(ctx->ctx, reply, &uid);
		imapc_save_add_to_index(ctx->ctx, uid);
		ctx->ret = 0;
	} else if (imapc_storage_client_handle_auth_failure(ctx->ctx->mbox->storage->client)) {
		ctx->ret = -1;
	} else if (reply->state == IMAPC_COMMAND_STATE_NO) {
		imapc_copy_error_from_reply(ctx->ctx->mbox->storage,
					    MAIL_ERROR_PARAMS, reply);
		ctx->ret = -1;
	} else {
		mailbox_set_critical(&ctx->ctx->mbox->box,
			"imapc: APPEND failed: %s", reply->text_full);
		ctx->ret = -1;
	}
	imapc_client_stop(ctx->ctx->mbox->storage->client->client);
}

static void
imapc_save_noop_callback(const struct imapc_command_reply *reply ATTR_UNUSED,
			 void *context)
{
	struct imapc_save_cmd_context *ctx = context;

	/* we don't really care about the reply */
	ctx->ret = 0;
	imapc_client_stop(ctx->ctx->mbox->storage->client->client);
}

static void
imapc_append_keywords(string_t *str, struct mail_keywords *kw)
{
	const ARRAY_TYPE(keywords) *kw_arr;
	const char *kw_str;
	unsigned int i;

	kw_arr = mail_index_get_keywords(kw->index);
	for (i = 0; i < kw->count; i++) {
		kw_str = array_idx_elem(kw_arr, kw->idx[i]);
		if (str_len(str) > 1)
			str_append_c(str, ' ');
		str_append(str, kw_str);
	}
}

static int imapc_save_append(struct imapc_save_context *ctx)
{
	struct mail_save_context *_ctx = &ctx->ctx;
	struct mail_save_data *mdata = &_ctx->data;
	struct imapc_command *cmd;
	struct imapc_save_cmd_context sctx;
	struct istream *input;
	const char *flags = "", *internaldate = "";

	if (mdata->flags != 0 || mdata->keywords != NULL) {
		string_t *str = t_str_new(64);

		str_append(str, " (");
		imap_write_flags(str, mdata->flags & ENUM_NEGATE(MAIL_RECENT),
				 NULL);
		if (mdata->keywords != NULL)
			imapc_append_keywords(str, mdata->keywords);
		str_append_c(str, ')');
		flags = str_c(str);
	}
	if (mdata->received_date != (time_t)-1) {
		internaldate = t_strdup_printf(" \"%s\"",
			imap_to_datetime(mdata->received_date));
	}

	ctx->mbox->exists_received = FALSE;

	input = i_stream_create_fd(ctx->fd, IO_BLOCK_SIZE);
	sctx.ctx = ctx;
	sctx.ret = -2;
	cmd = imapc_client_cmd(ctx->mbox->storage->client->client,
			       imapc_save_callback, &sctx);
	imapc_command_sendf(cmd, "APPEND %s%1s%1s %p",
		imapc_mailbox_get_remote_name(ctx->mbox),
		flags, internaldate, input);
	i_stream_unref(&input);
	while (sctx.ret == -2)
		imapc_mailbox_run(ctx->mbox);

	if (sctx.ret == 0 && ctx->mbox->selected &&
	    !ctx->mbox->exists_received) {
		/* e.g. Courier doesn't send EXISTS reply before the tagged
		   APPEND reply. That isn't exactly required by the IMAP RFC,
		   but it makes the behavior better. See if NOOP finds
		   the mail. */
		sctx.ret = -2;
		cmd = imapc_client_cmd(ctx->mbox->storage->client->client,
				       imapc_save_noop_callback, &sctx);
		imapc_command_set_flags(cmd, IMAPC_COMMAND_FLAG_RETRIABLE);
		imapc_command_send(cmd, "NOOP");
		while (sctx.ret == -2)
			imapc_mailbox_run(ctx->mbox);
	}
	return sctx.ret;
}

int imapc_save_finish(struct mail_save_context *_ctx)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);
	struct mail_storage *storage = _ctx->transaction->box->storage;

	ctx->finished = TRUE;

	if (!ctx->failed) {
		if (o_stream_finish(_ctx->data.output) < 0) {
			if (!mail_storage_set_error_from_errno(storage)) {
				mail_set_critical(_ctx->dest_mail,
					"write(%s) failed: %s", ctx->temp_path,
					o_stream_get_error(_ctx->data.output));
			}
			ctx->failed = TRUE;
		}
	}

	if (!ctx->failed) {
		if (imapc_save_append(ctx) < 0)
			ctx->failed = TRUE;
	}

	o_stream_unref(&_ctx->data.output);
	i_stream_unref(&ctx->input);
	i_close_fd_path(&ctx->fd, ctx->temp_path);
	i_free(ctx->temp_path);
	index_save_context_free(_ctx);
	return ctx->failed ? -1 : 0;
}

void imapc_save_cancel(struct mail_save_context *_ctx)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);

	ctx->failed = TRUE;
	(void)imapc_transaction_save_commit_pre(_ctx);
	(void)imapc_save_finish(_ctx);
}

static void imapc_copy_bulk_finish(struct imapc_save_context *ctx)
{
	while (ctx->src_mbox != NULL && ctx->src_mbox->pending_copy_request != NULL)
		imapc_mailbox_run_nofetch(ctx->src_mbox);
}

int imapc_transaction_save_commit_pre(struct mail_save_context *_ctx)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);
	struct mail_transaction_commit_changes *changes =
		_ctx->transaction->changes;
	uint32_t i, last_seq;

	i_assert(ctx->finished || ctx->failed);

	/* expunge all added messages from index before commit */
	last_seq = mail_index_view_get_messages_count(_ctx->transaction->view);
	if (last_seq == 0)
		return -1;
	for (i = 0; i < ctx->save_count; i++)
		mail_index_expunge(ctx->trans, last_seq - i);

	/* Return the saved UIDs only if all of them are known. The server
	   may have returned COPYUID or APPENDUID only for some of the mails,
	   or overlapping UIDs. */
	if (!ctx->failed && array_is_created(&ctx->dest_saved_uids) &&
	    seq_range_count(&ctx->dest_saved_uids) == ctx->save_count) {
		changes->uid_validity = ctx->dest_uid_validity;
		array_append_array(&changes->saved_uids, &ctx->dest_saved_uids);
	}
	return 0;
}

int imapc_transaction_save_commit(struct mailbox_transaction_context *t)
{
       struct imapc_save_context *ctx = NULL;
       struct imapc_mailbox *src_mbox = NULL;

       if (t->save_ctx != NULL) {
               ctx = IMAPC_SAVECTX(t->save_ctx);
               src_mbox = ctx->src_mbox;
       }

       if (src_mbox != NULL && src_mbox->pending_copy_request != NULL) {
	       /* If there is still a copy command to send flush it now */
	       imapc_mail_copy_bulk_flush(src_mbox);
	       imapc_copy_bulk_finish(ctx);
       }

       if (ctx != NULL)
	       return ctx->failed ? -1 : 0;
       return 0;
}

void imapc_transaction_save_commit_post(struct mail_save_context *_ctx,
					struct mail_index_transaction_commit_result *result ATTR_UNUSED)
{
	imapc_transaction_save_rollback(_ctx);
}

struct imapc_save_rollback_context {
	struct imapc_save_context *ctx;
	const char *cmd_name;
	int ret;
};

static void
imapc_save_rollback_callback(const struct imapc_command_reply *reply,
			     void *context)
{
	struct imapc_save_rollback_context *rctx = context;

	if (reply->state == IMAPC_COMMAND_STATE_OK)
		rctx->ret = 0;
	else {
		/* Can't do much about a failure here */
		e_error(rctx->ctx->mbox->box.event,
			"imapc: %s failed while rolling back saved mails: %s",
			rctx->cmd_name, reply->text_full);
		rctx->ret = -1;
	}
	imapc_client_stop(rctx->ctx->mbox->storage->client->client);
}

static struct imapc_command *
imapc_save_rollback_cmd(struct imapc_save_rollback_context *rctx,
			struct imapc_client_mailbox *client_box,
			const char *cmd_name)
{
	rctx->cmd_name = cmd_name;
	rctx->ret = -2;
	return imapc_client_mailbox_cmd(client_box,
					imapc_save_rollback_callback, rctx);
}

static int imapc_save_rollback_wait(struct imapc_save_rollback_context *rctx)
{
	while (rctx->ret == -2)
		imapc_client_run(rctx->ctx->mbox->storage->client->client);
	return rctx->ret;
}

static int
imapc_save_rollback_expunge_uids(struct imapc_save_rollback_context *rctx,
				 struct imapc_client_mailbox *client_box,
				 const char *uids)
{
	struct imapc_command *cmd;

	cmd = imapc_save_rollback_cmd(rctx, client_box, "UID STORE");
	imapc_command_sendf(cmd, "UID STORE %1s +FLAGS (\\Deleted)", uids);
	if (imapc_save_rollback_wait(rctx) < 0)
		return -1;

	cmd = imapc_save_rollback_cmd(rctx, client_box, "UID EXPUNGE");
	imapc_command_sendf(cmd, "UID EXPUNGE %1s", uids);
	return imapc_save_rollback_wait(rctx);
}

static void
imapc_rollback_send_expunge(struct imapc_save_context *ctx)
{
	struct imapc_save_rollback_context rctx = { .ctx = ctx };
	struct imapc_client_mailbox *client_box;
	struct imapc_command *cmd;
	string_t *uids_str;
	struct seqset_builder *seqset_builder;
	struct seq_range_iter iter;
	unsigned int i = 0;
	uint32_t uid, uid_validity = 0;
	int ret;

	if (!array_not_empty(&ctx->dest_saved_uids))
		return;

	/* The saved mails are expunged from the destination mailbox. It's
	   opened only for saving, so it's not selected. Select it in a
	   separate temporary mailbox. */
	client_box = imapc_client_mailbox_open(ctx->mbox->storage->client->client,
					       mailbox_get_name(&ctx->mbox->box),
					       NULL);
	cmd = imapc_save_rollback_cmd(&rctx, client_box, "SELECT");
	imapc_command_set_flags(cmd, IMAPC_COMMAND_FLAG_SELECT);
	imapc_command_sendf(cmd, "SELECT %s",
			    imapc_mailbox_get_remote_name(ctx->mbox));
	ctx->mbox->storage->cur_select_uid_validity = &uid_validity;
	ret = imapc_save_rollback_wait(&rctx);
	ctx->mbox->storage->cur_select_uid_validity = NULL;
	if (ret == 0 && uid_validity == 0) {
		e_error(ctx->mbox->box.event,
			"imapc: Not rolling back saved mails: "
			"SELECT didn't return UIDVALIDITY");
		ret = -1;
	} else if (ret == 0 && uid_validity != ctx->dest_uid_validity) {
		/* The mailbox was deleted and recreated, so the saved UIDs
		   are now different mails. */
		e_error(ctx->mbox->box.event,
			"imapc: Not rolling back saved mails: "
			"UIDVALIDITY changed from %u to %u",
			ctx->dest_uid_validity, uid_validity);
		ret = -1;
	}

	uids_str = t_str_new(128);
	seqset_builder = seqset_builder_init(uids_str);
	seq_range_array_iter_init(&iter, &ctx->dest_saved_uids);

	/* Iterate over all uids that must be rolled back */
	while (ret == 0 && seq_range_array_iter_nth(&iter, i++, &uid)) {
		/* Try to add the to the seqset builder while respecting
		   the maximum length of IMAPC_SERVER_CMDLINE_MAX_LEN. */
		if (!seqset_builder_try_add(seqset_builder,
					    IMAPC_SERVER_CMDLINE_MAX_LEN -
					    strlen("UID STORE  +FLAGS (\\Deleted)"),
					    uid)) {
			/* Maximum length is reached send the rollback
			   and wait for it to be finished. */
			seqset_builder_deinit(&seqset_builder);
			ret = imapc_save_rollback_expunge_uids(&rctx, client_box,
							       str_c(uids_str));

			/* Truncate the uids_str and create a new
			   seqset_builder for the next command */
			str_truncate(uids_str, 0);
			seqset_builder = seqset_builder_init(uids_str);
			/* Make sure the current uid which is part of
			   the next uid_str */
			seqset_builder_add(seqset_builder, uid);
		}
	}
	seqset_builder_deinit(&seqset_builder);
	if (ret == 0 && str_len(uids_str) > 0) {
		(void)imapc_save_rollback_expunge_uids(&rctx, client_box,
						       str_c(uids_str));
	}
	imapc_client_mailbox_close(&client_box);
}

static void imapc_copy_request_free(struct imapc_copy_request **_request)
{
	struct imapc_copy_request *request = *_request;

	i_assert(request != NULL);
	*_request = NULL;
	if (request->uidset_builder != NULL)
		seqset_builder_deinit(&request->uidset_builder);
	array_free(&request->uids);
	i_free(request);
}

static void imapc_copy_bulk_ctx_deinit(struct imapc_save_context *ctx)
{
	/* Clean up the pending copy and the context attached to it */
	str_truncate(ctx->src_mbox->pending_copy_cmd, 0);
	i_free(ctx->src_mbox->copy_dest_box);
}

void imapc_transaction_save_rollback(struct mail_save_context *_ctx)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);

       if ((ctx->src_mbox != NULL && ctx->src_mbox->pending_copy_request != NULL) ||
	   !ctx->finished) {
	       /* There is still a pending copy which should not be send
		  as rollback() is called or the transaction has not yet
		  finished and rollback is called */
	       ctx->failed = TRUE;
	       (void)imapc_transaction_save_commit_pre(_ctx);

	       i_assert(ctx->finished || ctx->src_mbox != NULL);
	       /* Clean up the pending copy and the context attached to it */
	       if (ctx->src_mbox != NULL) {
		       if (ctx->src_mbox->pending_copy_request != NULL)
			       imapc_copy_request_free(&ctx->src_mbox->pending_copy_request);
		       imapc_copy_bulk_ctx_deinit(ctx);
		       imapc_client_stop(ctx->src_mbox->storage->client->client);
	       }
       }

	/* Expunge the already copied or appended mails from the remote
	   server */
	if (ctx->failed && array_is_created(&ctx->dest_saved_uids))
		imapc_rollback_send_expunge(ctx);

	if (ctx->finished || ctx->failed) {
		array_free(&ctx->dest_saved_uids);
		i_free(ctx);
	}
}

static bool imapc_save_copyuid(struct imapc_save_context *ctx,
			       const struct imapc_command_reply *reply,
			       unsigned int requested_count,
			       unsigned int *uid_count_r)
{
	ARRAY_TYPE(seq_range) dest_uidset, source_uidset;
	const char *const *args;
	unsigned int count;
	uint32_t uid_validity;

	*uid_count_r = 0;

	/* <uidvalidity> <source uid-set> <dest uid-set> */
	args = t_strsplit(reply->resp_text_value, " ");
	if (str_array_length(args) != 3)
		return FALSE;

	if (str_to_uint32(args[0], &uid_validity) < 0)
		return FALSE;

	t_array_init(&source_uidset, 8);
	t_array_init(&dest_uidset, 8);

	if (imap_seq_set_nostar_parse(args[1], &source_uidset) < 0)
		return FALSE;
	if (imap_seq_set_nostar_parse(args[2], &dest_uidset) < 0)
		return FALSE;

	/* Don't let the server make the rollback expunge more mails than
	   were requested to be copied. */
	count = seq_range_count(&dest_uidset);
	if (count > requested_count)
		return FALSE;

	if (ctx->dest_uid_validity == 0)
		ctx->dest_uid_validity = uid_validity;
	else if (ctx->dest_uid_validity != uid_validity)
		return FALSE;

	if (!array_is_created(&ctx->dest_saved_uids))
		i_array_init(&ctx->dest_saved_uids, 8);

	seq_range_array_merge(&ctx->dest_saved_uids, &dest_uidset);
	*uid_count_r = count;
	return TRUE;
}

static void imapc_copy_set_error(struct imapc_save_context *sctx,
				 const struct imapc_command_reply *reply)
{
	sctx->failed = TRUE;

	if (reply->state != IMAPC_COMMAND_STATE_BAD)
		imapc_copy_error_from_reply(sctx->mbox->storage,
					    MAIL_ERROR_PARAMS, reply);
	else
		mailbox_set_critical(&sctx->mbox->box,
				     "imapc: COPY failed: %s",
				     reply->text_full);
}

static void
imapc_copy_simple_callback(const struct imapc_command_reply *reply,
			   void *context)
{
	struct imapc_save_cmd_context *ctx = context;

	if (reply->state == IMAPC_COMMAND_STATE_OK) {
		/* COPYUID is a UIDPLUS response code. Ignore it, since UIDPLUS
		   isn't advertised or it's disabled by imapc_features. */
		imapc_save_add_to_index(ctx->ctx, 0);
		ctx->ret = 0;
	} else if (reply->state == IMAPC_COMMAND_STATE_NO) {
		imapc_copy_error_from_reply(ctx->ctx->mbox->storage,
					    MAIL_ERROR_PARAMS, reply);
		ctx->ret = -1;
	} else {
		mailbox_set_critical(&ctx->ctx->mbox->box,
			"imapc: COPY failed: %s", reply->text_full);
		ctx->ret = -1;
	}
	imapc_client_stop(ctx->ctx->mbox->storage->client->client);
}

static int
imapc_copy_simple(struct mail_save_context *_ctx, struct mail *mail)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);
	struct mailbox_transaction_context *_t = _ctx->transaction;
	struct imapc_save_cmd_context sctx;
	struct imapc_command *cmd;

	sctx.ret = -2;
	sctx.ctx = ctx;
	cmd = imapc_client_mailbox_cmd(ctx->src_mbox->client_box,
				       imapc_copy_simple_callback,
				       &sctx);
	imapc_command_sendf(cmd, "UID COPY %u %s", mail->uid, _t->box->name);
	while (sctx.ret == -2)
		imapc_mailbox_run(ctx->src_mbox);
	ctx->finished = TRUE;
	return sctx.ret;
}

static void imapc_copy_bulk_callback(const struct imapc_command_reply *reply,
				     void *context)
{
	struct imapc_copy_request *request = context;
	struct imapc_save_context *ctx = request->sctx;
	struct imapc_mailbox *mbox = ctx->src_mbox;
	unsigned int requested_count = seq_range_count(&request->uids);
	unsigned int uid_count;

	i_assert(mbox != NULL);
	i_assert(request == mbox->pending_copy_request);

	/* Check the reply state and add uid's to index and
	   dest_saved_uids. */
	if (ctx->failed) {
		/* If the saving already failed try to find UIDs already
		   copied from the reply so that rollback can expunge
		   them. A failed UID COPY copies nothing, so only an OK
		   reply is used. The rollback is done later by the
		   transaction commit or rollback. It can't be done here,
		   because it would free the save context and the copy
		   request, and it would run the ioloop while it's already
		   running. */
		if (reply->state == IMAPC_COMMAND_STATE_OK &&
		    null_strcasecmp(reply->resp_text_key, "COPYUID") == 0) {
			(void)imapc_save_copyuid(ctx, reply, requested_count,
						 &uid_count);
		}
	} else if (reply->state == IMAPC_COMMAND_STATE_OK) {
		if (null_strcasecmp(reply->resp_text_key, "COPYUID") == 0 &&
		    imapc_save_copyuid(ctx, reply, requested_count,
				       &uid_count) &&
		    uid_count != requested_count) {
			/* UID COPY silently skips UIDs that were expunged in
			   the remote server before we saw the EXPUNGE.
			   imapc_mail_copy_bulk_flush() should normally
			   prevent this, except with
			   imapc_features=no-msn-updates. The copied mails are
			   expunged by the rollback, which requires the "t"
			   and "e" rights in the remote mailbox. */
			ctx->failed = TRUE;
			mail_storage_set_error(ctx->mbox->box.storage,
				MAIL_ERROR_EXPUNGED,
				"Some of the requested messages no longer exist.");
		} else {
			/* All mails were copied. Without a usable COPYUID
			   (e.g. no read right in the remote mailbox) the saved
			   UIDs are unknown, and
			   imapc_transaction_save_commit_pre() returns none.
			   This also accepts an OK where the server copied
			   nothing, because it can't be told apart. */
			ctx->finished = TRUE;
		}
	} else {
		imapc_copy_set_error(ctx, reply);
	}

	imapc_copy_request_free(&mbox->pending_copy_request);
	imapc_client_stop(mbox->storage->client->client);
}

static bool
imapc_copy_uids_exist(struct imapc_mailbox *mbox,
		      const ARRAY_TYPE(seq_range) *uids)
{
	struct imapc_msgmap *msgmap =
		imapc_client_mailbox_get_msgmap(mbox->client_box);
	struct seq_range_iter iter;
	unsigned int n = 0;
	uint32_t uid, rseq;

	seq_range_array_iter_init(&iter, uids);
	while (seq_range_array_iter_nth(&iter, n++, &uid)) {
		if (imapc_is_mail_expunged(mbox, uid) ||
		    !imapc_msgmap_uid_to_rseq(msgmap, uid, &rseq))
			return FALSE;
	}
	return TRUE;
}

static void imapc_mail_copy_bulk_flush(struct imapc_mailbox *mbox)
{
	struct imapc_copy_request *request = mbox->pending_copy_request;
	struct imapc_save_context *ctx;
	struct imapc_command *cmd;

	i_assert(request != NULL);
	i_assert(mbox->client_box != NULL);
	ctx = request->sctx;

	/* UID COPY silently skips UIDs that the server has already expunged.
	   Wait for the pending commands (especially IDLE) to finish, so all
	   the EXPUNGEs the server sent before the UID COPY are seen. Then
	   none of the UIDs can be missing from the server's view. */
	imapc_client_mailbox_wait_commands(mbox->client_box);
	/* If the mailbox is no longer opened, send the COPY anyway so it
	   fails with the disconnection error. */
	if (imapc_client_mailbox_is_opened(mbox->client_box) &&
	    !imapc_copy_uids_exist(mbox, &request->uids)) {
		mail_storage_set_error(ctx->mbox->box.storage,
				       MAIL_ERROR_EXPUNGED,
				       "Some of the requested messages no longer exist.");
		ctx->failed = TRUE;
		imapc_copy_request_free(&mbox->pending_copy_request);
		imapc_copy_bulk_ctx_deinit(ctx);
		return;
	}

	cmd = imapc_client_mailbox_cmd(mbox->client_box,
				       imapc_copy_bulk_callback,
				       mbox->pending_copy_request);

	seqset_builder_deinit(&mbox->pending_copy_request->uidset_builder);

	str_append(mbox->pending_copy_cmd, " ");
	imap_append_astring(mbox->pending_copy_cmd, mbox->copy_dest_box, 0);

	imapc_command_send(cmd, str_c(mbox->pending_copy_cmd));

	imapc_copy_bulk_ctx_deinit(ctx);
}

static bool
imapc_mail_copy_bulk_try_merge(struct imapc_mailbox *mbox, uint32_t uid,
			       const char *box)
{
	i_assert(str_begins_with(str_c(mbox->pending_copy_cmd), "UID COPY "));

	if (strcmp(box, mbox->copy_dest_box) != 0) {
		/* Not the same mailbox merging not possible */
		return FALSE;
	}
	if (!seqset_builder_try_add(mbox->pending_copy_request->uidset_builder,
				    IMAPC_SERVER_CMDLINE_MAX_LEN, uid))
		return FALSE;
	seq_range_array_add(&mbox->pending_copy_request->uids, uid);
	return TRUE;
}

static void
imapc_mail_copy_bulk_delayed_send_or_merge(struct imapc_save_context *ctx,
					   uint32_t uid,
					   const char *box)
{
	struct imapc_mailbox *mbox = ctx->src_mbox;

	if (mbox->pending_copy_request != NULL &&
	    !imapc_mail_copy_bulk_try_merge(mbox, uid, box)) {
		/* send the previous COPY and create new one after
		   waiting for this one to be finished. */
		imapc_mail_copy_bulk_flush(mbox);
		imapc_copy_bulk_finish(ctx);
	}
	if (mbox->pending_copy_request == NULL) {
		mbox->pending_copy_request =
			i_new(struct imapc_copy_request, 1);
		str_printfa(mbox->pending_copy_cmd, "UID COPY ");
		mbox->pending_copy_request->uidset_builder =
			seqset_builder_init(mbox->pending_copy_cmd);
		seqset_builder_add(mbox->pending_copy_request->uidset_builder,
				   uid);
		i_array_init(&mbox->pending_copy_request->uids, 8);
		seq_range_array_add(&mbox->pending_copy_request->uids, uid);
		mbox->copy_dest_box = i_strdup(box);
	} else {
		i_assert(mbox->pending_copy_request->sctx == ctx);
	}
	mbox->pending_copy_request->sctx = ctx;
}

static int
imapc_copy_bulk(struct imapc_save_context *ctx, struct mail *mail)
{
	struct imapc_mailbox *mbox = IMAPC_MAILBOX(ctx->ctx.transaction->box);

	imapc_mail_copy_bulk_delayed_send_or_merge(ctx, mail->uid,
						   imapc_mailbox_get_remote_name(mbox));
	imapc_save_add_to_index(ctx, 0);

	return ctx->failed ? -1 : 0;
}

static bool imapc_is_mail_expunged(struct imapc_mailbox *mbox, uint32_t uid)
{
	if (array_is_created(&mbox->delayed_expunged_uids) &&
	    seq_range_exists(&mbox->delayed_expunged_uids, uid))
		return TRUE;
	if (mbox->delayed_sync_trans == NULL)
		return FALSE;

	struct mail_index_view *view =
		mail_index_transaction_get_view(mbox->delayed_sync_trans);
	uint32_t seq;
	return mail_index_lookup_seq(view, uid, &seq) &&
		mail_index_transaction_is_expunged(mbox->delayed_sync_trans, seq);
}

int imapc_copy(struct mail_save_context *_ctx, struct mail *mail)
{
	struct imapc_save_context *ctx = IMAPC_SAVECTX(_ctx);
	struct mailbox_transaction_context *_t = _ctx->transaction;
	struct imapc_msgmap *src_msgmap;
	uint32_t rseq;
	int ret;

	i_assert((_t->flags & MAILBOX_TRANSACTION_FLAG_EXTERNAL) != 0);

	if (_t->box->storage == mail->box->storage) {
		/* Currently we don't support copying mails from multiple
		   different source mailboxes within the same transaction. */
		i_assert(ctx->src_mbox == NULL || &ctx->src_mbox->box == mail->box);
		ctx->src_mbox = IMAPC_MAILBOX(mail->box);
		if (!mail->expunged &&
		    imapc_is_mail_expunged(ctx->src_mbox, mail->uid))
			mail_set_expunged(mail);
		/* same server, we can use COPY for the mail */
		src_msgmap =
			imapc_client_mailbox_get_msgmap(ctx->src_mbox->client_box);
		if (mail->expunged ||
		    !imapc_msgmap_uid_to_rseq(src_msgmap, mail->uid, &rseq)) {
			mail_storage_set_error(mail->box->storage,
					       MAIL_ERROR_EXPUNGED,
					       "Some of the requested messages no longer exist.");
			ctx->finished = TRUE;
			index_save_context_free(_ctx);
			return -1;
		}
		/* Mail has not been expunged and can be copied. */
		if (ctx->mbox->capabilities == 0) {
			/* The destination mailbox has not yet been selected
			   so the capabilities are unknown */
			if (imapc_client_get_capabilities(ctx->mbox->storage->client->client,
						      &ctx->mbox->capabilities) < 0) {
				mail_storage_set_error(mail->box->storage,
						       MAIL_ERROR_UNAVAILABLE,
						       "Failed to determine capabilities for mailbox.");
				ctx->finished = TRUE;
				index_save_context_free(_ctx);
				return -1;
			}
		}
		if ((ctx->mbox->capabilities & IMAPC_CAPABILITY_UIDPLUS) != 0)
			ret = imapc_copy_bulk(ctx, mail);
		else
			ret = imapc_copy_simple(_ctx, mail);
		index_save_context_free(_ctx);
		return ret;
	}
	return mail_storage_copy(_ctx, mail);
}
