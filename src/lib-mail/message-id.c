/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "str.h"
#include "rfc822-parser.h"
#include "message-id.h"

/* Switch to indexed O(N) comment/state memoization once unindexed slow-path
   scanning has consumed this many bytes within a single message_id_get_next()
   call. Normal valid slow-path headers stay allocation-free and avoid calling
   strlen() on the remaining input. */
#define MSGID_SLOW_INDEX_THRESHOLD 256

enum msgid_scan_state {
	MSGID_STATE_LEADING_LWSP	= 1U << 0,
	MSGID_STATE_LOCAL_ATOM		= 1U << 1,
	MSGID_STATE_LOCAL_AFTER_ATOM	= 1U << 2,
	MSGID_STATE_AFTER_LOCAL		= 1U << 3,
	MSGID_STATE_BEFORE_DOMAIN	= 1U << 4,
	MSGID_STATE_DOMAIN_ATOM		= 1U << 5,
	MSGID_STATE_DOMAIN_AFTER_ATOM	= 1U << 6,
	MSGID_STATE_AFTER_DOMAIN	= 1U << 7,
};

struct msgid_scan_ctx {
	const unsigned char *base;
	const unsigned char *end;
	const unsigned char *str_end;
	/* 1-based offset right after matching ')' for each '(' in [base, end),
	   or 0 if unclosed. */
	size_t *match_rparen;
	/* Bitmask of enum msgid_scan_state values already visited at each
	   offset in [base, end). */
	uint8_t *failed_states;
};

static void msgid_scan_ctx_deinit(struct msgid_scan_ctx *ctx)
{
	i_free(ctx->match_rparen);
	i_free(ctx->failed_states);
}

static bool
get_untokenized_msgid(const char *start, const unsigned char *end,
		      string_t *msgid)
{
	struct rfc822_parser_context parser;
	int ret;
	bool success = FALSE;

	str_truncate(msgid, 0);
	rfc822_parser_init(&parser, (const unsigned char *)start,
			   (size_t)(end - (const unsigned char *)start), NULL);

	/*
	   msg-id          = [CFWS] "<" id-left "@" id-right ">" [CFWS]
	   id-left         = dot-atom-text / no-fold-quote / obs-id-left
	   id-right        = dot-atom-text / no-fold-literal / obs-id-right
	   no-fold-quote   = DQUOTE *(qtext / quoted-pair) DQUOTE
	   no-fold-literal = "[" *(dtext / quoted-pair) "]"
	*/

	if (rfc822_skip_lwsp(&parser) > 0) {
		if (*parser.data == '"')
			ret = rfc822_parse_quoted_string(&parser, msgid);
		else
			ret = rfc822_parse_dot_atom(&parser, msgid);
		if (ret > 0 && *parser.data == '@') {
			str_append_c(msgid, '@');
			if (rfc822_parse_domain(&parser, msgid) > 0 &&
			    *parser.data == '>') {
				success = TRUE;
			}
		}
	}
	rfc822_parser_deinit(&parser);
	return success;
}

static const unsigned char *
msgid_find_last_byte(const unsigned char *start, const unsigned char *end,
		     unsigned char chr)
{
	for (const unsigned char *p = end; p > start; ) {
		p--;
		if (*p == chr)
			return p;
	}
	return NULL;
}

static size_t *
msgid_build_match_rparen(const unsigned char *base, size_t len)
{
	/* For every '(' in [base, base+len), store the 1-based offset right
	   after its matching ')' according to rfc822_skip_comment() nesting
	   and backslash rules, or 0 if unclosed. */
	size_t *match = i_new(size_t, len);
	ARRAY(size_t) stack;

	i_array_init(&stack, 32);
	for (size_t i = 0; i < len; i++) {
		if (base[i] == '\\') {
			if (i + 1 < len && base[i + 1] != '\r' &&
			    base[i + 1] != '\n' && base[i + 1] != '\0')
				i++;
		} else if (base[i] == '(') {
			array_push_back(&stack, &i);
		} else if (base[i] == ')') {
			if (array_count(&stack) > 0) {
				const size_t *open_p = array_back(&stack);
				size_t open_idx = *open_p;
				array_pop_back(&stack);
				match[open_idx] = i + 1;
			}
		}
	}
	array_free(&stack);
	return match;
}

static bool
msgid_scan_ctx_init(struct msgid_scan_ctx *ctx, const unsigned char *base)
{
	ctx->base = base;
	ctx->str_end = base + strlen((const char *)base);

	const unsigned char *last_gt =
		msgid_find_last_byte(base, ctx->str_end, '>');
	if (last_gt == NULL) {
		/* No closing '>' anywhere in the rest of the input; no valid
		   msg-id can exist. */
		return FALSE;
	}
	ctx->end = last_gt + 1;
	size_t len = (size_t)(ctx->end - ctx->base);
	ctx->failed_states = i_new(uint8_t, len);
	if (memchr(ctx->base, '(', len) != NULL)
		ctx->match_rparen = msgid_build_match_rparen(ctx->base, len);
	return TRUE;
}

static inline bool
msgid_scan_visit(struct msgid_scan_ctx *ctx, const unsigned char *p,
		 uint8_t state_bit)
{
	if (ctx->failed_states == NULL)
		return TRUE;
	i_assert(p >= ctx->base && p < ctx->end);
	size_t idx = (size_t)(p - ctx->base);
	if ((ctx->failed_states[idx] & state_bit) != 0)
		return FALSE;
	ctx->failed_states[idx] |= state_bit;
	return TRUE;
}

static bool
msgid_scan_lwsp(struct msgid_scan_ctx *ctx, const unsigned char **p_r,
		uint8_t state_bit)
{
	const unsigned char *p = *p_r;

	while ((ctx->end == NULL || p < ctx->end) && *p != '\0') {
		if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
			if (!msgid_scan_visit(ctx, p, state_bit)) {
				*p_r = p;
				return FALSE;
			}
			p++;
			continue;
		}
		if (*p != '(')
			break;
		if (!msgid_scan_visit(ctx, p, state_bit)) {
			*p_r = p;
			return FALSE;
		}
		if (ctx->match_rparen != NULL) {
			i_assert(p >= ctx->base && p < ctx->end);
			size_t idx = (size_t)(p - ctx->base);
			size_t next_idx = ctx->match_rparen[idx];
			if (next_idx == 0) {
				*p_r = p;
				return FALSE;
			}
			p = ctx->base + next_idx;
		} else {
			unsigned int level = 1;
			p++;
			for (; (ctx->end == NULL || p < ctx->end) &&
			       *p != '\0'; p++) {
				if (*p == '(') {
					level++;
				} else if (*p == ')') {
					if (--level == 0) {
						p++;
						break;
					}
				} else if (*p == '\\') {
					p++;
					if ((ctx->end != NULL &&
					     p >= ctx->end) || *p == '\0') {
						*p_r = p;
						return FALSE;
					}
					if (*p == '\r' || *p == '\n')
						p--;
				}
			}
			if (level != 0) {
				*p_r = p;
				return FALSE;
			}
		}
	}
	*p_r = p;
	return (ctx->end == NULL || p < ctx->end) && *p != '\0';
}

static bool
msgid_scan_quoted_string(struct msgid_scan_ctx *ctx, const unsigned char **p_r)
{
	const unsigned char *p = *p_r;

	i_assert(*p == '"');
	p++;
	for (; (ctx->end == NULL || p < ctx->end) && *p != '\0'; p++) {
		if (*p == '"') {
			*p_r = p + 1;
			return TRUE;
		}
		if (*p == '\\') {
			p++;
			if ((ctx->end != NULL && p >= ctx->end) || *p == '\0') {
				*p_r = p;
				return FALSE;
			}
			if (*p == '\r' || *p == '\n')
				p--;
		}
	}
	*p_r = p;
	return FALSE;
}

static bool
msgid_scan_domain_literal(struct msgid_scan_ctx *ctx, const unsigned char **p_r)
{
	const unsigned char *p = *p_r;

	i_assert(*p == '[');
	p++;
	for (; (ctx->end == NULL || p < ctx->end) && *p != '\0'; p++) {
		if (*p == '[') {
			*p_r = p;
			return FALSE;
		}
		if (*p == ']') {
			*p_r = p + 1;
			return TRUE;
		}
		if (*p == '\\') {
			p++;
			if ((ctx->end != NULL && p >= ctx->end) || *p == '\0') {
				*p_r = p;
				return FALSE;
			}
			if (*p == '\r' || *p == '\n')
				p--;
		}
	}
	*p_r = p;
	return FALSE;
}

static bool
msgid_scan_dot_atom(struct msgid_scan_ctx *ctx, const unsigned char **p_r,
		    uint8_t atom_state, uint8_t after_atom_state)
{
	const unsigned char *p = *p_r;

	if ((ctx->end != NULL && p >= ctx->end) || !IS_ATEXT(*p))
		return FALSE;

	for (;;) {
		if (!IS_ATEXT(*p)) {
			*p_r = p;
			return FALSE;
		}
		if (!msgid_scan_visit(ctx, p, atom_state)) {
			*p_r = p;
			return FALSE;
		}
		p++;
		while ((ctx->end == NULL || p < ctx->end) && IS_ATEXT(*p)) {
			if (!msgid_scan_visit(ctx, p, atom_state)) {
				*p_r = p;
				return FALSE;
			}
			p++;
		}
		if ((ctx->end != NULL && p >= ctx->end) || *p == '\0') {
			*p_r = p;
			return FALSE;
		}
		if (!msgid_scan_lwsp(ctx, &p, after_atom_state)) {
			*p_r = p;
			return FALSE;
		}
		if (*p != '.') {
			*p_r = p;
			return TRUE;
		}
		if (!msgid_scan_visit(ctx, p, after_atom_state)) {
			*p_r = p;
			return FALSE;
		}
		p++;
		if (!msgid_scan_lwsp(ctx, &p, atom_state)) {
			*p_r = p;
			return FALSE;
		}
	}
}

static bool
msgid_scan_end(struct msgid_scan_ctx *ctx, const unsigned char *start,
	       const unsigned char **gt_r, size_t *scanned_r)
{
	const unsigned char *p = start;
	bool success = FALSE;

	if (!msgid_scan_lwsp(ctx, &p, MSGID_STATE_LEADING_LWSP))
		goto done;
	if (!msgid_scan_visit(ctx, p, MSGID_STATE_LEADING_LWSP))
		goto done;

	if (*p == '"') {
		if (!msgid_scan_quoted_string(ctx, &p))
			goto done;
		if (!msgid_scan_lwsp(ctx, &p, MSGID_STATE_AFTER_LOCAL))
			goto done;
	} else {
		if (!msgid_scan_dot_atom(ctx, &p, MSGID_STATE_LOCAL_ATOM,
					 MSGID_STATE_LOCAL_AFTER_ATOM))
			goto done;
	}

	if (!msgid_scan_visit(ctx, p, MSGID_STATE_AFTER_LOCAL))
		goto done;
	if (*p != '@')
		goto done;
	p++;

	if (!msgid_scan_lwsp(ctx, &p, MSGID_STATE_BEFORE_DOMAIN))
		goto done;
	if (!msgid_scan_visit(ctx, p, MSGID_STATE_BEFORE_DOMAIN))
		goto done;

	if (*p == '[') {
		if (!msgid_scan_domain_literal(ctx, &p))
			goto done;
		if (!msgid_scan_lwsp(ctx, &p, MSGID_STATE_AFTER_DOMAIN))
			goto done;
	} else {
		if (!msgid_scan_dot_atom(ctx, &p, MSGID_STATE_DOMAIN_ATOM,
					 MSGID_STATE_DOMAIN_AFTER_ATOM))
			goto done;
	}

	if (*p == '>') {
		*gt_r = p;
		success = TRUE;
	}
done:
	*scanned_r = (size_t)(p - start) + 1;
	return success;
}

static void strip_lwsp(char *str)
{
	/* @UNSAFE */
	char *dest;

	/* find the first lwsp */
	while (*str != ' ' && *str != '\t' && *str != '\r' && *str != '\n') {
		if (*str == '\0')
			return;
		str++;
	}

	for (dest = str; *str != '\0'; str++) {
		if (*str != ' ' && *str != '\t' && *str != '\r' && *str != '\n')
			*dest++ = *str;
	}
	*dest = '\0';
}

const char *message_id_get_next(const char **msgid_p)
{
	const char *msgid = *msgid_p;
	const char *p;
	struct msgid_scan_ctx ctx;
	size_t slow_scanned = 0;
	string_t *str = NULL;
	bool found_at;

	if (*msgid_p == NULL)
		return NULL;

	i_zero(&ctx);

	for (;;) {
		if (ctx.end != NULL && (const unsigned char *)msgid >= ctx.end) {
			*msgid_p = (const char *)ctx.str_end;
			msgid_scan_ctx_deinit(&ctx);
			return NULL;
		}

		/* skip until '<' */
		while (*msgid != '<') {
			if (*msgid == '\0') {
				*msgid_p = msgid;
				msgid_scan_ctx_deinit(&ctx);
				return NULL;
			}
			msgid++;
		}
		msgid++;

		/* check it through quickly to see if it's already normalized */
		p = msgid; found_at = FALSE;
		for (;; p++) {
			if ((unsigned char)*p >= 'A' && *p != '[') /* matches most */
				continue;

			if (*p == '<') {
				/* Unquoted/uncommented '<' cannot appear inside
				   an RFC 5322 msg-id; restart from the new '<'
				   so the fast scan stays strictly linear. */
				msgid = p + 1;
				found_at = FALSE;
				continue;
			}
			if (*p == '@')
				found_at = TRUE;
			if (*p == '>' || *p == '"' || *p == '(' || *p == '[')
				break;

			if (*p == '\0') {
				*msgid_p = p;
				msgid_scan_ctx_deinit(&ctx);
				return NULL;
			}
		}

		if (*p == '>') {
			*msgid_p = p+1;
			if (found_at) {
				char *s;

				s = p_strdup_until(unsafe_data_stack_pool,
						   msgid, p);
				strip_lwsp(s);
				msgid_scan_ctx_deinit(&ctx);
				return s;
			}
		} else {
			/* ok, do it the slow way */
			const unsigned char *up = (const unsigned char *)p;
			const unsigned char *gt_p = NULL;
			size_t scanned = 0;

			if (ctx.failed_states == NULL &&
			    slow_scanned >= MSGID_SLOW_INDEX_THRESHOLD &&
			    !msgid_scan_ctx_init(&ctx,
						 (const unsigned char *)msgid)) {
				*msgid_p = (const char *)ctx.str_end;
				msgid_scan_ctx_deinit(&ctx);
				return NULL;
			}
			if (ctx.end != NULL && up >= ctx.end) {
				*msgid_p = (const char *)ctx.str_end;
				msgid_scan_ctx_deinit(&ctx);
				return NULL;
			}

			if (msgid_scan_end(&ctx, (const unsigned char *)msgid,
					   &gt_p, &scanned)) {
				if (str == NULL) {
					/* allocate only once, so we don't leak
					   with multiple invalid message IDs */
					str = t_str_new(256);
				}
				if (get_untokenized_msgid(msgid, gt_p + 1, str)) {
					*msgid_p = (const char *)gt_p + 1;
					msgid_scan_ctx_deinit(&ctx);
					return str_c(str);
				}
			}

			if (ctx.failed_states == NULL)
				slow_scanned += scanned;

			/* Fast scan already confirmed there is no '<' in
			   [msgid, p], so advancing to p + 1 never skips any
			   candidate '<' while keeping fast scanning O(N). */
			*msgid_p = p + 1;
		}

		/* invalid message id, see if there's another valid one */
		msgid = *msgid_p;
	}
}
