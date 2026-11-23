/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "ioloop.h"
#include "hash.h"
#include "str.h"
#include "unichar.h"
#include "mail-index-view-private.h"
#include "mail-storage-hooks.h"
#include "mail-storage-private.h"
#include "mailbox-list-index-storage.h"
#include "mailbox-list-index-sync.h"

#define MAILBOX_LIST_INDEX_REFRESH_DELAY_MSECS 1000

/* dovecot.list.index.log doesn't have to be kept for that long. */
#define MAILBOX_LIST_INDEX_LOG_ROTATE_MIN_SIZE (8*1024)
#define MAILBOX_LIST_INDEX_LOG_ROTATE_MAX_SIZE (64*1024)
#define MAILBOX_LIST_INDEX_LOG_ROTATE_MIN_AGE_SECS (5*60)
#define MAILBOX_LIST_INDEX_LOG2_MAX_AGE_SECS (10*60)

static void mailbox_list_index_init_finish(struct mailbox_list *list);

struct mailbox_list_index_module mailbox_list_index_module =
	MODULE_CONTEXT_INIT(&mailbox_list_module_register);

void mailbox_list_index_set_index_error(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	mailbox_list_set_internal_error(list);
	mail_index_get_last_error(ilist->index, &ilist->index_error_code);
	mail_index_reset_error(ilist->index);
}

static void mailbox_list_index_init_pool(struct mailbox_list_index *ilist)
{
	ilist->mailbox_pool = pool_alloconly_create("mailbox list index", 4096);
	hash_table_create_direct(&ilist->mailbox_names, ilist->mailbox_pool, 0);
	hash_table_create_direct(&ilist->mailbox_hash, ilist->mailbox_pool, 0);
}

void mailbox_list_index_reset(struct mailbox_list_index *ilist)
{
	hash_table_destroy(&ilist->mailbox_names);
	hash_table_destroy(&ilist->mailbox_hash);
	hash_table_destroy(&ilist->mailbox_storage_name_hash);
	pool_unref(&ilist->mailbox_pool);

	ilist->mailbox_tree = NULL;
	ilist->highest_name_id = 0;
	ilist->sync_log_file_seq = 0;
	ilist->sync_log_file_offset = 0;

	mailbox_list_index_init_pool(ilist);
}

int mailbox_list_index_index_open(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	const struct mail_storage_settings *set = list->mail_set;
	enum mail_index_open_flags index_flags;
	unsigned int lock_timeout;
	int ret;

	if (ilist->opened)
		return 0;

	if (mailbox_list_mkdir_missing_list_index_root(list) < 0)
		return -1;

	i_assert(ilist->index != NULL);

	index_flags = mail_storage_settings_to_index_flags(set);
	if (strcmp(list->name, MAILBOX_LIST_NAME_INDEX) == 0) {
		/* mailbox_list_layout=index. This is the only location for
		   the mailbox data, so we must never move it into memory. */
		index_flags |= MAIL_INDEX_OPEN_FLAG_NEVER_IN_MEMORY;
	}
	lock_timeout = set->mail_max_lock_timeout == 0 ? UINT_MAX :
		set->mail_max_lock_timeout;

	if (!mail_index_use_existing_permissions(ilist->index)) {
		struct mailbox_permissions perm;

		mailbox_list_get_root_permissions(list, &perm);
		mail_index_set_permissions(ilist->index, perm.file_create_mode,
					   perm.file_create_gid,
					   perm.file_create_gid_origin);
	}
	const struct mail_index_optimization_settings optimize_set = {
		.log = {
			.min_size = MAILBOX_LIST_INDEX_LOG_ROTATE_MIN_SIZE,
			.max_size = MAILBOX_LIST_INDEX_LOG_ROTATE_MAX_SIZE,
			.min_age_secs = MAILBOX_LIST_INDEX_LOG_ROTATE_MIN_AGE_SECS,
			.log2_max_age_secs = MAILBOX_LIST_INDEX_LOG2_MAX_AGE_SECS,
		},
	};
	mail_index_set_optimization_settings(ilist->index, &optimize_set);

	mail_index_set_fsync_mode(ilist->index, set->parsed_fsync_mode, 0);
	mail_index_set_lock_method(ilist->index, set->parsed_lock_method,
				   lock_timeout);
	if ((ret = mail_index_open_or_create(ilist->index, index_flags)) < 0) {
		if (mail_index_move_to_memory(ilist->index) < 0) {
			/* try opening once more. it should be created
			   directly into memory now, except if it fails with
			   mailbox_list_layout=index backend. */
			if (mail_index_open_or_create(ilist->index,
						      index_flags) < 0) {
				mailbox_list_set_internal_error(list);
				return -1;
			}
		}
	}
	if (ret == 1)
		ilist->index_created = TRUE;
	/* The list index is small, so verify all the records' UIDs. Zero or
	   unordered UIDs would break UID lookups. */
	if (mail_index_verify_records(ilist->index) < 0) {
		mailbox_list_index_set_index_error(list);
		mail_index_close(ilist->index);
		return -1;
	}
	ilist->opened = TRUE;
	return 0;
}

static void
mailbox_list_index_vname_hash_create(struct mailbox_list_index *ilist,
				     struct mail_index_view *view)
{
	uint32_t count = mail_index_view_get_messages_count(view);
	hash_table_create(&ilist->mailbox_storage_name_hash,
			  ilist->mailbox_pool, count,
			  str_hash, strcmp);
	string_t *name = t_str_new(128);
	for (uint32_t seq = 1; seq <= count; seq++) {
		uint32_t uid;
		mail_index_lookup_uid(view, seq, &uid);
		struct mailbox_list_index_node *node =
			mailbox_list_index_lookup_uid(ilist, uid);
		i_assert(node != NULL);

		str_truncate(name, 0);
		mailbox_list_index_node_get_path(ilist->list, node, name);
		const char *key = p_strdup(ilist->mailbox_pool, str_c(name));
		hash_table_insert(ilist->mailbox_storage_name_hash, key, node);
	}
}

struct mailbox_list_index_node *
mailbox_list_index_node_find_sibling(struct mailbox_list *list,
				     struct mailbox_list_index_node *node,
				     const char *name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	if (ilist->inbox_inbox_storage_name != NULL &&
	    strcmp(name, ilist->inbox_inbox_storage_name) == 0) {
		for (; node != NULL; node = node->next) {
			if (node->name_id == ilist->inbox_inbox_name_id)
				return node;
		}
		return NULL;
	}

	mailbox_list_name_unescape(&name,
		list->mail_set->mailbox_list_storage_escape_char[0]);

	while (node != NULL) {
		if (node->raw_name != ilist->raw_inbox_inbox_name_ptr &&
		    strcmp(node->raw_name, name) == 0)
			return node;
		node = node->next;
	}
	return NULL;
}

static struct mailbox_list_index_node *
mailbox_list_index_lookup_real(struct mailbox_list *list, const char *name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	const char *const *path;
	unsigned int i;
	char sep[2];

	if (hash_table_is_created(ilist->mailbox_storage_name_hash))
		return hash_table_lookup(ilist->mailbox_storage_name_hash, name);

	struct mailbox_list_index_node *node = ilist->mailbox_tree;
	if (*name == '\0')
		return mailbox_list_index_node_find_sibling(list, node, "");

	sep[0] = mailbox_list_get_hierarchy_sep(list); sep[1] = '\0';
	path = t_strsplit(name, sep);
	for (i = 0;; i++) {
		node = mailbox_list_index_node_find_sibling(list, node, path[i]);
		if (node == NULL || path[i+1] == NULL)
			break;
		node = node->children;
	}
	return node;
}

struct mailbox_list_index_node *
mailbox_list_index_lookup(struct mailbox_list *list, const char *name)
{
	struct mailbox_list_index_node *node;

	T_BEGIN {
		node = mailbox_list_index_lookup_real(list, name);
	} T_END;
	return node;
}

struct mailbox_list_index_node *
mailbox_list_index_lookup_uid(struct mailbox_list_index *ilist, uint32_t uid)
{
	return hash_table_lookup(ilist->mailbox_hash, POINTER_CAST(uid));
}

void mailbox_list_get_escaped_mailbox_name(struct mailbox_list *list,
					   const struct mailbox_list_index_node *node,
					   string_t *escaped_name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	char escape_char =
		list->mail_set->mailbox_list_storage_escape_char[0];

	if (node->raw_name == ilist->raw_inbox_inbox_name_ptr) {
		str_append(escaped_name, ilist->inbox_inbox_storage_name);
		return;
	}
	if (escape_char == '\0') {
		str_append(escaped_name, node->raw_name);
		return;
	}
	mailbox_list_escape_name_params_to_str(escaped_name, node->raw_name,
		mailbox_list_get_hierarchy_sep(list),
		escape_char,
		list->mail_set->mailbox_directory_name,
		node->parent == NULL);
}

void mailbox_list_index_node_get_path(struct mailbox_list *list,
				      const struct mailbox_list_index_node *node,
				      string_t *storage_name)
{
	if (node->parent != NULL) {
		mailbox_list_index_node_get_path(list, node->parent,
						 storage_name);
		str_append_c(storage_name,
			     mailbox_list_get_hierarchy_sep(list));
	}
	mailbox_list_get_escaped_mailbox_name(list, node, storage_name);
}

void mailbox_list_index_node_hash_insert(struct mailbox_list_index *ilist,
					 struct mailbox_list_index_node *node)
{
	if (!hash_table_is_created(ilist->mailbox_storage_name_hash))
		return;
	T_BEGIN {
		string_t *storage_name = t_str_new(128);
		mailbox_list_index_node_get_path(ilist->list, node,
						 storage_name);
		const char *key = p_strdup(ilist->mailbox_pool,
					   str_c(storage_name));
		hash_table_insert(ilist->mailbox_storage_name_hash, key, node);
	} T_END;
}

static void
mailbox_list_index_node_hash_remove(struct mailbox_list_index *ilist,
				    struct mailbox_list_index_node *node)
{
	if (!hash_table_is_created(ilist->mailbox_storage_name_hash))
		return;
	T_BEGIN {
		string_t *storage_name = t_str_new(128);
		mailbox_list_index_node_get_path(ilist->list, node,
						 storage_name);
		hash_table_remove(ilist->mailbox_storage_name_hash,
				  str_c(storage_name));
	} T_END;
}

void mailbox_list_index_subtree_hash_remove(struct mailbox_list_index *ilist,
					    struct mailbox_list_index_node *node)
{
	struct mailbox_list_index_node *child;

	for (child = node->children; child != NULL; child = child->next)
		mailbox_list_index_subtree_hash_remove(ilist, child);
	mailbox_list_index_node_hash_remove(ilist, node);
}

void mailbox_list_index_subtree_hash_insert(struct mailbox_list_index *ilist,
					    struct mailbox_list_index_node *node)
{
	struct mailbox_list_index_node *child;

	mailbox_list_index_node_hash_insert(ilist, node);
	for (child = node->children; child != NULL; child = child->next)
		mailbox_list_index_subtree_hash_insert(ilist, child);
}

void mailbox_list_index_node_unlink(struct mailbox_list_index *ilist,
				    struct mailbox_list_index_node *node)
{
	struct mailbox_list_index_node **prev;

	if (hash_table_is_created(ilist->mailbox_storage_name_hash)) T_BEGIN {
		string_t *name = t_str_new(128);
		mailbox_list_index_node_get_path(ilist->list, node, name);
		hash_table_remove(ilist->mailbox_storage_name_hash, str_c(name));
	} T_END;

	prev = node->parent == NULL ?
		&ilist->mailbox_tree : &node->parent->children;

	while (*prev != node)
		prev = &(*prev)->next;
	*prev = node->next;
}

void mailbox_list_index_name_iter_init(
	struct mailbox_list_index_name_iter *iter,
	const void *data, size_t size)
{
	i_zero(iter);
	iter->data = data;
	iter->size = size;
	iter->offset = sizeof(struct mailbox_list_index_header);
	iter->str = t_str_new(128);
}

int mailbox_list_index_name_iter_next(struct mailbox_list_index_name_iter *iter,
				      uint32_t *id_r, const char **name_r,
				      bool *fixed_r)
{
	const unsigned char *name_start, *p;
	size_t len;
	uint32_t id;

	*fixed_r = FALSE;
	if (iter->offset >= iter->size)
		return 0;

	/* get id */
	if (iter->offset + sizeof(id) > iter->size)
		return -1;
	memcpy(&id, iter->data + iter->offset, sizeof(id));
	iter->offset += sizeof(id);

	if (id <= iter->prev_id) {
		/* allow extra space in the end as long as last id=0 */
		return id == 0 ? 0 : -1;
	}
	if (id > MAILBOX_LIST_INDEX_MAX_NAME_ID)
		return -1;
	iter->prev_id = id;

	/* get name. It's NUL-terminated within the header, so it can be
	   returned as-is when it doesn't need fixing. */
	name_start = iter->data + iter->offset;
	p = memchr(name_start, '\0', iter->size - iter->offset);
	if (p == NULL)
		return -1;
	len = p - name_start;
	iter->offset += len + 1;

	str_truncate(iter->str, 0);
	if (uni_utf8_get_valid_data(name_start, len, iter->str))
		*name_r = (const char *)name_start;
	else {
		/* corrupted index. fix the name. */
		*name_r = str_c(iter->str);
		*fixed_r = TRUE;
	}
	*id_r = id;
	return 1;
}

static int mailbox_list_index_parse_header(struct mailbox_list_index *ilist,
					   struct mail_index_view *view)
{
	struct mailbox_list_index_name_iter iter;
	const void *data;
	const char *name;
	size_t size;
	uint32_t id;
	bool fixed;
	int ret = 0, iter_ret;

	mail_index_map_get_header_ext(view, view->map, ilist->ext2_id, &data, &size);
	if (size >= sizeof(struct mailbox_list_index_header2)) {
		const struct mailbox_list_index_header2 *hdr2 = data;
		ilist->inbox_inbox_name_id = hdr2->inbox_inbox_name_id;
	} else {
		ilist->inbox_inbox_name_id = 0;
	}

	mail_index_map_get_header_ext(view, view->map, ilist->ext_id, &data, &size);
	if (size == 0)
		return 0;

	mailbox_list_index_name_iter_init(&iter, data, size);
	while ((iter_ret = mailbox_list_index_name_iter_next(&iter, &id, &name,
							     &fixed)) > 0) {
		if (fixed)
			ret = -1;
		/* add id => name to hash table */
		if (id != ilist->inbox_inbox_name_id) {
			hash_table_insert(ilist->mailbox_names,
					  POINTER_CAST(id),
					  p_strdup(ilist->mailbox_pool, name));
		}
		ilist->highest_name_id = id;
	}
	return iter_ret < 0 ? -1 : ret;
}

static void
mailbox_list_index_generate_name(struct mailbox_list_index *ilist,
				 struct mailbox_list_index_node *node,
				 const char *prefix)
{
	guid_128_t guid;
	char *name;

	i_assert(node->name_id != 0);

	guid_128_generate(guid);
	name = p_strdup_printf(ilist->mailbox_pool, "%s%s", prefix,
			       guid_128_to_string(guid));
	node->raw_name = name;
	node->flags |= MAILBOX_LIST_INDEX_FLAG_CORRUPTED_NAME;

	hash_table_insert(ilist->mailbox_names,
			  POINTER_CAST(node->name_id), name);
	if (ilist->highest_name_id < node->name_id)
		ilist->highest_name_id = node->name_id;
}

static int mailbox_list_index_node_cmp(const struct mailbox_list_index_node *n1,
				       const struct mailbox_list_index_node *n2)
{
	/* Used only for duplicate checking, which skips raw_inbox_inbox_name_ptr
	   mailbox, so we don't need to check for that. */
	return  n1->parent == n2->parent &&
		strcmp(n1->raw_name, n2->raw_name) == 0 ? 0 : -1;
}

static unsigned int
mailbox_list_index_node_hash(const struct mailbox_list_index_node *node)
{
	return str_hash(node->raw_name) ^
		POINTER_CAST_TO(node->parent, unsigned int);
}

static bool node_has_parent(const struct mailbox_list_index_node *parent,
			    const struct mailbox_list_index_node *node)
{
	const struct mailbox_list_index_node *n;

	for (n = parent; n != NULL; n = n->parent) {
		if (n == node)
			return TRUE;
	}
	return FALSE;
}

static int mailbox_list_index_parse_records(struct mailbox_list_index *ilist,
					    struct mail_index_view *view,
					    const char **error_r)
{
	struct mailbox_list_index_node *node, *parent;
	HASH_TABLE(struct mailbox_list_index_node *,
		   struct mailbox_list_index_node *) duplicate_hash;
	const struct mail_index_record *rec;
	const struct mailbox_list_index_record *irec;
	const void *data;
	bool expunged;
	uint32_t seq, uid, count;
	HASH_TABLE(uint8_t *, struct mailbox_list_index_node *) duplicate_guid;

	*error_r = NULL;

	pool_t dup_pool =
		pool_alloconly_create(MEMPOOL_GROWING"duplicate pool", 2048);
	hash_table_create(&duplicate_hash, dup_pool, 0,
			  mailbox_list_index_node_hash,
			  mailbox_list_index_node_cmp);
	count = mail_index_view_get_messages_count(view);
	if (!ilist->has_backing_store)
		hash_table_create(&duplicate_guid, dup_pool, 0, guid_128_hash,
				  guid_128_cmp);

	for (seq = 1; seq <= count; seq++) {
		node = p_new(ilist->mailbox_pool,
			     struct mailbox_list_index_node, 1);
		rec = mail_index_lookup(view, seq);
		node->uid = rec->uid;
		node->flags = rec->flags;

		mail_index_lookup_ext(view, seq, ilist->ext_id,
				      &data, &expunged);
		if (data == NULL) {
			*error_r = "Missing list extension data";
			/* list index is missing, no point trying
			   to do second scan either */
			count = 0;
			break;
		}
		irec = data;

		node->name_id = irec->name_id;
		if (node->name_id == 0 ||
		    node->name_id > MAILBOX_LIST_INDEX_MAX_NAME_ID) {
			/* invalid name_id - assign a new one */
			node->name_id = ++ilist->highest_name_id;
			node->corrupted_ext = TRUE;
		} else if (irec->name_id != ilist->inbox_inbox_name_id) {
			node->raw_name = hash_table_lookup(ilist->mailbox_names,
					       POINTER_CAST(irec->name_id));
		} else {
			node->raw_name = ilist->raw_inbox_inbox_name_ptr;
		}
		if (node->raw_name == NULL) {
			*error_r = t_strdup_printf(
				"name_id=%u not in index header", irec->name_id);
			if (ilist->has_backing_store)
				break;
			/* generate a new name and use it */
			mailbox_list_index_generate_name(ilist, node, "unknown-");
		}

		if (!ilist->has_backing_store && guid_128_is_empty(irec->guid) &&
		    (rec->flags & (MAILBOX_LIST_INDEX_FLAG_NONEXISTENT |
				   MAILBOX_LIST_INDEX_FLAG_NOSELECT)) == 0) {
			/* no backing store and mailbox has no GUID.
			   it can't be selectable, but the flag is missing. */
			node->flags |= MAILBOX_LIST_INDEX_FLAG_NOSELECT;
			*error_r = t_strdup_printf(
				"mailbox '%s' (uid=%u) is missing GUID - "
				"marking it non-selectable", node->raw_name, node->uid);
			node->corrupted_flags = TRUE;
		}
		if (!ilist->has_backing_store && !guid_128_is_empty(irec->guid) &&
		    (rec->flags & (MAILBOX_LIST_INDEX_FLAG_NONEXISTENT |
				   MAILBOX_LIST_INDEX_FLAG_NOSELECT)) != 0) {
			node->flags &= ENUM_NEGATE(MAILBOX_LIST_INDEX_FLAG_NONEXISTENT | MAILBOX_LIST_INDEX_FLAG_NOSELECT);
			*error_r = t_strdup_printf(
				"non-selectable mailbox '%s' (uid=%u) already has GUID - "
				"marking it selectable", node->raw_name, node->uid);
			node->corrupted_flags = TRUE;
		}

		if (!ilist->has_backing_store && !guid_128_is_empty(irec->guid)) {
			struct mailbox_list_index_node *dup_node;
			uint8_t *guid_p = p_memdup(dup_pool, irec->guid,
						   sizeof(guid_128_t));
			if ((dup_node = hash_table_lookup(duplicate_guid, guid_p)) != NULL) {
				*error_r = t_strdup_printf(
						"duplicate GUID %s for mailbox '%s' and '%s'",
						guid_128_to_string(guid_p),
						node->raw_name,
						dup_node->raw_name);
				node->corrupted_ext = TRUE;
				ilist->corrupted_names_or_parents = TRUE;
				ilist->call_corruption_callback = TRUE;
			} else {
				hash_table_insert(duplicate_guid, guid_p, node);
			}
		}

		hash_table_insert(ilist->mailbox_hash,
				  POINTER_CAST(node->uid), node);
	}

	/* do a second scan to create the actual mailbox tree hierarchy.
	   this is needed because the parent_uid may be greater than or less than
	   the current node's uid */
	if (*error_r != NULL && ilist->has_backing_store)
		count = 0;
	for (seq = 1; seq <= count; seq++) {
		mail_index_lookup_uid(view, seq, &uid);
		mail_index_lookup_ext(view, seq, ilist->ext_id,
				      &data, &expunged);
		irec = data;

		node = mailbox_list_index_lookup_uid(ilist, uid);
		i_assert(node != NULL);

		if (irec->parent_uid != 0) {
			/* node should have a parent */
			parent = mailbox_list_index_lookup_uid(ilist,
							       irec->parent_uid);
			if (parent == NULL) {
				*error_r = t_strdup_printf(
					"parent_uid=%u points to nonexistent record",
					irec->parent_uid);
				if (ilist->has_backing_store)
					break;
				/* just place it under the root */
				node->corrupted_ext = TRUE;
			} else if (node_has_parent(parent, node)) {
				*error_r = t_strdup_printf(
					"parent_uid=%u loops to node itself (%s)",
					uid, node->raw_name);
				if (ilist->has_backing_store)
					break;
				/* just place it under the root */
				node->corrupted_ext = TRUE;
			} else {
				node->parent = parent;
				node->next = parent->children;
				parent->children = node;
			}
		} else if (strcasecmp(node->raw_name, "INBOX") == 0) {
			ilist->rebuild_on_missing_inbox = FALSE;
		}

		if (node->raw_name == ilist->raw_inbox_inbox_name_ptr) {
			/* The raw_name's value may exist here for another
			   mailbox, but it's not a duplicate of this
			   <prefix>/INBOX, since it's unique. */
		} else if (hash_table_lookup(duplicate_hash, node) == NULL)
			hash_table_insert(duplicate_hash, node, node);
		else {
			const char *old_name = node->raw_name;

			if (ilist->has_backing_store) {
				*error_r = t_strdup_printf(
					"Duplicate mailbox '%s' in index",
					node->raw_name);
				break;
			}

			/* we have only the mailbox list index and this node
			   may have a different GUID, so rename it. */
			node->corrupted_ext = TRUE;
			node->name_id = ++ilist->highest_name_id;
			mailbox_list_index_generate_name(ilist, node,
				t_strconcat(node->raw_name, "-duplicate-", NULL));
			*error_r = t_strdup_printf(
				"Duplicate mailbox '%s' in index, renaming to %s",
				old_name, node->raw_name);
		}
		if (node->parent == NULL) {
			node->next = ilist->mailbox_tree;
			ilist->mailbox_tree = node;
		}
	}

	if (*error_r == NULL) T_BEGIN {
		mailbox_list_index_vname_hash_create(ilist, view);
	} T_END;

	hash_table_destroy(&duplicate_hash);
	if (!ilist->has_backing_store)
		hash_table_destroy(&duplicate_guid);
	pool_unref(&dup_pool);
	return *error_r == NULL ? 0 : -1;
}

static void
mailbox_list_index_add_extra_names(struct mailbox_list_index *ilist,
	const ARRAY_TYPE(mailbox_list_index_name) *extra_names)
{
	const struct mailbox_list_index_name *extra_name;

	array_foreach(extra_names, extra_name) {
		if (hash_table_lookup(ilist->mailbox_names,
				      POINTER_CAST(extra_name->id)) != NULL)
			continue;
		hash_table_insert(ilist->mailbox_names,
				  POINTER_CAST(extra_name->id),
				  p_strdup(ilist->mailbox_pool,
					   extra_name->name));
		if (ilist->highest_name_id < extra_name->id)
			ilist->highest_name_id = extra_name->id;
	}
}

static int
mailbox_list_index_parse_full(struct mailbox_list *list,
			      struct mail_index_view *view, bool force,
			      bool handle_corruption,
			      const ARRAY_TYPE(mailbox_list_index_name) *names)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	const struct mail_index_header *hdr;
	const char *error;

	hdr = mail_index_get_header(view);
	if (!force &&
	    hdr->log_file_seq == ilist->sync_log_file_seq &&
	    hdr->log_file_head_offset == ilist->sync_log_file_offset) {
		/* nothing changed */
		return 0;
	}
	if ((hdr->flags & MAIL_INDEX_HDR_FLAG_FSCKD) != 0 &&
	    handle_corruption) {
		mailbox_list_set_critical(list,
			"Mailbox list index was marked as fsck'd %s", ilist->path);
		ilist->call_corruption_callback = TRUE;
	}

	mailbox_list_index_reset(ilist);
	ilist->sync_log_file_seq = hdr->log_file_seq;
	ilist->sync_log_file_offset = hdr->log_file_head_offset;

	if (hdr->next_uid == UINT32_MAX) {
		/* No new mailboxes could be added. The UIDs are only used
		   internally, so they can't really run out. */
		if (!handle_corruption)
			return -1;
		mailbox_list_set_critical(list,
			"Corrupted mailbox list index %s: next_uid=%u",
			ilist->path, hdr->next_uid);
		if (ilist->has_backing_store) {
			mail_index_mark_corrupted(ilist->index);
			return -1;
		}
		ilist->call_corruption_callback = TRUE;
	}
	if (mailbox_list_index_parse_header(ilist, view) < 0) {
		if (!handle_corruption)
			return -1;
		mailbox_list_set_critical(list,
			"Corrupted mailbox list index header %s", ilist->path);
		if (ilist->has_backing_store) {
			mail_index_mark_corrupted(ilist->index);
			return -1;
		}
		ilist->call_corruption_callback = TRUE;
		ilist->corrupted_names_or_parents = TRUE;
	}
	if (names != NULL)
		mailbox_list_index_add_extra_names(ilist, names);
	if (mailbox_list_index_parse_records(ilist, view, &error) < 0) {
		if (!handle_corruption)
			return -1;
		mailbox_list_set_critical(list,
			"Corrupted mailbox list index %s: %s",
			ilist->path, error);
		if (ilist->has_backing_store) {
			mail_index_mark_corrupted(ilist->index);
			return -1;
		}
		ilist->call_corruption_callback = TRUE;
		ilist->corrupted_names_or_parents = TRUE;
	}
	return 0;
}

int mailbox_list_index_parse(struct mailbox_list *list,
			     struct mail_index_view *view, bool force)
{
	return mailbox_list_index_parse_full(list, view, force, TRUE, NULL);
}

int mailbox_list_index_parse_try(struct mailbox_list *list,
				 struct mail_index_view *view,
				 const ARRAY_TYPE(mailbox_list_index_name) *names)
{
	return mailbox_list_index_parse_full(list, view, FALSE, FALSE, names);
}

const unsigned char *
mailbox_name_hdr_encode(struct mailbox_list *list, const char *storage_name,
			size_t *name_len_r)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT(list);
	const char sep[] = {
		mailbox_list_get_hierarchy_sep(list),
		'\0'
	};
	uint8_t flags = 0;

	/* The on-disk name loses the <escape>49NBOX -> "INBOX" distinction
	   after per-part unescape below, so detect <ns prefix>/INBOX from the
	   storage_name before splitting and remember it as a flag bit. */
	if (ilist != NULL && ilist->inbox_inbox_storage_name != NULL &&
	    strcmp(storage_name, ilist->inbox_inbox_storage_name) == 0)
		flags |= MAILBOX_NAME_HDR_FLAG_INBOX_INBOX;

	/* NOTE: The stored mailbox name may be UTF-8 or mUTF-7 depending on
	   mailbox_list_utf8 setting. Ideally it would be UTF-8 always.
	   However, the name is stored unescaped. */
	const char **name_parts =
		(const char **)p_strsplit(unsafe_data_stack_pool, storage_name, sep);
	if (list->mail_set->mailbox_list_storage_escape_char[0] != '\0') {
		for (unsigned int i = 0; name_parts[i] != NULL; i++) {
			mailbox_list_name_unescape(&name_parts[i],
				list->mail_set->mailbox_list_storage_escape_char[0]);
		}
	}

	i_assert(name_parts[0] != NULL);
	string_t *str = t_str_new(64);
	str_append(str, name_parts[0]);
	for (unsigned int i = 1; name_parts[i] != NULL; i++) {
		str_append_c(str, '\0');
		str_append(str, name_parts[i]);
	}
	if (flags != 0) {
		/* Backwards compatible extension: append two NUL bytes after
		   the last name part and one byte of flags. The double NUL
		   distinguishes the new format unambiguously - old format
		   never produces two consecutive trailing NULs, since real
		   mailbox storage names contain no empty hierarchy parts. Old
		   Dovecot versions don't know about the flag byte and will
		   parse it as an extra trailing single-byte hierarchy
		   component, so the decoded name on old code paths becomes
		   slightly wrong. This is acceptable because old code never
		   wrote <ns prefix>/INBOX in the first place. */
		str_append_c(str, '\0');
		str_append_c(str, '\0');
		str_append_c(str, flags);
	}
	*name_len_r = str_len(str);
	return str_data(str);
}

bool mailbox_list_index_name_is_usable(struct mailbox_list *list,
				       const char *storage_name,
				       const char **reason_r)
{
	struct mailbox *box;
	bool usable;

	/* Storage names are either UTF-8 or mUTF-7, which is 7bit ASCII.
	   Anything else can't be converted to a vname without mangling it,
	   which would leave the mailbox unreachable. */
	if (!uni_utf8_str_is_valid(storage_name)) {
		*reason_r = "Mailbox name isn't valid UTF-8";
		return FALSE;
	}

	box = mailbox_alloc(list, mailbox_list_get_vname(list, storage_name),
			    MAILBOX_FLAG_IGNORE_ACLS | MAILBOX_FLAG_RAW_NAME |
			    MAILBOX_FLAG_NO_AUTOCREATE);
	usable = mailbox_verify_create_name(box) == 0;
	if (!usable) {
		*reason_r = t_strdup(
			mailbox_get_last_internal_error(box, NULL));
	}
	mailbox_free(&box);
	return usable;
}

const char *
mailbox_name_hdr_decode_storage_name(struct mailbox_list *list,
				     const unsigned char *name_hdr,
				     size_t name_hdr_size,
				     uint8_t *flags_r)
{
	ARRAY_TYPE(const_string) raw_parts;
	const char *raw_part;
	uint8_t flags = 0;

	/* lib-index may grow the header with trailing zero padding, so strip
	   any trailing NULs first. The flag byte (if present) is non-zero by
	   construction, so it survives the strip. */
	while (name_hdr_size > 0 && name_hdr[name_hdr_size-1] == '\0')
		name_hdr_size--;

	/* New-format header ends with "<name parts>\0\0<nonzero flag byte>".
	   Old-format headers never produce two consecutive trailing NULs
	   because the encoder splits storage names on the hierarchy
	   separator and real storage names contain no empty parts. So
	   data[size-3]=='\0' && data[size-2]=='\0' unambiguously marks the
	   new format - treat the trailing byte as flags even if some bits
	   are unknown to this Dovecot version, so unknown future flag bits
	   don't get misparsed as a trailing hierarchy component. */
	if (name_hdr_size >= 3 && name_hdr[name_hdr_size-3] == '\0' &&
	    name_hdr[name_hdr_size-2] == '\0') {
		flags = name_hdr[name_hdr_size-1];
		name_hdr_size -= 3;
	}
	if (flags_r != NULL)
		*flags_r = flags;

	/* NOTE: The stored mailbox name may be UTF-8 or mUTF-7 depending on
	   mailbox_list_utf8 setting. Ideally it would be UTF-8 always.
	   However, the name is stored unescaped. */
	string_t *storage_name = t_str_new(name_hdr_size);
	t_array_init(&raw_parts, 8);
	while (name_hdr_size > 0) {
		const unsigned char *p = memchr(name_hdr, '\0', name_hdr_size);
		size_t name_part_len;
		if (p == NULL) {
			name_part_len = name_hdr_size;
			name_hdr_size = 0;
		} else {
			name_part_len = p - name_hdr;
			i_assert(name_hdr_size > name_part_len);
			name_hdr_size -= name_part_len + 1;
		}

		/* Skip empty name parts. Valid storage names never have
		   them, so they can only come from a corrupted header.
		   Keeping them would produce a name with adjacent, leading
		   or trailing hierarchy separators, which isn't a valid
		   mailbox name. */
		if (name_part_len > 0) {
			raw_part = t_strndup(name_hdr, name_part_len);
			array_push_back(&raw_parts, &raw_part);
		}

		if (p != NULL)
			name_hdr += name_part_len + 1;
	}

	const char list_sep = mailbox_list_get_hierarchy_sep(list);
	const char escape_char = list->mail_set->mailbox_list_storage_escape_char[0];
	bool first_part = TRUE;
	array_foreach_elem(&raw_parts, raw_part) {
		if (str_len(storage_name) > 0)
			str_append_c(storage_name, list_sep);
		if (escape_char == '\0')
			str_append(storage_name, raw_part);
		else {
			str_append(storage_name,
				   mailbox_list_escape_name_params(raw_part,
					list_sep, escape_char,
					list->mail_set->mailbox_directory_name,
					first_part));
		}
		first_part = FALSE;
	}
	return str_c(storage_name);
}

bool mailbox_list_index_need_refresh(struct mailbox_list_index *ilist,
				     struct mail_index_view *view)
{
	const struct mailbox_list_index_header *hdr;
	const void *data;
	size_t size;

	if (!ilist->has_backing_store)
		return FALSE;

	mail_index_get_header_ext(view, ilist->ext_id, &data, &size);
	hdr = data;
	return hdr != NULL && hdr->refresh_flag != 0;
}

int mailbox_list_index_refresh(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	if (ilist->syncing)
		return 0;
	if (ilist->opened &&
	    ilist->last_refresh_timeval.tv_usec == ioloop_timeval.tv_usec &&
	    ilist->last_refresh_timeval.tv_sec == ioloop_timeval.tv_sec) {
		/* we haven't been to ioloop since last refresh, skip checking
		   it. when we're accessing many mailboxes at once (e.g.
		   opening a virtual mailbox) we don't want to stat/read the
		   index every single time. */
		if (ilist->last_refresh_success)
			return 0;
		mailbox_list_set_internal_error(list);
		return -1;
	}

	return mailbox_list_index_refresh_force(list);
}

int mailbox_list_index_refresh_force(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mail_index_view *view;
	int ret;
	bool refresh, handle_corruption = TRUE;

	i_assert(!ilist->syncing);

	if (mailbox_list_index_index_open(list) < 0)
		return -1;
	if (mail_index_refresh(ilist->index) < 0) {
		mailbox_list_index_set_index_error(list);
		return -1;
	}

	view = mail_index_view_open(ilist->index);
	/* if the flag couldn't be written, this process has to read the
	   mailboxes itself */
	refresh = mailbox_list_index_need_refresh(ilist, view) ||
		ilist->refresh_flag_unwritten;
	if (refresh || ilist->mailbox_tree == NULL) {
		/* refresh list of mailboxes */
		ret = mailbox_list_index_sync(list, refresh);
		if (ret == 0 && refresh)
			ilist->refresh_flag_unwritten = FALSE;
		if (ret < 0) {
			/* I/O failure - don't try to handle corruption,
			   since we don't have the latest state. */
			handle_corruption = FALSE;
			if (ilist->index_error_code == MAIL_INDEX_ERROR_CODE_NO_ACCESS) {
				ret = mail_index_refresh(ilist->index);
				if (ret < 0)
					mailbox_list_index_set_index_error(list);
			}
			if (ret >= 0)
				ret = mailbox_list_index_parse(list, view, FALSE);
		}
	} else {
		ret = mailbox_list_index_parse(list, view, FALSE);
	}
	mail_index_view_close(&view);

	if (handle_corruption &&
	    mailbox_list_index_handle_corruption(list) < 0) {
		mailbox_list_set_critical(list,
			"Failed to rebuild mailbox list index: %s",
			mailbox_list_get_last_internal_error(list, NULL));
		ret = -1;
	}
	ilist->last_refresh_timeval = ioloop_timeval;
	ilist->last_refresh_success = (ret == 0);
	return ret;
}

static void mailbox_list_index_refresh_timeout(struct mailbox_list *list);

static void mailbox_list_index_refresh_timer_add(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	if (ilist->to_refresh == NULL) {
		ilist->to_refresh =
			timeout_add(MAILBOX_LIST_INDEX_REFRESH_DELAY_MSECS,
				    mailbox_list_index_refresh_timeout, list);
	}
}

static void mailbox_list_index_refresh_timeout(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	timeout_remove(&ilist->to_refresh);
	(void)mailbox_list_index_refresh(list);
	/* If the flag still couldn't be written, try again later. This is one
	   attempt per timeout, and each one waits for the index's log lock at
	   most as long as its lock timeout. */
	if (ilist->refresh_flag_unwritten)
		mailbox_list_index_refresh_timer_add(list);
}

static void
mailbox_list_index_refresh_later_full(struct mailbox_list *list,
				      bool always_write)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mailbox_list_index_header new_hdr;
	struct mail_index_view *view;
	struct mail_index_transaction *trans;

	memset(&ilist->last_refresh_timeval, 0,
	       sizeof(ilist->last_refresh_timeval));

	if (!ilist->has_backing_store)
		return;

	if (mailbox_list_index_index_open(list) < 0)
		return;

	view = mail_index_view_open(ilist->index);
	if (always_write || !mailbox_list_index_need_refresh(ilist, view)) {
		new_hdr.refresh_flag = 1;

		trans = mail_index_transaction_begin(view,
					MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
		mail_index_update_header_ext(trans, ilist->ext_id,
			offsetof(struct mailbox_list_index_header, refresh_flag),
			&new_hdr.refresh_flag, sizeof(new_hdr.refresh_flag));
		/* A failure doesn't mean that the index is corrupted. Read the
		   mailboxes at the next refresh. */
		if (mail_index_transaction_commit(&trans) < 0 && always_write)
			ilist->refresh_flag_unwritten = TRUE;
	}
	mail_index_view_close(&view);

	mailbox_list_index_refresh_timer_add(list);
}

void mailbox_list_index_refresh_later(struct mailbox_list *list)
{
	/* The process that refreshes the index holds the index's log lock
	   from before it reads the mailboxes until it commits the clearing of
	   the flag, and this commit waits for that lock, so the flag is set
	   after it has been cleared. The flag can't be left alone because it
	   looks set: that refresh may have read the mailboxes before this
	   change. */
	mailbox_list_index_refresh_later_full(list, TRUE);
}

void mailbox_list_index_refresh_after_error(struct mailbox_list *list)
{
	/* Nothing was changed, so a refresh that is already flagged is enough. */
	mailbox_list_index_refresh_later_full(list, FALSE);
}

static int
list_handle_corruption_locked(struct mailbox_list *list,
			      enum mail_storage_list_index_rebuild_reason reason)
{
	struct mail_storage *storage;
	const char *errstr;
	enum mail_error error;

	array_foreach_elem(&list->ns->all_storages, storage) {
		if (storage->v.list_index_rebuild == NULL)
			continue;

		if (storage->v.list_index_rebuild(storage, reason) < 0) {
			errstr = mail_storage_get_last_error(storage, &error);
			mailbox_list_set_error(list, error, errstr);
			return -1;
		} else {
			/* FIXME: implement a generic handler that
			   just lists mailbox directories in filesystem
			   and adds the missing ones to the index. */
		}
	}
	return mailbox_list_index_set_uncorrupted(list);
}

int mailbox_list_index_handle_corruption(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	enum mail_storage_list_index_rebuild_reason reason;
	int ret;

	if (ilist->call_corruption_callback)
		reason = MAIL_STORAGE_LIST_INDEX_REBUILD_REASON_CORRUPTED;
	else if (ilist->rebuild_on_missing_inbox)
		reason = MAIL_STORAGE_LIST_INDEX_REBUILD_REASON_NO_INBOX;
	else
		return 0;

	if (list->disable_rebuild_on_corruption)
		return 0;

	/* make sure we don't recurse */
	if (ilist->handling_corruption)
		return 0;
	ilist->handling_corruption = TRUE;

	/* Perform the rebuilding locked. Note that if we're here because
	   INBOX wasn't found, this may be because another process is in the
	   middle of creating it. Waiting for the lock here makes sure that
	   we don't start rebuilding before it's finished. In that case the
	   rebuild is a bit unnecessary, but harmless (and avoiding the rebuild
	   just adds extra code complexity). */
	if (mailbox_list_lock(list) < 0)
		ret = -1;
	else {
		ret = list_handle_corruption_locked(list, reason);
		mailbox_list_unlock(list);
	}
	ilist->handling_corruption = FALSE;
	return ret;
}

int mailbox_list_index_set_uncorrupted(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mailbox_list_index_sync_context *sync_ctx;

	ilist->call_corruption_callback = FALSE;
	ilist->rebuild_on_missing_inbox = FALSE;

	if (mailbox_list_index_sync_begin(list, &sync_ctx) < 0)
		return -1;

	mail_index_unset_fscked(sync_ctx->trans);
	return mailbox_list_index_sync_end(&sync_ctx, TRUE);
}

bool mailbox_list_index_get_index(struct mailbox_list *list,
				  struct mail_index **index_r)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT(list);

	if (ilist == NULL)
		return FALSE;
	*index_r = ilist->index;
	return TRUE;
}

int mailbox_list_index_view_open(struct mailbox *box, bool require_refreshed,
				 struct mail_index_view **view_r,
				 uint32_t *seq_r)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT(box->list);
	struct mailbox_list_index_node *node;
	struct mail_index_view *view;
	const char *reason = NULL;
	uint32_t seq;
	int ret;

	if (ilist == NULL) {
		/* mailbox list indexes aren't enabled */
		return 0;
	}
	if (MAILBOX_IS_NEVER_IN_INDEX(box) && require_refreshed) {
		/* Optimization: Caller wants the list index to be up-to-date
		   for this mailbox, but this mailbox isn't updated to the list
		   index at all. */
		return 0;
	}
	if (mailbox_list_index_refresh(box->list) < 0) {
		mail_storage_copy_list_error(box->storage, box->list);
		return -1;
	}

	node = mailbox_list_index_lookup(box->list, box->name);
	if (node == NULL) {
		/* mailbox not found */
		e_debug(box->event, "Couldn't open mailbox in list index: "
			"Mailbox not found");
		return 0;
	}

	view = mail_index_view_open(ilist->index);
	if (mailbox_list_index_need_refresh(ilist, view)) {
		/* mailbox_list_index_refresh_later() was called.
		   Can't trust the index's contents. */
		reason = "Refresh-flag set";
		ret = 1;
	} else if (!mail_index_lookup_seq(view, node->uid, &seq)) {
		/* our in-memory tree is out of sync */
		ret = 1;
		reason = "Mailbox no longer exists in index";
	} else if (!require_refreshed) {
		/* this operation doesn't need the index to be up-to-date */
		ret = 0;
	} else {
		ret = box->v.list_index_has_changed == NULL ? 0 :
			box->v.list_index_has_changed(box, view, seq, FALSE,
						      &reason);
		i_assert(ret <= 0 || reason != NULL);
	}

	if (ret != 0) {
		/* error / mailbox has changed. we'll need to sync it. */
		if (ret < 0)
			mailbox_list_index_refresh_after_error(box->list);
		else {
			i_assert(reason != NULL);
			e_debug(box->event,
				"Couldn't open mailbox in list index: %s",
				reason);
			ilist->index_last_check_changed = TRUE;
		}
		mail_index_view_close(&view);
		return ret < 0 ? -1 : 0;
	}

	*view_r = view;
	*seq_r = seq;
	return 1;
}

static void mailbox_list_index_deinit(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	timeout_remove(&ilist->to_refresh);
	if (ilist->index != NULL) {
		hash_table_destroy(&ilist->mailbox_hash);
		hash_table_destroy(&ilist->mailbox_names);
		hash_table_destroy(&ilist->mailbox_storage_name_hash);
		pool_unref(&ilist->mailbox_pool);
		if (ilist->opened)
			mail_index_close(ilist->index);
		mail_index_free(&ilist->index);
	}
	ilist->module_ctx.super.deinit(list);
}

static void
mailbox_list_index_refresh_if_found(struct mailbox_list *list,
				    const char *name, bool selectable)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mailbox_list_index_node *node;

	if (ilist->syncing)
		return;

	mailbox_list_last_error_push(list);
	(void)mailbox_list_index_refresh_force(list);
	node = mailbox_list_index_lookup(list, name);
	if (node != NULL &&
	    (!selectable ||
	     (node->flags & (MAILBOX_LIST_INDEX_FLAG_NONEXISTENT |
			     MAILBOX_LIST_INDEX_FLAG_NOSELECT)) == 0)) {
		/* index is out of sync - refresh */
		mailbox_list_index_refresh_after_error(list);
	}
	mailbox_list_last_error_pop(list);
}

static void mailbox_list_index_refresh_if_not_found(struct mailbox_list *list,
						    const char *name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	if (ilist->syncing)
		return;

	mailbox_list_last_error_push(list);
	(void)mailbox_list_index_refresh_force(list);
	if (mailbox_list_index_lookup(list, name) == NULL) {
		/* index is out of sync - refresh */
		mailbox_list_index_refresh_after_error(list);
	}
	mailbox_list_last_error_pop(list);
}

/* A RENAME may have left the old mailbox's node in the index with only a
   refresh pending. Refresh before CREATE or RENAME uses the name again, or
   the next refresh finds the name existing again and keeps the old node with
   the old mailbox's GUID. */
static void mailbox_list_index_refresh_if_pending(struct mailbox_list *list,
						  const char *name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);
	struct mail_index_view *view;
	bool refresh = FALSE;

	if (!ilist->has_backing_store || ilist->syncing)
		return;

	mailbox_list_last_error_push(list);
	if (mailbox_list_index_index_open(list) == 0 &&
	    mail_index_refresh(ilist->index) == 0) {
		view = mail_index_view_open(ilist->index);
		/* Resync only if the name has a node. A full resync on every
		   CREATE would be expensive. */
		refresh = mailbox_list_index_need_refresh(ilist, view) &&
			(mailbox_list_index_parse(list, view, FALSE) < 0 ||
			 mailbox_list_index_lookup(list, name) != NULL);
		mail_index_view_close(&view);
	}
	if (refresh)
		(void)mailbox_list_index_refresh_force(list);
	mailbox_list_last_error_pop(list);
}

static int mailbox_list_index_open_mailbox(struct mailbox *box)
{
	struct index_list_mailbox *ibox = INDEX_LIST_STORAGE_CONTEXT(box);

	if (ibox->module_ctx.super.open(box) < 0) {
		if (mailbox_get_last_mail_error(box) == MAIL_ERROR_NOTFOUND)
			mailbox_list_index_refresh_if_found(box->list, box->name, TRUE);
		return -1;
	}
	return 0;
}

static int
mailbox_list_index_create_mailbox(struct mailbox *box,
				  const struct mailbox_update *update,
				  bool directory)
{
	struct index_list_mailbox *ibox = INDEX_LIST_STORAGE_CONTEXT(box);

	mailbox_list_index_refresh_if_pending(box->list, box->name);
	if (ibox->module_ctx.super.create_box(box, update, directory) < 0) {
		if (mailbox_get_last_mail_error(box) == MAIL_ERROR_EXISTS)
			mailbox_list_index_refresh_if_not_found(box->list, box->name);
		return -1;
	}
	mailbox_list_index_refresh_later(box->list);
	return 0;
}

static int
mailbox_list_index_update_mailbox(struct mailbox *box,
				  const struct mailbox_update *update)
{
	struct index_list_mailbox *ibox = INDEX_LIST_STORAGE_CONTEXT(box);

	if (ibox->module_ctx.super.update_box(box, update) < 0) {
		if (mailbox_get_last_mail_error(box) == MAIL_ERROR_NOTFOUND)
			mailbox_list_index_refresh_if_found(box->list, box->name, TRUE);
		return -1;
	}

	mailbox_list_index_update_mailbox_index(box, update);
	return 0;
}

static int
mailbox_list_index_delete_mailbox(struct mailbox_list *list, const char *name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	if (ilist->module_ctx.super.delete_mailbox(list, name) < 0) {
		if (mailbox_list_get_last_mail_error(list) == MAIL_ERROR_NOTFOUND)
			mailbox_list_index_refresh_if_found(list, name, FALSE);
		return -1;
	}
	mailbox_list_index_refresh_later(list);
	return 0;
}

static int
mailbox_list_index_delete_dir(struct mailbox_list *list, const char *name)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(list);

	if (ilist->module_ctx.super.delete_dir(list, name) < 0) {
		if (mailbox_list_get_last_mail_error(list) == MAIL_ERROR_NOTFOUND)
			mailbox_list_index_refresh_if_found(list, name, FALSE);
		return -1;
	}
	mailbox_list_index_refresh_later(list);
	return 0;
}

static int
mailbox_list_index_rename_mailbox(struct mailbox_list *oldlist,
				  const char *oldname,
				  struct mailbox_list *newlist,
				  const char *newname)
{
	struct mailbox_list_index *oldilist = INDEX_LIST_CONTEXT_REQUIRE(oldlist);

	mailbox_list_index_refresh_if_pending(newlist, newname);
	if (oldilist->module_ctx.super.rename_mailbox(oldlist, oldname,
						      newlist, newname) < 0) {
		if (mailbox_list_get_last_mail_error(oldlist) == MAIL_ERROR_NOTFOUND)
			mailbox_list_index_refresh_if_found(oldlist, oldname, FALSE);
		if (mailbox_list_get_last_mail_error(newlist) == MAIL_ERROR_EXISTS)
			mailbox_list_index_refresh_if_not_found(newlist, newname);
		return -1;
	}
	mailbox_list_index_refresh_later(oldlist);
	if (oldlist != newlist)
		mailbox_list_index_refresh_later(newlist);
	return 0;
}

static int
mailbox_list_index_set_subscribed(struct mailbox_list *_list,
				  const char *name, bool set)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT_REQUIRE(_list);
	struct mail_index_view *view;
	struct mail_index_transaction *trans;
	const void *data;
	size_t size;
	uint32_t counter;

	if (ilist->module_ctx.super.set_subscribed(_list, name, set) < 0)
		return -1;

	/* update the "subscriptions changed" counter/timestamp. its purpose
	   is to trigger NOTIFY watcher to handle SubscriptionChange events */
	if (mailbox_list_index_index_open(_list) < 0)
		return -1;
	view = mail_index_view_open(ilist->index);
	mail_index_get_header_ext(view, ilist->subs_hdr_ext_id, &data, &size);
	if (size != sizeof(counter))
		counter = ioloop_time32;
	else {
		memcpy(&counter, data, size);
		if (++counter < ioloop_time32)
			counter = ioloop_time32;
	}

	trans = mail_index_transaction_begin(view,
					MAIL_INDEX_TRANSACTION_FLAG_EXTERNAL);
	mail_index_update_header_ext(trans, ilist->subs_hdr_ext_id,
				     0, &counter, sizeof(counter));
	(void)mail_index_transaction_commit(&trans);
	mail_index_view_close(&view);
	return 0;
}

static bool mailbox_list_index_is_enabled(struct mailbox_list *list)
{
	if (!list->mail_set->mailbox_list_index ||
	    (list->props & MAILBOX_LIST_PROP_NO_LIST_INDEX) != 0)
		return FALSE;

	if (list->mail_set->parsed_list_index_fname[0] == '\0')
		return FALSE;
	return TRUE;
}

static void mailbox_list_index_created(struct mailbox_list *list)
{
	struct mailbox_list_vfuncs *v = list->vlast;
	struct mailbox_list_index *ilist;
	bool has_backing_store;

	/* layout=index doesn't have any backing store */
	has_backing_store = strcmp(list->name, MAILBOX_LIST_NAME_INDEX) != 0;

	if (!mailbox_list_index_is_enabled(list)) {
		/* reserve the module context anyway, so syncing code knows
		   that the index is disabled */
		i_assert(has_backing_store);
		ilist = NULL;
		MODULE_CONTEXT_SET(list, mailbox_list_index_module, ilist);
		return;
	}

	ilist = p_new(list->pool, struct mailbox_list_index, 1);
	ilist->module_ctx.super = *v;
	ilist->list = list;
	list->vlast = &ilist->module_ctx.super;
	ilist->has_backing_store = has_backing_store;
	ilist->pending_init = TRUE;
	/* Make sure this gets a unique pointer, and the value is not "INBOX" */
	ilist->raw_inbox_inbox_name_ptr = p_strdup(list->pool, "INBOXINBOX");

	const char escape_char = list->mail_set->mailbox_list_storage_escape_char[0];
	ilist->inbox_inbox_storage_name = escape_char == '\0' ? NULL :
		p_strdup_printf(list->pool, "%c49NBOX", escape_char);

	v->deinit = mailbox_list_index_deinit;
	v->iter_init = mailbox_list_index_iter_init;
	v->iter_deinit = mailbox_list_index_iter_deinit;
	v->iter_next = mailbox_list_index_iter_next;

	v->delete_mailbox = mailbox_list_index_delete_mailbox;
	v->delete_dir = mailbox_list_index_delete_dir;
	v->rename_mailbox = mailbox_list_index_rename_mailbox;
	v->set_subscribed = mailbox_list_index_set_subscribed;

	v->notify_init = mailbox_list_index_notify_init;
	v->notify_next = mailbox_list_index_notify_next;
	v->notify_deinit = mailbox_list_index_notify_deinit;
	v->notify_wait = mailbox_list_index_notify_wait;
	v->notify_flush = mailbox_list_index_notify_flush;

	MODULE_CONTEXT_SET(list, mailbox_list_index_module, ilist);

	if ((list->flags & MAILBOX_LIST_FLAG_SECONDARY) != 0) {
		/* secondary lists aren't accessible via namespaces, so we
		   need to finish them now. */
		mailbox_list_index_init_finish(list);
	}
}

static void mailbox_list_index_init_finish(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT(list);
	const char *dir;

	if (ilist == NULL || !ilist->pending_init)
		return;
	ilist->pending_init = FALSE;

	/* we've delayed this part of the initialization so that mbox format
	   can override the index root directory path */
	if (!mailbox_list_get_root_path(list, MAILBOX_LIST_PATH_TYPE_LIST_INDEX,
					&dir)) {
		/* in-memory indexes */
		dir = NULL;
	}
	i_assert(ilist->has_backing_store || dir != NULL);

	ilist->path = dir == NULL ? "(in-memory mailbox list index)" :
		p_strdup_printf(list->pool, "%s/%s", dir,
				list->mail_set->parsed_list_index_fname);
	ilist->index = mail_index_alloc(list->event, dir,
					list->mail_set->parsed_list_index_fname);
	ilist->rebuild_on_missing_inbox = !ilist->has_backing_store &&
		(list->ns->flags & NAMESPACE_FLAG_INBOX_ANY) != 0;

	ilist->ext_id = mail_index_ext_register(ilist->index, "list",
				sizeof(struct mailbox_list_index_header),
				sizeof(struct mailbox_list_index_record),
				sizeof(uint32_t));
	ilist->ext2_id = mail_index_ext_register(ilist->index, "list2",
				sizeof(struct mailbox_list_index_header2),
				0, 0);
	ilist->subs_hdr_ext_id = mail_index_ext_register(ilist->index, "subs",
							 sizeof(uint32_t), 0,
							 sizeof(uint32_t));
	mailbox_list_index_init_pool(ilist);

	mailbox_list_index_status_init_finish(list);
}

static void
mailbox_list_index_namespaces_added(struct mail_namespace *namespaces)
{
	struct mail_namespace *ns;

	for (ns = namespaces; ns != NULL; ns = ns->next)
		mailbox_list_index_init_finish(ns->list);
}

static struct mailbox_sync_context *
mailbox_list_index_sync_init(struct mailbox *box,
			     enum mailbox_sync_flags flags)
{
	struct index_list_mailbox *ibox = INDEX_LIST_STORAGE_CONTEXT(box);

	if (mailbox_list_index_has_cache(box))
		mailbox_list_index_status_sync_init(box);
	if (!ibox->have_backend)
		mailbox_list_index_backend_sync_init(box, flags);
	return ibox->module_ctx.super.sync_init(box, flags);
}

static int
mailbox_list_index_sync_deinit(struct mailbox_sync_context *ctx,
			       struct mailbox_sync_status *status_r)
{
	struct index_list_mailbox *ibox = INDEX_LIST_STORAGE_CONTEXT(ctx->box);
	struct mailbox *box = ctx->box;

	if (ibox->module_ctx.super.sync_deinit(ctx, status_r) < 0)
		return -1;
	ctx = NULL;

	if (mailbox_list_index_has_cache(box))
		mailbox_list_index_status_sync_deinit(box);
	if (ibox->have_backend)
		return mailbox_list_index_backend_sync_deinit(box);
	else
		return 0;
}

static void mailbox_list_index_mailbox_allocated(struct mailbox *box)
{
	struct mailbox_vfuncs *v = box->vlast;
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT(box->list);
	struct index_list_mailbox *ibox;

	if (ilist == NULL)
		return;

	ibox = p_new(box->pool, struct index_list_mailbox, 1);
	ibox->module_ctx.super = *v;
	box->vlast = &ibox->module_ctx.super;
	MODULE_CONTEXT_SET(box, index_list_storage_module, ibox);

	/* for layout=index these get overridden */
	v->open = mailbox_list_index_open_mailbox;
	v->create_box = mailbox_list_index_create_mailbox;
	v->update_box = mailbox_list_index_update_mailbox;

	/* These are used by both status and backend code, but they can't both
	   be overriding the same function pointer since they share the
	   super pointer. */
	v->sync_init = mailbox_list_index_sync_init;
	v->sync_deinit = mailbox_list_index_sync_deinit;

	/* Some storages have no mailbox list index records of their own. Only
	   the backend part is still needed by them, because with
	   mailbox_list_layout=index the mailbox names exist only in the
	   mailbox list index. */
	if (mailbox_list_index_has_cache(box))
		mailbox_list_index_status_init_mailbox(v);
	ibox->have_backend = mailbox_list_index_backend_init_mailbox(box, v);
}

static struct mail_storage_hooks mailbox_list_index_hooks = {
	.mailbox_list_created = mailbox_list_index_created,
	.mail_namespaces_added = mailbox_list_index_namespaces_added,
	.mailbox_allocated = mailbox_list_index_mailbox_allocated
};

bool mailbox_list_index_is_locked(struct mailbox_list *list)
{
	struct mailbox_list_index *ilist = INDEX_LIST_CONTEXT(list);

	return ilist != NULL && ilist->index_locked;
}

void mailbox_list_index_init(void); /* called in mailbox-list-register.c */

void mailbox_list_index_init(void)
{
	mail_storage_hooks_add_internal(&mailbox_list_index_hooks);
}
