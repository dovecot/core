/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "str.h"
#include "strescape.h"
#include "hex-binary.h"
#include "var-expand-private.h"
#include "var-expand-parser-private.h"
#include "var-expand-parser.h"
#include "expansion.h"

#define MAX_PROGRAM_SIZE 8192

extern void var_expand_parser_lex_init_extra(void*, void*);

static const struct var_expand_params empty_params = {
};
static const char *const empty_variables[] = { NULL };

int var_expand_program_create(const char *str,
			      struct var_expand_program **program_r,
			      const char **error_r)
{
	int ret;
	struct var_expand_parser_state state;
	i_zero(&state);

	if (strlen(str) > MAX_PROGRAM_SIZE) {
		*error_r = t_strdup_printf("Program size exceeds maximum of %d bytes",
					   MAX_PROGRAM_SIZE);
		return -1;
	}

	pool_t pool =
		pool_alloconly_create(MEMPOOL_GROWING"var expand program", 1024);
	state.p = state.plist = p_new(pool, struct var_expand_program, 1);
	state.p->pool = pool;
	p_array_init(&state.variables, pool, 1);

	T_BEGIN {
		state.str = NULL;
		state.pool =
			pool_allocfree_create("var expand parser");
		state.input = str;
		state.left = strlen(str);
		var_expand_parser_lex_init_extra(&state, &state.scanner);
		/* 0 = OK, everything else = something went wrong */
		ret = var_expand_parser_parse(&state);
		if (ret == 0 && state.failed)
			ret = -1;
		state.error = t_strdup(state.error);
	} T_END_PASS_STR_IF(ret != 0, &state.error);

	array_append_space(&state.variables);
	state.plist->variables = array_front(&state.variables);
	i_assert(state.plist->variables != NULL);
	pool_unref(&state.pool);

	if (ret != 0) {
		*error_r = state.error;
		var_expand_program_free(&state.plist);
	} else {
		*program_r = state.plist;
	}
	i_assert(ret == 0 || *error_r != NULL);

	return ret == 0 ? 0 : -1;
}

void var_expand_program_dump(const struct var_expand_program *prog, string_t *dest)
{
	while (prog != NULL) {
		struct var_expand_statement *stmt = prog->first;
		while (stmt != NULL) {
			const char *or_var = "";
			if (stmt == prog->first && !prog->only_literal)
				or_var = " or variable";
			str_printfa(dest, "function%s %s\n", or_var, stmt->function);
			struct var_expand_parameter_iter_context *ctx =
				var_expand_parameter_iter_init(stmt);
			while (var_expand_parameter_iter_more(ctx)) {
				const struct var_expand_parameter *par =
					var_expand_parameter_iter_next(ctx);
				var_expand_parameter_dump(dest, par);
			}
			stmt = stmt->next;
		}
		prog = prog->next;
	}
}

static void prepare_state(const struct var_expand_params *params,
			  struct var_expand_state *state_r)
{
	i_zero(state_r);
	i_assert(params != NULL);

	i_assert((params->table == NULL && params->tables_arr == NULL) ||
		 (params->table != NULL && params->tables_arr == NULL) ||
		 (params->table == NULL && params->tables_arr != NULL));

	i_assert((params->providers == NULL && params->providers_arr == NULL) ||
		 (params->providers != NULL && params->providers_arr == NULL) ||
		 (params->providers == NULL && params->providers_arr != NULL));

	size_t num_tables = 0;
	if (params->tables_arr != NULL) {
		while (params->tables_arr[num_tables] != NULL)
			num_tables++;
	}
	size_t num_providers = 0;
	if (params->providers_arr != NULL) {
		while (params->providers_arr[num_providers] != NULL)
		     num_providers++;
	}
	size_t num_contexts = I_MAX(num_tables, num_providers);

	/* ensure contexts are properly terminated. */
	i_assert(params->contexts == NULL ||
		 params->contexts[num_contexts] == var_expand_contexts_end);

	state_r->params = params;
	state_r->result = str_new(default_pool, 32);
	state_r->transfer = str_new(default_pool, 32);
}

static int
var_expand_program_execute_one_real(const struct var_expand_program *program,
				    const struct var_expand_params *params,
				    struct var_expand_state *state,
				    const char **error_r)
{
	int ret = 0;
	const struct var_expand_statement *stmt = program->first;
	if (stmt == NULL) {
		/* skip empty programs */
		return 0;
	}
	T_BEGIN {
		while (stmt != NULL) {
			bool first = stmt == program->first;
			if (!var_expand_execute_stmt(state, stmt,
						     first, error_r)) {
				ret = -1;
				break;
			}
			stmt = stmt->next;
		}
	} T_END_PASS_STR_IF(ret < 0, error_r);
	if (ret < 0)
		return ret;
	if (state->transfer_binary)
		var_expand_state_set_transfer(state,
				binary_to_hex(state->transfer->data, state->transfer->used));
	if (state->transfer_set) {
		if (!program->only_literal && params->escape_func != NULL &&
		    !state->transfer_safe) {
			const char *escaped;
			if (params->escape_func(str_c(state->transfer), &escaped,
						params->escape_context, error_r) < 0)
				return -1;
			str_append(state->result, escaped);
		} else
			str_append_str(state->result, state->transfer);
	} else {
		*error_r = state->delayed_error != NULL ?
			t_strdup(state->delayed_error) : "No value to expand";
		ret = -1;
	}
	var_expand_state_unset_transfer(state);
	return ret;
}

int var_expand_program_execute_one(string_t *dest, const struct var_expand_program *program,
				   const struct var_expand_params *params, const char **error_r)
{
	int ret = 0;
	struct var_expand_state state;
	if (params == NULL)
		params = &empty_params;
	prepare_state(params, &state);

	*error_r = NULL;

	ret = var_expand_program_execute_one_real(program, params, &state, error_r);

	if (state.delayed_error != NULL) {
		*error_r = t_strdup(state.delayed_error);
		ret = -1;
	}
	str_free(&state.transfer);
	i_free(state.delayed_error);
	/* only write to dest on success */
	if (ret == 0)
		str_append_str(dest, state.result);
	str_free(&state.result);
	i_assert(ret == 0 || *error_r != NULL);

	return ret;
}

int var_expand_program_execute(string_t *dest, const struct var_expand_program *program,
			       const struct var_expand_params *params, const char **error_r)
 {
	int ret = 0;
	struct var_expand_state state;
	if (params == NULL)
		params = &empty_params;
	prepare_state(params, &state);

	*error_r = NULL;

	while (program != NULL) {
		ret = var_expand_program_execute_one_real(program, params, &state, error_r);
		if (ret == -1)
			break;
		program = program->next;
	};
	if (state.delayed_error != NULL) {
		*error_r = t_strdup(state.delayed_error);
		ret = -1;
	}
	str_free(&state.transfer);
	i_free(state.delayed_error);
	/* only write to dest on success */
	if (ret == 0)
		str_append_str(dest, state.result);
	str_free(&state.result);
	i_assert(ret == 0 || *error_r != NULL);

	return ret;
}

const char *const *
var_expand_program_variables(const struct var_expand_program *program)
{
	return program->variables;
}

bool var_expand_program_has_variable(const struct var_expand_program *program,
				     const char *variable, bool first_program_only)
{
	if (!first_program_only) {
		const char *const *vars = var_expand_program_variables(program);
		return vars != NULL && str_array_find(vars, variable);
	}

	const struct var_expand_statement *stmt = program->first;
	if (stmt == NULL)
		return FALSE;
	if (stmt->params == NULL && strcmp(stmt->function, variable) == 0)
		return TRUE;
	while (stmt != NULL) {
		const struct var_expand_parameter *par = stmt->params;
		while (par != NULL) {
			if (par->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE &&
			    strcmp(par->value.str, variable) == 0)
				return TRUE;
			par = par->next;
		}
		stmt = stmt->next;
	}
	return FALSE;
}

bool var_expand_program_has_filter(const struct var_expand_program *program,
				   const char *filter)
{
	const struct var_expand_statement *stmt = program->first;
	if (stmt == NULL)
		return FALSE;
	for (stmt = stmt->next; stmt != NULL; stmt = stmt->next) {
		if (strcmp(stmt->function, filter) == 0)
			return TRUE;
	}
	return FALSE;
}

void var_expand_program_free(struct var_expand_program **_program)
{
	struct var_expand_program *program = *_program;
	if (program == NULL)
		return;
	*_program = NULL;

	pool_unref(&program->pool);
}

/* Export code */

/* Encodes numbers in 7-bit bytes, using 8th to indicate
   that the number continues. Uses little endian encoding
   to allow this. */
static void export_number(string_t *dest, intmax_t number)
{
	unsigned char b;
	uintmax_t uval;

	/* fast path - store any non-negative number that's smaller than
	   127 as number + 1, including 0. */
	if (number >= 0 && number < 0x7f) {
		b = number + 1;
		str_append_c(dest, b);
		return;
	}

	/* Store sign with 0x80, so we can differentiate
	   from fast path. */
	if (number < 0) {
		str_append_c(dest, 0x80 | '-');
		uval = -(uintmax_t)number;
	} else {
		str_append_c(dest, 0x80 | '+');
		uval = (uintmax_t)number;
	}

	/* Store the number in 7-bit chunks
	   so we can use the 8th bit for indicating
	   whether the number continues. */
	while (uval > 0) {
		if (uval > 0x7f)
			b = 0x80;
		else
			b = 0x0;
		b |= uval & 0x7f;
		uval >>= 7;
		str_append_c(dest, b);
	}
}

static void var_expand_program_export_one(const struct var_expand_program *program,
					  string_t *dest)
{
	const struct var_expand_statement *stmt = program->first;
	while (stmt != NULL) {
		str_append(dest, stmt->function);
		str_append_c(dest, '\1');
		const struct var_expand_parameter *param = stmt->params;
		while (param != NULL) {
			if (param->key != NULL)
				str_append(dest, param->key);
			str_append_c(dest, '\1');
			switch (param->value_type) {
			case VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING:
				str_append_c(dest, 's');
				str_append_tabescaped(dest, param->value.str);
				str_append_c(dest, '\r');
				break;
			case VAR_EXPAND_PARAMETER_VALUE_TYPE_INT:
				str_append_c(dest, 'i');
				export_number(dest, param->value.num);
				break;
			case VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE:
				str_append_c(dest, 'v');
				str_append_tabescaped(dest, param->value.str);
				str_append_c(dest, '\r');
				break;
			default:
				i_unreached();
			}
			param = param->next;
			if (param != NULL)
				str_append_c(dest, '\1');
		}
		str_append_c(dest, '\t');
		stmt = stmt->next;
		if (stmt != NULL)
			str_append_c(dest, '\1');
		else
			str_append_c(dest, '\t');
	}
	const char *const *vars = program->variables;

	for (; vars != NULL && *vars != NULL; vars++) {
		/* ensure variable has no \1 in name */
		i_assert(strchr(*vars, '\1') == NULL);
		str_append(dest, *vars);
		str_append_c(dest, '\1');
	}
	str_append_c(dest, '\t');
}

void var_expand_program_export_append(string_t *dest,
				      const struct var_expand_program *program)
{
	i_assert(program != NULL);
	i_assert(dest != NULL);

	while (program != NULL) {
		if (program->only_literal) {
			i_assert(program->first->params->value_type ==
				 VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING);
			str_append_c(dest, '\1');
			str_append_tabescaped(dest, program->first->params->value.str);
			str_append_c(dest, '\r');
		} else {
			str_append_c(dest, '\2');
			var_expand_program_export_one(program, dest);
		}

		program = program->next;
	}
}

const char *var_expand_program_export(const struct var_expand_program *program)
{
	string_t *dest = t_str_new(64);
	var_expand_program_export_append(dest, program);
	return str_c(dest);
}

static bool
var_expand_statement_is_infix_calculate(const struct var_expand_statement *stmt,
					bool is_first)
{
	if (is_first || strcmp(stmt->function, "calculate") != 0)
		return FALSE;

	const struct var_expand_parameter *op = stmt->params;
	if (op == NULL || op->key != NULL || op->idx != 0 ||
	    op->value_type != VAR_EXPAND_PARAMETER_VALUE_TYPE_INT ||
	    op->value.num < 0 || op->value.num >= VAR_EXPAND_STATEMENT_OPER_COUNT)
		return FALSE;

	const struct var_expand_parameter *rhs = op->next;
	if (rhs == NULL || rhs->next != NULL ||
	    rhs->key != NULL || rhs->idx != 1)
		return FALSE;

	return rhs->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_INT ||
	       rhs->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE;
}

static void
var_expand_program_to_string_calculate(const struct var_expand_statement *stmt,
				       string_t *dest)
{
	if (str_len(dest) > 0)
		str_append_c(dest, ' ');
	switch (stmt->params->value.num) {
	case VAR_EXPAND_STATEMENT_OPER_PLUS:
		str_append_c(dest, '+');
		break;
	case VAR_EXPAND_STATEMENT_OPER_MINUS:
		str_append_c(dest, '-');
		break;
	case VAR_EXPAND_STATEMENT_OPER_STAR:
		str_append_c(dest, '*');
		break;
	case VAR_EXPAND_STATEMENT_OPER_SLASH:
		str_append_c(dest, '/');
		break;
	case VAR_EXPAND_STATEMENT_OPER_MODULO:
		str_append_c(dest, '%');
		break;
	case VAR_EXPAND_STATEMENT_OPER_COUNT:
	default:
		i_unreached();
	}
	const struct var_expand_parameter *rhs = stmt->params->next;
	str_append_c(dest, ' ');
	if (rhs->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE)
		str_append(dest, rhs->value.str);
	else
		str_printfa(dest, "%jd", rhs->value.num);
}

void
var_expand_program_to_string_append_one(string_t *dest,
					const struct var_expand_program *program)
{
	if (program->only_literal) {
		i_assert(program->first->params->value_type ==
			 VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING);
		str_append(dest, program->first->params->value.str);
		return;
	}
	str_append(dest, "%{");
	const struct var_expand_statement *stmt = program->first;
	while (stmt != NULL) {
		bool braces = FALSE;
		if (var_expand_statement_is_infix_calculate(stmt,
							    stmt == program->first)) {
			var_expand_program_to_string_calculate(stmt, dest);
			goto next;
		}
		str_append(dest, stmt->function);
		const struct var_expand_parameter *param = stmt->params;
		if (param != NULL) {
			str_append_c(dest, '(');
			braces = TRUE;
		}
		while (param != NULL) {
			if (param->key != NULL) {
				str_append(dest, param->key);
				str_append_c(dest, '=');
			}
			switch (param->value_type) {
			case VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING:
				str_append_c(dest, '\'');
				str_append_escaped(dest, param->value.str,
						   strlen(param->value.str));
				str_append_c(dest, '\'');
				break;
			case VAR_EXPAND_PARAMETER_VALUE_TYPE_INT:
				str_printfa(dest, "%jd", param->value.num);
				break;
			case VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE:
				str_append(dest, param->value.str);
				break;
			default:
				i_unreached();
			}
			param = param->next;
			if (param != NULL)
				str_append(dest, ", ");
		}
		if (braces)
			str_append_c(dest, ')');
next:		stmt = stmt->next;
		if (stmt != NULL &&
		    !var_expand_statement_is_infix_calculate(stmt, FALSE))
			str_append(dest, " | ");
	}
	str_append_c(dest, '}');
}

void var_expand_program_to_string_append(string_t *dest,
					 const struct var_expand_program *program)
{
	i_assert(program != NULL);
	i_assert(dest != NULL);

	while (program != NULL) {
		var_expand_program_to_string_append_one(dest, program);
		program = program->next;
	}
}

const char *var_expand_program_to_string_one(const struct var_expand_program *program)
{
	string_t *dest = t_str_new(64);
	var_expand_program_to_string_append_one(dest, program);
	return str_c(dest);
}

const char *var_expand_program_to_string(const struct var_expand_program *program)
{
	string_t *dest = t_str_new(64);
	var_expand_program_to_string_append(dest, program);
	return str_c(dest);
}

/* Import code */

static ssize_t extract_name(pool_t pool, const char *data, size_t size,
			    const char **value_r, const char **error_r)
{
	if (size == 0) {
		*error_r = "Missing end of name";
		return -1;
	}

	const char *ptr = memchr(data, '\1', size);
	if (ptr == NULL) {
		*error_r = "Missing end of name";
		return -1;
	}
	size_t len = (size_t)(ptr - data);
	if (len >= SSIZE_T_MAX) {
		*error_r = "Name too long";
		return -1;
	}
	if (len == 0) {
		*value_r = NULL;
		return 1;
	}
	*value_r = p_strdup_until(pool, data, ptr);
	return (ssize_t)(len + 1);
}

static ssize_t extract_value(pool_t pool, const char *data, size_t size,
			     const char **value_r, const char **error_r)
{
	if (size == 0) {
		*error_r = "Missing end of string";
		return -1;
	}

	const char *ptr = memchr(data, '\r', size);
	if (ptr == NULL) {
		*error_r = "Missing end of string";
		return -1;
	}
	size_t len = (size_t)(ptr - data);
	if (len >= SSIZE_T_MAX) {
		*error_r = "String too long";
		return -1;
	}
	string_t *unescaped = str_new(pool, len);
	str_append_tabunescaped(unescaped, data, len);
	*value_r = str_c(unescaped);
	/* make sure we end up in right place. */
	return (ssize_t)(len + 1);
}

static ssize_t extract_number(const char *data, size_t size, intmax_t *value_r,
			      const char **error_r)
{
	if (size == 0) {
		*error_r = "Too short number";
		return -1;
	}

	const unsigned char *ptr = (const unsigned char*)data;
	bool negative;
	size_t len = 1;

	if ((*ptr & 0x80) == 0) {
		if (*ptr == 0) {
			*error_r = "Unknown number";
			return -1;
		}
		/* fast path for small positive number */
		intmax_t number = *ptr;
		*value_r = number - 1;
		return 1;
	}

	if (size < 2) {
		*error_r = "Too short number";
		return -1;
	}

	const char sign = (char)(*ptr - 0x80);
	if (sign == '+') {
		negative = FALSE;
	} else if (sign == '-') {
		negative = TRUE;
	} else {
		*error_r = "Unknown number";
		return -1;
	}
	size--;
	ptr++;

	const size_t max_bytes = (sizeof(uintmax_t) * CHAR_BIT + 6) / 7;
	uintmax_t value = 0;
	unsigned int shift = 0;
	size_t max_size = I_MIN(size, max_bytes);
	bool finished = FALSE;
	bool overflow = FALSE;

	for (size_t i = 0; i < max_size; i++) {
		unsigned char chunk = *ptr & 0x7f;
		len++;
		if (shift >= sizeof(uintmax_t) * CHAR_BIT ||
		    (shift > 0 &&
		     ((uintmax_t)chunk >> (sizeof(uintmax_t) * CHAR_BIT - shift)) != 0))
			overflow = TRUE;
		else
			value |= (uintmax_t)chunk << shift;
		/* if high bit is set, the number continues */
		if ((*ptr & 0x80) == 0) {
			finished = TRUE;
			break;
		}
		shift += 7;
		ptr++;
	}

	if (!finished) {
		*error_r = "Unfinished number";
		return -1;
	}
	if (overflow) {
		*error_r = "Number out of range";
		return -1;
	}

	if (negative) {
		if (value > (uintmax_t)INTMAX_MAX + 1) {
			*error_r = "Number out of range";
			return -1;
		}
		*value_r = (intmax_t)(0 - value);
	} else {
		if (value > (uintmax_t)INTMAX_MAX) {
			*error_r = "Number out of range";
			return -1;
		}
		*value_r = (intmax_t)value;
	}

	return (ssize_t)len;
}

#define ADVANCE_INPUT(count) \
	STMT_START { \
		if (unlikely(size < (size_t)(count))) { \
			*error_r = "Premature end of data"; \
			return -1; \
		} \
		data = data + (count); \
		size = size - (size_t)(count); \
	} STMT_END

static ssize_t var_expand_program_import_stmt(const char *data, size_t size,
					      struct var_expand_program *program,
					      const char **error_r)
{
	const char *name;
	const char *value;
	size_t orig_size = size;

	/* normal program, starts with filter name */
	ssize_t ret = extract_name(program->pool, data, size, &name, error_r);
	if (ret < 0)
		return -1;
	if (name == NULL) {
		*error_r = "missing function name";
		return -1;
	}
	ADVANCE_INPUT(ret);

	struct var_expand_statement *stmt =
		p_new(program->pool, struct var_expand_statement, 1);

	if (program->first == NULL)
		program->first = stmt;
	else {
		 struct var_expand_statement *ptr = program->first;
		 while (ptr->next != NULL) ptr = ptr->next;
		 ptr->next = stmt;
	}

	stmt->function = name;
	struct var_expand_parameter *prev = NULL;
	int idx = -1;

	while (size > 0 && *data != '\t') {
		struct var_expand_parameter *param =
			p_new(program->pool, struct var_expand_parameter, 1);
		/* check if it's named parameter */
		if (*data == '\1') {
			if (idx == INT_MAX) {
				*error_r = "Too many parameters";
				return -1;
			}
			param->idx = ++idx;
			ADVANCE_INPUT(1);
		} else {
			ret = extract_name(program->pool, data, size,
					   &name, error_r);
			if (ret < 0)
				return -1;
			ADVANCE_INPUT(ret);
			param->idx = -1;
			param->key = name;
		}

		if (size < 1) {
			*error_r = "Premature end of data";
			return -1;
		}

		/* check the parameter type */
		switch (*data) {
		case 's':
			param->value_type =
				VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING;
			break;
		case 'i':
			param->value_type =
				VAR_EXPAND_PARAMETER_VALUE_TYPE_INT;
			break;
		case 'v':
			param->value_type =
				VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE;
			break;
		default:
			*error_r = "Unsupported parameter type";
			return -1;
		}
		ADVANCE_INPUT(1);

		if (size == 0) {
			*error_r = "Premature end of data";
			return -1;
		}

		if (param->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING ||
		    param->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_VARIABLE) {
			ret = extract_value(program->pool, data, size,
					    &value, error_r);
			if (ret < 0)
				return -1;
			ADVANCE_INPUT(ret);
			param->value.str = value;
		} else if (param->value_type == VAR_EXPAND_PARAMETER_VALUE_TYPE_INT) {
			ret = extract_number(data, size, &param->value.num,
					     error_r);
			if (ret < 0)
				return -1;

			ADVANCE_INPUT(ret);
		} else {
			*error_r = "Unsupported value type";
			return -1;
		}

		if (prev == NULL)
			stmt->params = param;
		else
			prev->next = param;
		prev = param;

		if (size > 0 && *data == '\t') {
			break;
		} else if (size > 0 && *data == '\1') {
			ADVANCE_INPUT(1);
		} else {
			*error_r = "Missing parameter end";
			return -1;
		}
	}

	if (size >= 1 && *data != '\t') {
		*error_r = "Missing parameter statement end";
		return -1;
	}

	ADVANCE_INPUT(1);

	size_t consumed = orig_size - size;
	if (consumed > SSIZE_T_MAX) {
		*error_r = "Statement too long";
		return -1;
	}
	return (ssize_t)consumed;
}

static int var_expand_program_import_one(const char **_data, size_t *_size,
					 struct var_expand_program *program,
					 const char **error_r)
{
	const char *data = *_data;
	size_t size = *_size;
	const char *value;
	ssize_t ret;

	program->variables = empty_variables;

	/* Only literal */
	if (*data == '\1') {
		ADVANCE_INPUT(1);
		ret = extract_value(program->pool, data, size, &value, error_r);
		if (ret < 0)
			return -1;
		ADVANCE_INPUT(ret);

		/* just literal data */
		struct var_expand_statement *stmt =
			p_new(program->pool, struct var_expand_statement, 1);
		struct var_expand_parameter *param =
			p_new(program->pool, struct var_expand_parameter, 1);
		param->idx = 0;
		param->value_type = VAR_EXPAND_PARAMETER_VALUE_TYPE_STRING;
		param->value.str = value;
		stmt->params = param;
		stmt->function = "literal";
		program->first = stmt;
		program->only_literal = TRUE;
	/* A full program */
	} else if (*data == '\2') {
		ADVANCE_INPUT(1);
		while (size > 0 && *data != '\t') {
			ret = var_expand_program_import_stmt(data, size, program, error_r);
			if (ret < 0)
				return -1;
			ADVANCE_INPUT(ret);
			if (size > 0 && *data == '\t') {
				ADVANCE_INPUT(1);
				break;
			} else if (size == 0 || *data != '\1') {
				*error_r = "Missing statement end";
				return -1;
			}
			ADVANCE_INPUT(1);
			if (size == 0 || *data == '\t') {
				*error_r = "Premature end of data";
				return -1;
			}
		}
		/* And finally there should be variables */
		if (size > 0 && *data != '\t') {
			const char *ptr = memchr(data, '\t', size);
			if (ptr == NULL) {
				*error_r = "Missing variables end";
				return -1;
			}
			size_t len = (size_t)(ptr - data);
			/* ensure data is properly terminated, since
			   p_strsplit() expects a NUL terminated string. */
			const char *variables = t_strdup_until(data, ptr);
			program->variables = (const char *const *)
				p_strsplit(program->pool, variables, "\1");
			ADVANCE_INPUT(len + 1);
		} else {
			ADVANCE_INPUT(1);
		}
	} else {
		*error_r = "Unknown input";
		return -1;
	}
	*_data = data;
	*_size = size;

	return 0;
}

int var_expand_program_import_sized(const char *data, size_t size,
				    struct var_expand_program **program_r,
				    const char **error_r)
{
	i_assert(data != NULL);

	/* The absolute minimum program is \2 \t or \1 \r. */
	if (size < 2) {
		*error_r = "Too short";
		return -1;
	}

	pool_t pool = pool_alloconly_create(MEMPOOL_GROWING"var expand program", size);
	struct var_expand_program *prev = NULL;
	struct var_expand_program *first = NULL;
	int ret;

	while (size > 0) {
		struct var_expand_program *program =
			p_new(pool, struct var_expand_program, 1);
		program->pool = pool;
		T_BEGIN {
			ret = var_expand_program_import_one(&data, &size,
							    program, error_r);
		} T_END_PASS_STR_IF(ret < 0, error_r);
		if (ret < 0)
			break;
		if (first == NULL)
			first = program;
		if (prev != NULL)
			prev->next = program;
		prev = program;
	}

	if (ret < 0)
		pool_unref(&pool);
	else
		*program_r = first;

	return ret;
}

int var_expand_program_import(const char *data,
			      struct var_expand_program **program_r,
			      const char **error_r)
{
	i_assert(data != NULL);
	return var_expand_program_import_sized(data, strlen(data), program_r,
					       error_r);
}
