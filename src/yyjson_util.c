/*
 * Copyright Con Kolivas 2026
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 3 of the License, or (at your option)
 * any later version.  See COPYING for more details.
 */

#include "config.h"

#include <stdarg.h>
#include <string.h>
#include "libckpool.h"
#include "yyjson.h"

/* yyjson custom allocator using ckalloc */
static void *ck_yyjson_malloc(void *ctx, size_t size)
{
	(void)ctx;
	return ckalloc(size);
}

static void *ck_yyjson_realloc(void *ctx, void *ptr, size_t old_size, size_t size)
{
	(void)ctx;
	(void)old_size;   /* ckpool's ckrealloc doesn't need the old size */
	return ckrealloc(ptr, size);
}

static void ck_yyjson_free(void *ctx, void *ptr)
{
	(void)ctx;
	free(ptr);
}

const yyjson_alc ckyyalc = {
	.malloc  = ck_yyjson_malloc,
	.realloc = ck_yyjson_realloc,
	.free    = ck_yyjson_free,
	.ctx     = NULL
};

static void yyjson_mut_pack_skip(const char **pp)
{
	const char *p = *pp;

	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',' || *p == ':')
		p++;

	*pp = p;
}

static yyjson_mut_val *yyjson_mut_pack_value(yyjson_mut_doc *doc,
					     const char **pp,
					     va_list *ap)
{
	yyjson_mut_pack_skip(pp);
	const char *p = *pp;

	if (*p == '\0')
		return NULL;

	char c = *p++;
	yyjson_mut_val *val = NULL;

	switch (c) {
	case 's':
		{
			const char *str = va_arg(*ap, const char *);
			if (!str)
				return NULL;
			val = yyjson_mut_strcpy(doc, str);
			break;
		}
	case 'n':
		val = yyjson_mut_null(doc);
		break;
	case 'b':
		{
			int b = va_arg(*ap, int);
			val = yyjson_mut_bool(doc, b != 0);
			break;
		}
	case 'i':
		{
			int i = va_arg(*ap, int);
			val = yyjson_mut_int(doc, i);
			break;
		}
	case 'I':
		{
			int64_t i = va_arg(*ap, int64_t);
			val = yyjson_mut_int(doc, i);
			break;
		}
	case 'f':
	case 'F':
		{
			double d = va_arg(*ap, double);
			val = yyjson_mut_real(doc, d);
			break;
		}
	case 'o':
		{
			/* Deep copy the value into doc so callers may pass
			 * values belonging to any document */
			yyjson_mut_val *obj = va_arg(*ap, yyjson_mut_val *);

			/* A missing value, such as the id of a message
			 * sent without one, is null rather than failing
			 * the whole document */
			if (!obj) {
				val = yyjson_mut_null(doc);
				break;
			}
			val = yyjson_mut_val_mut_copy(doc, obj);
			if (!val)
				return NULL;
			break;
		}
	case '[':
		{
			val = yyjson_mut_arr(doc);
			if (!val)
				return NULL;

			for (;;) {
				yyjson_mut_pack_skip(&p);
				if (*p == ']') {
					p++;
					break;
				}
				yyjson_mut_val *item = yyjson_mut_pack_value(doc, &p, ap);
				if (!item || !yyjson_mut_arr_append(val, item))
					return NULL;
			}
			break;
		}
	case '{':
		{
			val = yyjson_mut_obj(doc);
			if (!val)
				return NULL;

			for (;;) {
				yyjson_mut_pack_skip(&p);
				if (*p == '}') {
					p++;
					break;
				}
				if (*p != 's')
					return NULL;
				p++; /* consume 's' */

				const char *key = va_arg(*ap, const char *);
				if (!key)
					return NULL;

				yyjson_mut_val *key_val = yyjson_mut_strcpy(doc, key);
				if (!key_val)
					return NULL;

				yyjson_mut_val *item_val = yyjson_mut_pack_value(doc, &p, ap);
				if (!item_val || !yyjson_mut_obj_add(val, key_val, item_val))
					return NULL;
			}
			break;
		}
	default:
		return NULL;
	}

	*pp = p;
	return val;
}

/* Verifies the number and type of arguments at a pack call site match the
 * format string, types being the class characters built up by the
 * YYPACK_TYPES macro. Returns NULL on success or an error description. */
static const char *yyjson_pack_typecheck(const char *fmt, const char *types)
{
	int n = 0;

	while (*fmt) {
		char want;

		switch (*fmt++) {
		case 's':
			want = 's';
			break;
		case 'b':
		case 'i':
			want = 'i';
			break;
		case 'I':
			want = 'I';
			break;
		case 'f':
		case 'F':
			want = 'f';
			break;
		case 'o':
			want = 'o';
			break;
		case 'n':
		case '{':
		case '}':
		case '[':
		case ']':
		case ':':
		case ',':
		case ' ':
		case '\t':
		case '\n':
		case '\r':
			continue;
		default:
			return "invalid format specifier";
		}
		if (unlikely(!types[n]))
			return "too few arguments for format";
		if (unlikely(types[n] != want))
			return "argument type mismatch";
		n++;
	}
	if (unlikely(types[n]))
		return "too many arguments for format";
	return NULL;
}

/* Emulates the simpler functionality of libjansson's json_pack. Called via
 * the yyjson_mut_pack macro wrapper which checks call site correctness. */
yyjson_mut_doc *_yyjson_mut_pack(const char *file, const char *func, const int line,
				 const char *types, const char *fmt, ...)
{
	const char *err;

	if (unlikely(!fmt || !*fmt))
		return NULL;

	err = yyjson_pack_typecheck(fmt, types);
	if (unlikely(err)) {
		LOGEMERG("%s in yyjson_mut_pack fmt \"%s\" from %s %s:%d",
			 err, fmt, file, func, line);
		return NULL;
	}

	yyjson_mut_doc *doc = yyjson_mut_doc_new(&ckyyalc);
	if (!doc)
		return NULL;

	va_list ap;
	va_start(ap, fmt);

	const char *p = fmt;
	yyjson_mut_val *root = yyjson_mut_pack_value(doc, &p, &ap);

	va_end(ap);

	if (!root) {
		yyjson_mut_doc_free(doc);
		return NULL;
	}

	yyjson_mut_pack_skip(&p);
	if (*p != '\0') {
		yyjson_mut_doc_free(doc);
		return NULL;
	}

	yyjson_mut_doc_set_root(doc, root);
	return doc;
}

yyjson_mut_val *_yyjson_mut_pack_val(const char *file, const char *func, const int line,
				     const char *types, yyjson_mut_doc *doc, const char *fmt, ...)
{
	const char *err;

	if (unlikely(!doc || !fmt || !*fmt))
		return NULL;

	err = yyjson_pack_typecheck(fmt, types);
	if (unlikely(err)) {
		LOGEMERG("%s in yyjson_mut_pack_val fmt \"%s\" from %s %s:%d",
			 err, fmt, file, func, line);
		return NULL;
	}

	va_list ap;
	va_start(ap, fmt);

	const char *p = fmt;
	yyjson_mut_val *val = yyjson_mut_pack_value(doc, &p, &ap);

	va_end(ap);

	if (!val)
		return NULL;

	yyjson_mut_pack_skip(&p);
	if (*p != '\0')
		return NULL;

	return val;
}

/* An {"error": <message>} reply for the control socket API */
yyjson_mut_doc *yyjson_errormsg(const char *fmt, ...)
{
	yyjson_mut_doc *doc = yyjson_mut_doc_new(&ckyyalc);
	yyjson_mut_val *root = yyjson_mut_obj(doc);
	char *msg;
	va_list ap;

	va_start(ap, fmt);
	VASPRINTF(&msg, fmt, ap);
	va_end(ap);
	yyjson_mut_obj_add_strcpy(doc, root, "error", msg);
	yyjson_mut_doc_set_root(doc, root);
	dealloc(msg);
	return doc;
}

/* The error reply for an API request whose argument failed to parse */
yyjson_mut_doc *yyjson_encode_errormsg(const yyjson_read_err *err_val)
{
	return yyjson_errormsg("Failed to decode JSON at position %zu: %s", err_val->pos,
			       err_val->msg ? err_val->msg : "unknown error");
}

/* Send an API reply as one unix message to the client on sockd, freeing doc
 * whatever happens. A handler that failed to build its reply, leaving doc
 * NULL, still answers with an error rather than closing on its client. */
void send_api_yyresponse(yyjson_mut_doc *doc, const int sockd)
{
	static const char *write_failed = "{\"error\":\"Failed to write response\"}";
	char *response;

	if (unlikely(!doc))
		doc = yyjson_errormsg("Failed to create response");
	/* A stat that is not finite, or a name that is not valid UTF-8, must
	 * not cost the whole reply. Allowing invalid UTF-8 alone would copy it
	 * through as invalid JSON; escaping makes it U+FFFD and the reply
	 * plain ASCII. */
	response = yyjson_mut_write(doc, YYJSON_WRITE_INF_AND_NAN_AS_NULL |
				    YYJSON_WRITE_ALLOW_INVALID_UNICODE |
				    YYJSON_WRITE_ESCAPE_UNICODE, NULL);
	yyjson_mut_doc_free(doc);
	if (unlikely(!response))
		LOGWARNING("Failed to write API response");
	if (sockd >= 0)
		send_unix_msg(sockd, response ? response : write_failed);
	dealloc(response);
}
