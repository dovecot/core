/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "lib.h"
#include "array.h"
#include "str.h"
#include "hex-dec.h"
#include "hex-binary.h"
#include "unichar.h"
#include "rfc4514-parser.h"

#include <ctype.h>

#define DER_TAG_UTF8_STRING 0x0c
#define DER_TAG_NUMERIC_STRING 0x12
#define DER_TAG_PRINTABLE_STRING 0x13
#define DER_TAG_T61_STRING 0x14
#define DER_TAG_IA5_STRING 0x16
#define DER_TAG_VISIBLE_STRING 0x1a
#define DER_TAG_UNIVERSAL_STRING 0x1c
#define DER_TAG_BMP_STRING 0x1e
/* The longest definite length that is accepted, in bytes. */
#define DER_MAX_LENGTH_BYTES 4

struct dn_bufs {
	/* The unescaped value, or the bytes of a hexstring. */
	string_t *value;
	/* A decoded hexstring converted to UTF-8. */
	string_t *converted;
	/* Used only by dn_value_finish(), which never gets data that is in
	   them. */
	string_t *scratch[2];
};

/* Parses a DN string as specified by RFC 4514, Section 3:

     distinguishedName = [ relativeDistinguishedName
         *( COMMA relativeDistinguishedName ) ]
     relativeDistinguishedName = attributeTypeAndValue
         *( PLUS attributeTypeAndValue )
     attributeTypeAndValue = attributeType EQUALS attributeValue
     attributeType = descr / numericoid
     attributeValue = string / hexstring
     string = [ ( leadchar / pair ) [ *( stringchar / pair )
         ( trailchar / pair ) ] ]
     pair = ESC ( ESC / special / hexpair )
     special = escaped / SPACE / SHARP / EQUALS
     escaped = DQUOTE / PLUS / COMMA / SEMI / LANGLE / RANGLE
     hexstring = SHARP 1*hexpair
     hexpair = HEX HEX

   leadchar, stringchar and trailchar are UTF-8 characters other than ESC,
   NUL and the escaped characters. leadchar is also not SPACE or SHARP and
   trailchar is not SPACE.

   Differences from the grammar:
   - attributeType is any run of letters, digits, '-', '.' and '_'. The
     descr and numericoid syntax isn't checked.
   - A hexstring is the DER encoding of the AttributeValue. A primitive,
     definite-length encoding of UTF8String, NumericString,
     PrintableString, T61String, IA5String, VisibleString, BMPString or
     UniversalString is decoded to text. The five one-byte types are read
     as Latin-1, which is what OpenSSL does for them, although T.61 isn't
     Latin-1. Any other tag, a constructed or indefinite-length encoding,
     a length that doesn't match the data, or an invalid code point
     leaves the attribute unmatchable.
   - A byte sequence that isn't valid UTF-8, and NUL from a hexpair or a
     decoded hexstring, is replaced with U+FFFD rather than rejected.
   - Values are NFC normalized in the stream-safe form, which can insert a
     U+034F into a run of more than 30 non-starters.
   - A keyword of attributeType is matched case-insensitively, as RFC 4512,
     Section 1.4 says, except uid and UID, which OpenSSL uses for two
     different attributes. Any other case of them is returned as written.
   - attributeType is returned in a canonical spelling if it is one of the
     keywords of the table in RFC 4514, Section 3, emailAddress, uid or
     OpenSSL's street, or the OID of one of them: 2.5.4.3 gives CN. */

static bool dn_is_special(char c)
{
	/* RFC 4514, Section 3:

	   pair = ESC ( ESC / special / hexpair )
	   special = escaped / SPACE / SHARP / EQUALS
	   escaped = DQUOTE / PLUS / COMMA / SEMI / LANGLE / RANGLE

	   This is ESC and <special>, the characters that can follow ESC other
	   than a hexpair. */
	return strchr("\"+,;<>\\ #=", c) != NULL;
}

static bool dn_is_type_char(char c)
{
	/* RFC 4514, Section 3:

	   attributeType = descr / numericoid

	   RFC 4512, Section 1.4:

	   keystring = leadkeychar *keychar
	   leadkeychar = ALPHA
	   keychar = ALPHA / DIGIT / HYPHEN
	   number = DIGIT / ( LDIGIT 1*DIGIT )
	   numericoid = number 1*( DOT number )
	   descr = keystring

	   This is wider than these rules, see "Differences from the grammar".
	 */
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

static char dn_ascii_lower(char c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

/* The attribute types that are returned in a canonical spelling, which is the
   name in the table. The keywords are from the table in RFC 4514, Section 3,
   except that street is OpenSSL's spelling, since STREET can't be resolved by
   OpenSSL. emailAddress and uid aren't in the RFC table, but OpenSSL writes
   them. A name matches regardless of case, as RFC 4512, Section 1.4 says,
   unless exact_case is set.

   No two names may be equal when case is ignored, unless both set exact_case.
   OpenSSL has more pairs that differ only by case, such as Mail and mail, and
   one of them would otherwise be returned as the other. */
static const struct {
	const char *name;
	const char *oid;
	/* Another attribute differs from this name only by case: OpenSSL
	   writes uid for uniqueIdentifier and UID for userId. Only the exact
	   spelling matches, so that no case variant is taken for the wrong
	   attribute. */
	bool exact_case;
} dn_known_types[] = {
	{ "CN", "2.5.4.3", FALSE },
	{ "L", "2.5.4.7", FALSE },
	{ "ST", "2.5.4.8", FALSE },
	{ "O", "2.5.4.10", FALSE },
	{ "OU", "2.5.4.11", FALSE },
	{ "C", "2.5.4.6", FALSE },
	{ "street", "2.5.4.9", FALSE },
	{ "DC", "0.9.2342.19200300.100.1.25", FALSE },
	{ "UID", "0.9.2342.19200300.100.1.1", TRUE },
	{ "uid", "0.9.2342.19200300.100.1.44", TRUE },
	{ "emailAddress", "1.2.840.113549.1.9.1", FALSE },
};

static bool
dn_type_matches_name(const char *type, size_t len, const char *name,
		     bool exact_case)
{
	if (strlen(name) != len)
		return FALSE;
	for (size_t i = 0; i < len; i++) {
		if (exact_case ? type[i] != name[i] :
		    dn_ascii_lower(type[i]) != dn_ascii_lower(name[i]))
			return FALSE;
	}
	return TRUE;
}

/* A case variant of an exact_case name, such as Uid, matches no row and is
   returned as written, because it can't be told which attribute it means. */
static const char *
dn_canonical_type(pool_t pool, const char *start, const char *end)
{
	size_t len = end - start;

	for (unsigned int i = 0; i < N_ELEMENTS(dn_known_types); i++) {
		if (dn_type_matches_name(start, len, dn_known_types[i].name,
					 dn_known_types[i].exact_case) ||
		    (strlen(dn_known_types[i].oid) == len &&
		     memcmp(start, dn_known_types[i].oid, len) == 0))
			return dn_known_types[i].name;
	}
	return p_strdup_until(pool, start, end);
}

static int
dn_parse_hex_value(const char **_p, const char *dn, string_t *der,
		   const char **error_r)
{
	/* RFC 4514, Section 3:

	   hexstring = SHARP 1*hexpair
	   hexpair = HEX HEX
	 */
	const char *p = *_p + 1;
	size_t len = strcspn(p, ",+");

	str_truncate(der, 0);
	if (len == 0 || hex_to_binary_n(p, len, der) < 0) {
		*error_r = t_strdup_printf("Invalid hex string at offset %zu",
					   (size_t)(p - dn));
		return -1;
	}
	*_p = p + len;
	return 0;
}

static int
dn_parse_string_value(const char **_p, const char *dn, string_t *value,
		      const char **error_r)
{
	const char *p = *_p;
	bool trailing_space = FALSE;

	/* RFC 4514, Section 3:

	   string = [ ( leadchar / pair ) [ *( stringchar / pair )
	      ( trailchar / pair ) ] ]

	   leadchar = LUTF1 / UTFMB
	   LUTF1 = %x01-1F / %x21 / %x24-2A / %x2D-3A /
	      %x3D / %x3F-5B / %x5D-7F

	   trailchar = TUTF1 / UTFMB
	   TUTF1 = %x01-1F / %x21 / %x23-2A / %x2D-3A /
	      %x3D / %x3F-5B / %x5D-7F

	   stringchar = SUTF1 / UTFMB
	   SUTF1 = %x01-21 / %x23-2A / %x2D-3A /
	      %x3D / %x3F-5B / %x5D-7F
	 */

	str_truncate(value, 0);
	for (; *p != '\0' && *p != ',' && *p != '+'; p++) {
		trailing_space = FALSE;
		if (*p == '\\') {
			/* RFC 4514, Section 3:

			   replace <ESC><ESC> with <ESC>;
			   replace <ESC><special> with <special>;
			   replace <ESC><hexpair> with the octet indicated by
			   the <hexpair>.
			 */
			p++;
			if (i_isxdigit(p[0]) && i_isxdigit(p[1])) {
				str_append_c(value, hex2dec(p, 2));
				p++;
			} else if (*p != '\0' && dn_is_special(*p)) {
				str_append_c(value, *p);
			} else {
				*error_r = t_strdup_printf(
					"Invalid escape at offset %zu",
					(size_t)(p - dn - 1));
				return -1;
			}
			continue;
		}
		/* OpenSSL always escapes these. Don't guess what a value
		   containing them was meant to be. */
		if (strchr("\"<>;", *p) != NULL) {
			*error_r = t_strdup_printf(
				"Unescaped '%c' at offset %zu", *p,
				(size_t)(p - dn));
			return -1;
		}
		trailing_space = *p == ' ';
		str_append_c(value, *p);
	}
	if (**_p == ' ') {
		*error_r = t_strdup_printf("Unescaped leading space at offset "
					   "%zu", (size_t)(*_p - dn));
		return -1;
	}
	if (trailing_space) {
		*error_r = t_strdup_printf("Unescaped trailing space at "
					   "offset %zu", (size_t)(p - 1 - dn));
		return -1;
	}
	*_p = p;
	return 0;
}

/* Read one primitive, definite-length DER string TLV that spans all of the
   input. On success the text is returned as UTF-8 in data_r and size_r, which
   point into der or converted. Returns FALSE if the tag isn't a string type
   that is converted, or the encoding isn't well-formed. The length field is
   only compared against the input size, never used to allocate. */
static bool
dn_der_read_string(const unsigned char *der, size_t der_size,
		   string_t *converted, const unsigned char **data_r,
		   size_t *size_r)
{
	const unsigned char *content;
	size_t i, len, pos;
	unsigned int length_bytes;
	unichar_t chr;

	if (der_size < 2)
		return FALSE;
	if (der[1] < 0x80) {
		len = der[1];
		pos = 2;
	} else {
		length_bytes = der[1] & 0x7f;
		/* Zero length bytes is the indefinite length. */
		if (length_bytes == 0 || length_bytes > DER_MAX_LENGTH_BYTES ||
		    der_size - 2 < length_bytes)
			return FALSE;
		len = 0;
		for (i = 0; i < length_bytes; i++)
			len = (len << 8) | der[2 + i];
		/* DER requires the shortest form of the length. */
		if (der[2] == 0 || len < 0x80)
			return FALSE;
		pos = 2 + length_bytes;
	}
	if (len != der_size - pos)
		return FALSE;
	content = der + pos;

	str_truncate(converted, 0);
	/* The tag byte also carries the class and constructed bits, so
	   anything but a primitive universal tag falls through to default. */
	switch (der[0]) {
	case DER_TAG_UTF8_STRING:
		*data_r = content;
		*size_r = len;
		return TRUE;
	case DER_TAG_NUMERIC_STRING:
	case DER_TAG_PRINTABLE_STRING:
	case DER_TAG_T61_STRING:
	case DER_TAG_IA5_STRING:
	case DER_TAG_VISIBLE_STRING:
		for (i = 0; i < len; i++)
			uni_ucs4_to_utf8_c(content[i], converted);
		break;
	case DER_TAG_BMP_STRING:
		if (len % 2 != 0)
			return FALSE;
		for (i = 0; i < len; i += 2) {
			chr = ((unichar_t)content[i] << 8) | content[i + 1];
			if (!uni_is_valid_ucs4(chr))
				return FALSE;
			uni_ucs4_to_utf8_c(chr, converted);
		}
		break;
	case DER_TAG_UNIVERSAL_STRING:
		if (len % 4 != 0)
			return FALSE;
		for (i = 0; i < len; i += 4) {
			chr = ((unichar_t)content[i] << 24) |
				((unichar_t)content[i + 1] << 16) |
				((unichar_t)content[i + 2] << 8) |
				content[i + 3];
			if (!uni_is_valid_ucs4(chr))
				return FALSE;
			uni_ucs4_to_utf8_c(chr, converted);
		}
		break;
	default:
		return FALSE;
	}
	*data_r = str_data(converted);
	*size_r = str_len(converted);
	return TRUE;
}

/* The end of every value: replace NUL and invalid UTF-8 with U+FFFD, NFC
   normalize and copy to the pool. Each step reads one buffer and writes
   another, because the writers append while the input is still being read. */
static const char *
dn_value_finish(pool_t pool, const unsigned char *data, size_t size,
		struct dn_bufs *bufs)
{
	string_t *cur = NULL, *out;

	if (memchr(data, '\0', size) != NULL) {
		/* U+0000 is valid UTF-8, so the validation below doesn't
		   replace it. */
		out = bufs->scratch[0];
		str_truncate(out, 0);
		for (size_t i = 0; i < size; i++) {
			if (data[i] == '\0')
				str_append(out, UNICODE_REPLACEMENT_CHAR_UTF8);
			else
				str_append_c(out, data[i]);
		}
		cur = out;
		data = str_data(out);
		size = str_len(out);
	}

	out = bufs->scratch[1];
	str_truncate(out, 0);
	if (!uni_utf8_get_valid_data(data, size, out)) {
		cur = out;
		data = str_data(out);
		size = str_len(out);
	}

	/* The data is valid UTF-8 now, so a negative return isn't expected.
	   Keep the value as it is if it happens. */
	if (uni_utf8_is_nfc(data, size) == 0) {
		out = cur == bufs->scratch[0] ? bufs->scratch[1] :
			bufs->scratch[0];
		str_truncate(out, 0);
		if (uni_utf8_write_nfc(data, size, out) >= 0) {
			data = str_data(out);
			size = str_len(out);
		}
	}
	i_assert(memchr(data, '\0', size) == NULL);
	return p_strndup(pool, data, size);
}

static int
dn_parse_ava(const char **_p, const char *dn, pool_t pool,
	     struct dn_bufs *bufs, struct rfc4514_ava *ava_r,
	     const char **error_r)
{
	const char *p = *_p, *type_start = p;
	const unsigned char *data;
	size_t size;

	/* RFC 4514, Section 3:

	   attributeTypeAndValue = attributeType EQUALS attributeValue
	   attributeValue = string / hexstring
	 */
	while (dn_is_type_char(*p))
		p++;
	if (p == type_start) {
		*error_r = t_strdup_printf("Missing attribute type at offset "
					   "%zu", (size_t)(p - dn));
		return -1;
	}
	if (*p != '=') {
		*error_r = t_strdup_printf("Missing '=' at offset %zu",
					   (size_t)(p - dn));
		return -1;
	}

	i_zero(ava_r);
	ava_r->type = dn_canonical_type(pool, type_start, p);
	p++;
	if (*p == '#') {
		if (dn_parse_hex_value(&p, dn, bufs->value, error_r) < 0)
			return -1;
		if (dn_der_read_string(str_data(bufs->value),
				       str_len(bufs->value), bufs->converted,
				       &data, &size))
			ava_r->value = dn_value_finish(pool, data, size, bufs);
		else
			ava_r->unmatchable = TRUE;
	} else {
		if (dn_parse_string_value(&p, dn, bufs->value, error_r) < 0)
			return -1;
		ava_r->value = dn_value_finish(pool, str_data(bufs->value),
					       str_len(bufs->value), bufs);
	}
	*_p = p;
	return 0;
}

/* Parse the attributes in the order of the string. rdn_starts gets the index
   of the first attribute of each RDN. */
static int
dn_parse_all(const char *dn, pool_t pool, ARRAY_TYPE(rfc4514_ava) *avas,
	     ARRAY_TYPE(uint) *rdn_starts, const char **error_r)
{
	const char *p = dn;
	struct dn_bufs bufs;
	bool new_rdn = TRUE;

	/* RFC 4514, Section 3:

	   distinguishedName = [ relativeDistinguishedName
	      *( COMMA relativeDistinguishedName ) ]
	   relativeDistinguishedName = attributeTypeAndValue
	      *( PLUS attributeTypeAndValue )
	 */
	if (*p == '\0')
		return 0;
	/* The buffers belong to the current data stack frame. Callees can
	   write to them, but a T_BEGIN between here and a write that grows
	   one would panic in pool_data_stack_realloc(). */
	bufs.value = t_str_new(64);
	bufs.converted = t_str_new(64);
	bufs.scratch[0] = t_str_new(64);
	bufs.scratch[1] = t_str_new(64);
	for (;;) {
		struct rfc4514_ava *ava = array_append_space(avas);

		if (new_rdn) {
			unsigned int idx = array_count(avas) - 1;

			array_push_back(rdn_starts, &idx);
		}
		if (dn_parse_ava(&p, dn, pool, &bufs, ava, error_r) < 0)
			return -1;
		ava->new_rdn = new_rdn;
		new_rdn = FALSE;
		if (*p == '+') {
			p++;
			continue;
		}
		if (*p == '\0')
			break;
		i_assert(*p == ',');
		p++;
		new_rdn = TRUE;
	}
	return 0;
}

int rfc4514_parse(const char *dn, pool_t pool, ARRAY_TYPE(rfc4514_ava) *avas_r,
		  const char **error_r)
{
	ARRAY_TYPE(rfc4514_ava) avas;
	ARRAY_TYPE(uint) rdn_starts;
	const struct rfc4514_ava *dn_avas;
	const unsigned int *starts;
	unsigned int count, rdn_count;

	p_array_init(avas_r, pool, 8);
	t_array_init(&avas, 8);
	t_array_init(&rdn_starts, 4);
	if (dn_parse_all(dn, pool, &avas, &rdn_starts, error_r) < 0)
		return -1;

	/* The string writes the RDNs of the DN in reverse.
	   RFC 4514, Section 2.1: the RDNs are written "starting with the last
	   element of the sequence and moving backwards toward the first". */
	dn_avas = array_get(&avas, &count);
	starts = array_get(&rdn_starts, &rdn_count);
	for (unsigned int i = rdn_count; i > 0; i--) {
		unsigned int end = i == rdn_count ? count : starts[i];

		array_append(avas_r, &dn_avas[starts[i - 1]],
			     end - starts[i - 1]);
	}
	return 0;
}
