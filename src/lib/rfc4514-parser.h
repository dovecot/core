#ifndef RFC4514_PARSER_H
#define RFC4514_PARSER_H

#include "array.h"

/* One attributeTypeAndValue of a distinguished name. */
struct rfc4514_ava {
	/* Attribute type: a descr such as "CN", or a dotted numericoid. The
	   keywords of RFC 4514, Section 3, emailAddress and uid, and the OIDs
	   of these, are returned in one canonical spelling: "cn", "CN" and
	   "2.5.4.3" all give "CN". The spelling is OpenSSL's, so "STREET" and
	   "2.5.4.9" give "street" (RFC 4519, Section 2.34), which OpenSSL can
	   resolve, and not the RFC 4514 keyword. Keywords are matched
	   case-insensitively, except "uid" and "UID": OpenSSL writes "uid" for
	   uniqueIdentifier and "UID" for userId, which are different
	   attributes. They match only in exactly that case, and any other case
	   such as "Uid" is ambiguous and returned as written. So is any other
	   type, such as "OID.2.5.4.3". To tell "uid" from "UID", compare the
	   returned type case-sensitively and not with strcasecmp(). The table
	   holds the short names of OpenSSL's XN_FLAG_FN_SN, which
	   XN_FLAG_RFC2253 uses. With XN_FLAG_FN_LN the types are written
	   "commonName" and "userId", which match no row and are returned as
	   written. A name registered at runtime, through the oid_section of
	   openssl.cnf or a provider, works unless it reuses a keyword of the
	   table for a different OID: for "cn" the parser still returns the
	   canonical "CN", which OpenSSL resolves to 2.5.4.3. RFC 4519,
	   Section 2.39 names userId "uid", the reverse of OpenSSL, so
	   "uid=alice,dc=example,dc=com" from LDAP is reported as
	   uniqueIdentifier here. */
	const char *type;
	/* The value as text: unescaped, valid UTF-8 without NUL, NFC
	   normalized. Invalid UTF-8 and NUL are replaced with U+FFFD;
	   adjacent replacements may merge. The normalization is NFC of the
	   stream-safe form, so a U+034F is inserted into a run of more than 30
	   non-starters. NFC maps U+037E to ';', U+1FEF to '`' and U+212A to
	   'K', so a value that was not ASCII can become ASCII. NULL if the
	   value was a hexstring that isn't the DER encoding of a UTF8String,
	   NumericString, PrintableString, T61String, IA5String, VisibleString,
	   BMPString or UniversalString; see unmatchable. */
	const char *value;
	/* The value was written as a hexstring (#<hex>) that didn't decode to
	   text, so value is NULL. */
	bool unmatchable;
	/* The attribute is the first of its RDN. Otherwise it is joined to the
	   previous one with '+'. */
	bool new_rdn;
};
ARRAY_DEFINE_TYPE(rfc4514_ava, struct rfc4514_ava);

/* Parse a distinguished name in the RFC 4514 string format, for example as
   written by OpenSSL's X509_NAME_print_ex() with XN_FLAG_RFC2253.

   RFC 4514, Section 2.1 writes the RDNs in reverse order, so the array is
   returned reversed: the first RDN of the name comes first. The attributes
   within one RDN keep the order they are written in. The array and the values
   are allocated from the pool; a canonical type is a static string. An empty
   string gives an empty array.

   Returns 0 on success, or -1 with error_r set if the string isn't a
   well-formed DN: bad syntax or an escape that isn't understood. Content
   problems never fail the parse: invalid UTF-8 and NUL are substituted, and a
   hexstring that doesn't decode to text is marked unmatchable.

   Notes for the caller:
   - value is NULL when unmatchable is set, so check unmatchable first.
   - Different values can read the same after parsing: "CN=\00", "CN=\FF" and
     "CN=\EF\BF\BD" all give U+FFFD, "CN=\E2\84\AAevin" gives "Kevin" and
     "CN=a\CD\BEb" gives "a;b". A match used for authentication should not
     accept a value that contains U+FFFD.
   - Duplicate attributes are kept ("OU=b,OU=a", "CN=a+CN=b"), also when only
     the type conversion makes them equal ("CN=a,2.5.4.3=b"), so the caller
     must define which CN it uses.

   The working memory is allocated from the data stack, and so is error_r:
   it is valid only until the caller's data stack frame ends. Each call
   leaves its working memory in the caller's frame, so a caller that parses
   many DNs in one frame needs a T_BEGIN around each call. */
int rfc4514_parse(const char *dn, pool_t pool, ARRAY_TYPE(rfc4514_ava) *avas_r,
		  const char **error_r);

#endif
