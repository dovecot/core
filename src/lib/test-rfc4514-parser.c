/* Copyright (c) Dovecot authors, see the included COPYING file */

#include "test-lib.h"
#include "array.h"
#include "str.h"
#include "unichar.h"
#include "rfc4514-parser.h"

#define FFFD UNICODE_REPLACEMENT_CHAR_UTF8
/* 8 and 64 repetitions, for values that outgrow a 64 byte buffer. */
#define REP8(x) x x x x x x x x
#define REP64(x) REP8(REP8(x))
/* U+0301, U+034F and 29 U+0301 */
#define MARK "\314\201"
#define CGJ "\315\217"
#define MARKS29 REP8(MARK) REP8(MARK) REP8(MARK) MARK MARK MARK MARK MARK

static const char *
test_rfc4514_avas_str(const ARRAY_TYPE(rfc4514_ava) *avas)
{
	const struct rfc4514_ava *ava;
	string_t *str = t_str_new(64);

	array_foreach(avas, ava) {
		if (str_len(str) > 0)
			str_append_c(str, ava->new_rdn ? ';' : '+');
		str_printfa(str, "%s=%s", ava->type,
			    ava->unmatchable ? "#" : ava->value);
	}
	return str_c(str);
}

static void test_rfc4514_parse(void)
{
	static const struct {
		const char *dn;
		/* Attributes in DN order, the reverse of the string. ';' starts
		   a new RDN, '+' continues the same one, and an unmatchable
		   value is "#". */
		const char *avas;
		const char *error;
	} tests[] = {
		{ "", "", NULL },
		{ "CN=alice", "CN=alice", NULL },
		{ "CN=alice,O=Org,C=FI", "C=FI;O=Org;CN=alice", NULL },
		{ "emailAddress=a@b.fi,2.5.4.3=x",
		  "CN=x;emailAddress=a@b.fi", NULL },
		{ "CN=", "CN=", NULL },
		/* known attribute types have a canonical spelling, and the
		   names match regardless of case */
		{ "cn=x", "CN=x", NULL },
		{ "Cn=x,EMAILADDRESS=z", "emailAddress=z;CN=x", NULL },
		{ "2.5.4.3=x", "CN=x", NULL },
		{ "street=x", "street=x", NULL },
		{ "STREET=x", "street=x", NULL },
		{ "Street=x", "street=x", NULL },
		{ "2.5.4.9=x", "street=x", NULL },
		{ "dc=example,dc=com", "DC=com;DC=example", NULL },
		/* uid is uniqueIdentifier and UID is userId, in OpenSSL */
		{ "UID=a,uid=b", "uid=b;UID=a", NULL },
		{ "UID=attacker,uid=victim,CN=attacker",
		  "CN=attacker;uid=victim;UID=attacker", NULL },
		{ "0.9.2342.19200300.100.1.44=x", "uid=x", NULL },
		{ "0.9.2342.19200300.100.1.1=x", "UID=x", NULL },
		{ "0.9.2342.19200300.100.1.44=x,uid=y,UID=z",
		  "UID=z;uid=y;uid=x", NULL },
		/* other cases of uid are ambiguous and stay as written */
		{ "Uid=x,uID=y,UId=z", "UId=z;uID=y;Uid=x", NULL },
		{ "uid=alice,dc=example,dc=com", "DC=com;DC=example;uid=alice",
		  NULL },
		{ "CN=a,2.5.4.3=b", "CN=b;CN=a", NULL },
		{ "CN=a+CN=b", "CN=a+CN=b", NULL },
		{ "emailAddress=x,1.2.840.113549.1.9.1=y",
		  "emailAddress=y;emailAddress=x", NULL },
		{ "0.9.2342.19200300.100.1.25=x,0.9.2342.19200300.100.1.1=y",
		  "UID=y;DC=x", NULL },
		{ "ou=a+l=b+st=c+o=d+c=e", "OU=a+L=b+ST=c+O=d+C=e", NULL },
		{ "OU=a+L=b+ST=c+O=d+C=e", "OU=a+L=b+ST=c+O=d+C=e", NULL },
		{ "2.5.4.11=a+2.5.4.7=b+2.5.4.8=c+2.5.4.10=d+2.5.4.6=e",
		  "OU=a+L=b+ST=c+O=d+C=e", NULL },
		/* other types are returned as written, in the case written */
		/* an OID has to match completely, not only as a prefix */
		{ "2.5.4.1=x", "2.5.4.1=x", NULL },
		{ "0.9.2342.19200300.100.1.4=x", "0.9.2342.19200300.100.1.4=x",
		  NULL },
		{ "serialnumber=x,SerialNumber=y,OID.2.5.4.3=z",
		  "OID.2.5.4.3=z;SerialNumber=y;serialnumber=x", NULL },
		{ "1.2.3=x", "1.2.3=x", NULL },
		{ "2.5.4.99=x,2.5.4.3.1=y", "2.5.4.3.1=y;2.5.4.99=x", NULL },
		{ "serialNumber=x,cnx=y", "cnx=y;serialNumber=x", NULL },
		/* multi-valued RDN */
		{ "CN=a+OU=b,O=c", "O=c;CN=a+OU=b", NULL },
		{ "CN=a,OU=b+O=c+C=d", "OU=b+O=c+C=d;CN=a", NULL },
		/* duplicate attributes are kept */
		{ "OU=b,OU=a", "OU=a;OU=b", NULL },
		/* special characters */
		{ "CN=a\\,b\\+c\\\"d\\\\e\\<f\\>g\\;h", "CN=a,b+c\"d\\e<f>g;h",
		  NULL },
		{ "CN=\\#lead", "CN=#lead", NULL },
		{ "CN=\\ lead", "CN= lead", NULL },
		{ "CN=trail\\ ", "CN=trail ", NULL },
		{ "CN=\\=x", "CN==x", NULL },
		/* not escaped by OpenSSL */
		{ "CN=a=b/c d#e", "CN=a=b/c d#e", NULL },
		{ "my_attr=x", "my_attr=x", NULL },
		/* hex pairs */
		{ "CN=\\41\\62\\7a", "CN=Abz", NULL },
		{ "CN=Z\\C3\\BCrich", "CN=Z\303\274rich", NULL },
		{ "CN=Z\\c3\\bcrich", "CN=Z\303\274rich", NULL },
		{ "CN=Z\303\274rich", "CN=Z\303\274rich", NULL },
		{ "CN=a\\2Cb", "CN=a,b", NULL },
		/* a hexstring is the DER encoding of the value */
		{ "1.2.3=#0c0161,CN=x", "CN=x;1.2.3=a", NULL },
		{ "1.2.3=#0C0161", "1.2.3=a", NULL },
		{ "1.2.3=#0c0161+CN=x", "1.2.3=a+CN=x", NULL },
		{ "CN=#0c0161+2.5.4.10=#0C0162,O=z", "O=z;CN=a+O=b", NULL },
		{ "CN=#0c075ac3bc72696368", "CN=Z\303\274rich", NULL },
		{ "CN=#130561646d696e", "CN=admin", NULL },
		{ "CN=#1304636166e9", "CN=caf\303\251", NULL },
		/* the one-byte types are read as Latin-1 */
		{ "CN=#1404636166e9", "CN=caf\303\251", NULL },
		{ "CN=#1604636166e9", "CN=caf\303\251", NULL },
		{ "CN=#1a04636166e9", "CN=caf\303\251", NULL },
		{ "CN=#1203313233", "CN=123", NULL },
		{ "CN=#1a03616220", "CN=ab ", NULL },
		{ "emailAddress=#16066140622e6669", "emailAddress=a@b.fi",
		  NULL },
		{ "CN=#1e0c00610064006d0069006e0031", "CN=admin1", NULL },
		/* the bytes of "admin1" are three UCS-2 characters */
		{ "CN=#1e0661646d696e31",
		  "CN=\346\205\244\346\265\251\346\270\261", NULL },
		{ "CN=#1c0800000061" "0001f600", "CN=a\360\237\230\200",
		  NULL },
		/* a long form length, and a value past the buffer size */
		{ "CN=#0c8180" REP64("61") REP64("61"),
		  "CN=" REP64("a") REP64("a"), NULL },
		/* a two-byte length form */
		{ "CN=#0c820100"
		  REP64("61") REP64("61") REP64("61") REP64("61"),
		  "CN=" REP64("a") REP64("a") REP64("a") REP64("a"), NULL },
		{ "CN=#0c00", "CN=", NULL },
		{ "CN=#1300", "CN=", NULL },
		/* a decoded value past the buffer size, normalized */
		{ "CN=#1e820100" REP64("00750308"), "CN=" REP64("\303\274"),
		  NULL },
		{ "CN=#1340" REP64("e9"), "CN=" REP64("\303\251"), NULL },
		/* DER that isn't converted can't be matched, such as
		   GeneralString */
		{ "CN=#1b0161", "CN=#", NULL },
		{ "CN=a+1.2.3=#04010a", "CN=a+1.2.3=#", NULL },
		{ "CN=#020101", "CN=#", NULL },
		{ "CN=#2c030c0161", "CN=#", NULL },
		{ "CN=#0c80610000", "CN=#", NULL },
		{ "CN=#0c810161", "CN=#", NULL },
		{ "CN=#0c85000000000161", "CN=#", NULL },
		/* a leading zero in the length is not the shortest form */
		{ "CN=#0c820080" REP64("61") REP64("61"), "CN=#", NULL },
		/* only a primitive universal tag is converted */
		{ "CN=#8c0161", "CN=#", NULL },
		{ "CN=#4c0161", "CN=#", NULL },
		{ "CN=#1f0161", "CN=#", NULL },
		{ "CN=#0c", "CN=#", NULL },
		{ "CN=#0c81", "CN=#", NULL },
		{ "CN=#0C01", "CN=#", NULL },
		{ "CN=#0c0261", "CN=#", NULL },
		{ "CN=#0c016162", "CN=#", NULL },
		{ "CN=#0c01610c0162", "CN=#", NULL },
		{ "CN=#1e03006100", "CN=#", NULL },
		{ "CN=#1e02d800", "CN=#", NULL },
		{ "CN=#1c050000006100", "CN=#", NULL },
		{ "CN=#1c040000d800", "CN=#", NULL },
		{ "CN=#1c0400110000", "CN=#", NULL },
		/* invalid UTF-8 and NUL are replaced */
		{ "CN=a\\C3", "CN=a" FFFD, NULL },
		{ "CN=a\377b", "CN=a" FFFD "b", NULL },
		{ "CN=\\C3\\28", "CN=" FFFD "(", NULL },
		{ "CN=a\\00b", "CN=a" FFFD "b", NULL },
		{ "CN=\\00", "CN=" FFFD, NULL },
		{ "CN=#0c0361006f", "CN=a" FFFD "o", NULL },
		{ "CN=#1e020000", "CN=" FFFD, NULL },
		{ "CN=#0c0261ff", "CN=a" FFFD, NULL },
		{ "CN=#130361006f", "CN=a" FFFD "o", NULL },
		{ "CN=#1c0400000000", "CN=" FFFD, NULL },
		{ "CN=" REP64("\\00a"), "CN=" REP64(FFFD "a"), NULL },
		{ "CN=" REP64("\\C3a"), "CN=" REP64(FFFD "a"), NULL },
		{ "CN=\\FF", "CN=" FFFD, NULL },
		{ "CN=\\C0\\80", "CN=" FFFD, NULL },
		{ "CN=#0c02c080", "CN=" FFFD, NULL },
		/* NFC */
		{ "CN=u\\CC\\88", "CN=\303\274", NULL },
		{ "CN=u\314\210", "CN=\303\274", NULL },
		{ "CN=#0c0375cc88", "CN=\303\274", NULL },
		{ "CN=\303\274", "CN=\303\274", NULL },
		{ "CN=\342\204\252", "CN=K", NULL },
		{ "CN=\315\276", "CN=;", NULL },
		{ "CN=\341\277\257", "CN=`", NULL },
		{ "CN=" REP64("u\\CC\\88"), "CN=" REP64("\303\274"), NULL },
		/* NFC is of the stream-safe form: U+034F is inserted into a run
		   of more than 30 non-starters */
		{ "CN=a" REP64("\\CC\\81"),
		  "CN=\303\241" MARKS29 CGJ MARKS29 MARK CGJ
		  MARK MARK MARK MARK, NULL },
		/* each step of the value tail on top of the previous one */
		{ "CN=\\00u\\CC\\88", "CN=" FFFD "\303\274", NULL },
		{ "CN=\\00a\\FFu\\CC\\88",
		  "CN=" FFFD "a" FFFD "\303\274", NULL },
		{ "CN=" REP64("\\FFa") "u\\CC\\88",
		  "CN=" REP64(FFFD "a") "\303\274", NULL },
		{ "CN=\\00" REP64("a\\FF"), "CN=" FFFD REP64("a" FFFD), NULL },
		/* a value in the pool survives the next attribute */
		{ "CN=" REP64("\\00a") ",O=b", "O=b;CN=" REP64(FFFD "a"),
		  NULL },
		/* NFC output longer than the input, after a replacement */
		{ "CN=\\FF" REP64("\\E0\\A5\\98"),
		  "CN=" FFFD REP64("\340\244\225\340\244\274"), NULL },

		{ "CN=a\\", NULL, "Invalid escape at offset 4" },
		{ "CN=a\\qb", NULL, "Invalid escape at offset 4" },
		{ "CN=a\\4", NULL, "Invalid escape at offset 4" },
		{ "CN=a\\4zb", NULL, "Invalid escape at offset 4" },
		{ "=a", NULL, "Missing attribute type at offset 0" },
		{ "CN=a,", NULL, "Missing attribute type at offset 5" },
		{ "CN=a,,O=b", NULL, "Missing attribute type at offset 5" },
		{ "CN=a+", NULL, "Missing attribute type at offset 5" },
		{ "CN", NULL, "Missing '=' at offset 2" },
		{ "CN,O=x", NULL, "Missing '=' at offset 2" },
		{ "C N=x", NULL, "Missing '=' at offset 1" },
		{ "CN\303\251=x", NULL, "Missing '=' at offset 2" },
		{ "CN=a;O=b", NULL, "Unescaped ';' at offset 4" },
		{ "CN=a\"b", NULL, "Unescaped '\"' at offset 4" },
		{ "CN=a<b", NULL, "Unescaped '<' at offset 4" },
		{ "CN=a>b", NULL, "Unescaped '>' at offset 4" },
		{ "CN= a", NULL, "Unescaped leading space at offset 3" },
		{ "CN=a ", NULL, "Unescaped trailing space at offset 4" },
		{ "CN=a\\\\ ", NULL, "Unescaped trailing space at offset 6" },
		{ "CN=#", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0", NULL, "Invalid hex string at offset 4" },
		{ "CN=#zz", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c01x", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0161;;", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0161\"", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0161<", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0161>", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0161\\", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0161=", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c01 ", NULL, "Invalid hex string at offset 4" },
		{ "CN=#0c0g", NULL, "Invalid hex string at offset 4" },
		{ "CN=#,O=a", NULL, "Invalid hex string at offset 4" },
		{ "CN=a+O=#", NULL, "Invalid hex string at offset 8" },
	};
	ARRAY_TYPE(rfc4514_ava) avas;
	const char *error;
	pool_t pool;

	test_begin("rfc4514 parse");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) {
		pool = pool_alloconly_create("test DN", 1024);
		error = NULL;
		if (tests[i].error == NULL) {
			test_assert_idx(rfc4514_parse(tests[i].dn, pool, &avas,
						      &error) == 0, i);
			test_assert_strcmp_idx(test_rfc4514_avas_str(&avas),
					       tests[i].avas, i);
		} else {
			test_assert_idx(rfc4514_parse(tests[i].dn, pool, &avas,
						      &error) < 0, i);
			test_assert_strcmp_idx(error, tests[i].error, i);
		}
		pool_unref(&pool);
	}
	test_end();
}

static void test_rfc4514_parse_flags(void)
{
	ARRAY_TYPE(rfc4514_ava) avas;
	const struct rfc4514_ava *ava;
	const char *error;
	pool_t pool = pool_alloconly_create("test DN", 1024);

	test_begin("rfc4514 parse flags");
	test_assert(rfc4514_parse("CN=a+OU=b,O=c,1.2.3=#0c01", pool, &avas,
				  &error) == 0);
	test_assert_cmp(array_count(&avas), ==, 4);
	if (array_count(&avas) == 4) {
		/* 1.2.3, O, CN+OU */
		ava = array_idx(&avas, 0);
		test_assert(ava->new_rdn);
		test_assert(ava->unmatchable);
		test_assert(ava->value == NULL);
		ava = array_idx(&avas, 1);
		test_assert(ava->new_rdn);
		test_assert(!ava->unmatchable);
		ava = array_idx(&avas, 2);
		test_assert(ava->new_rdn);
		test_assert(!ava->unmatchable);
		ava = array_idx(&avas, 3);
		test_assert(!ava->new_rdn);
		test_assert(!ava->unmatchable);
	}
	pool_unref(&pool);
	test_end();
}

static void test_rfc4514_parse_three_byte_length(void)
{
	/* A three-byte length needs more than 65535 bytes of content. */
	const unsigned int content_len = 65536;
	ARRAY_TYPE(rfc4514_ava) avas;
	const struct rfc4514_ava *ava;
	const char *error;
	string_t *dn = t_str_new(2 * content_len + 32);
	pool_t pool = pool_alloconly_create("test DN", 1024);

	test_begin("rfc4514 parse three-byte length");
	str_append(dn, "CN=#0c83010000");
	for (unsigned int i = 0; i < content_len; i++)
		str_append(dn, "61");
	test_assert(rfc4514_parse(str_c(dn), pool, &avas, &error) == 0);
	test_assert_cmp(array_count(&avas), ==, 1);
	if (array_count(&avas) == 1) {
		ava = array_idx(&avas, 0);
		test_assert(!ava->unmatchable);
		test_assert(ava->value != NULL &&
			    strlen(ava->value) == content_len &&
			    strspn(ava->value, "a") == content_len);
	}
	pool_unref(&pool);

	/* A leading zero in the length is not the shortest form. */
	pool = pool_alloconly_create("test DN", 1024);
	str_truncate(dn, 0);
	str_append(dn, "CN=#0c8300ffff");
	for (unsigned int i = 0; i < content_len - 1; i++)
		str_append(dn, "61");
	test_assert(rfc4514_parse(str_c(dn), pool, &avas, &error) == 0);
	test_assert_cmp(array_count(&avas), ==, 1);
	if (array_count(&avas) == 1) {
		ava = array_idx(&avas, 0);
		test_assert(ava->unmatchable);
		test_assert(ava->value == NULL);
	}
	pool_unref(&pool);
	test_end();
}

void test_rfc4514_parser(void)
{
	test_rfc4514_parse();
	test_rfc4514_parse_flags();
	test_rfc4514_parse_three_byte_length();
}
