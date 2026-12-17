/* Copyright (c) Dovecot authors, see top-level COPYING file */

#ifdef DOVECOT_USE_OPENSSL3

#include "lib.h"
#include "buffer.h"
#include "base64.h"
#include "str.h"
#include "hex-binary.h"
#include "safe-memset.h"
#include "randgen.h"
#include "array.h"
#include "module-dir.h"
#include "istream.h"
#include "json-ostream.h"
#include "dovecot-openssl-common.h"
#include "dcrypt.h"
#include "dcrypt-private.h"

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/objects.h>
#include <openssl/bn.h>
#include <openssl/core.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/err.h>

/**

 key format documentation:
 =========================

 v1 key
 ------
 algo id = openssl NID
 enctype = 0 = none, 1 = ecdhe, 2 = password
 key id = sha256(hex encoded public point)

 public key
 ----------
 1<tab>algo id<tab>public point

 private key
 -----------
 - enctype none
 1<tab>algo id<tab>0<tab>private point<tab>key id

 - enctype ecdh (algorithm AES-256-CTR, key = SHA256(shared secret), IV = \0\0\0...)
 1<tab>algo id<tab>1<tab>private point<tab>ephemeral public key<tab>encryption key id<tab>key id

 - enctype password (algorithm AES-256-CTR, key = PBKDF2(SHA1, 16, password, salt), IV = \0\0\0...)
 1<tab>algo id<tab>2<tab>private point<tab>salt<tab>key id

 v2 key
 ------
 algo oid = ASN1 OID of key algorithm (RSA or EC curve)
 enctype = 0 = none, 1 = ecdhe, 2 = password
 key id = SHA256(i2d_PUBKEY)

 public key
 ----------
 2<tab>HEX(i2d_PUBKEY)<tab>key id

 - enctype none
 2<tab>key algo oid<tab>0<tab>(RSA = i2d_PrivateKey, EC=Private Point)<tab>key id

 - enctype ecdh, key,iv = PBKDF2(hash algo, rounds, shared secret, salt)
 2<tab>key algo oid<tab>1<tab>symmetric algo name<tab>salt<tab>hash algo<tab>rounds<tab>E(RSA = i2d_PrivateKey, EC=Private Point)<tab>ephemeral public key<tab>encryption key id<tab>key id

 - enctype password, key,iv = PBKDF2(hash algo, rounds, password, salt)
  2<tab>key algo oid<tab>1<tab>symmetric algo name<tab>salt<tab>hash algo<tab>rounds<tab>E(RSA = i2d_PrivateKey, EC=Private Point)<tab>key id
**/

/* Not always present */
#ifndef HAVE_BN_secure_new
#  define BN_secure_new BN_new
#endif

/* openssl manual says this is OK */
#define OID_TEXT_MAX_LEN 80

#define t_base64url_decode_str(x) t_base64url_decode_str(BASE64_DECODE_FLAG_IGNORE_PADDING, (x))

#ifdef HAVE_ERR_get_error_all
#  define openssl_get_error_data(data, flags) \
	ERR_get_error_all(NULL, NULL, NULL, data, flags)
#else
#  define openssl_get_error_data(data, flags) \
	ERR_get_error_line_data(NULL, NULL, data, flags)
#endif

#define IS_XD_CURVE(nid) \
	((nid) == NID_X25519 || (nid) == NID_X448)
#define IS_ED_CURVE(nid) \
	((nid) == NID_ED25519 || (nid) == NID_ED448)

#if !defined(OBJ_chacha20_poly1305) && defined(LN_chacha20_poly1305)
#  define OBJ_CHACHA20_POLY1305_MISSING
static ASN1_OBJECT *CHACHA20_POLY1305_OBJ = NULL;
#endif

struct dcrypt_context_symmetric {
	pool_t pool;
	const EVP_CIPHER *cipher;
	EVP_CIPHER_CTX *ctx;
	unsigned char *key;
	unsigned char *iv;
	unsigned char *aad;
	size_t aad_len;
	unsigned char *tag;
	size_t tag_len;
	int padding;
	int mode;
};

struct dcrypt_context_hmac {
	pool_t pool;
	EVP_MAC *mac;
	EVP_MAC_CTX *ctx;
	const EVP_MD *md;
	unsigned char *key;
	size_t klen;
};

struct dcrypt_public_key {
	EVP_PKEY *key;
	unsigned int ref;
	enum dcrypt_key_usage usage;
	char *key_id;
};

struct dcrypt_private_key {
	EVP_PKEY *key;
	unsigned int ref;
	enum dcrypt_key_usage usage;
	char *key_id;
};

static bool
dcrypt_openssl_public_key_id(struct dcrypt_public_key *key,
			     const char *algorithm, buffer_t *result,
			     const char **error_r);
static bool
dcrypt_openssl_public_key_id_old(struct dcrypt_public_key *key,
				 buffer_t *result, const char **error_r);
static bool
dcrypt_openssl_private_key_id(struct dcrypt_private_key *key,
			      const char *algorithm, buffer_t *result,
			      const char **error_r);
static bool
dcrypt_openssl_private_key_id_old(struct dcrypt_private_key *key,
				  buffer_t *result, const char **error_r);
static void
dcrypt_openssl_private_to_public_key(struct dcrypt_private_key *priv_key,
				     struct dcrypt_public_key **pub_key_r);
static void
dcrypt_openssl_unref_private_key(struct dcrypt_private_key **key);
static void
dcrypt_openssl_unref_public_key(struct dcrypt_public_key **key);
static bool
dcrypt_openssl_rsa_decrypt(struct dcrypt_private_key *key,
			   const unsigned char *data, size_t data_len,
			   buffer_t *result, enum dcrypt_padding padding,
			   const char **error_r);
static bool
dcrypt_openssl_key_string_get_info(const char *key_data,
	enum dcrypt_key_format *format_r, enum dcrypt_key_version *version_r,
	enum dcrypt_key_kind *kind_r,
	enum dcrypt_key_encryption_type *encryption_type_r,
	const char **encryption_key_hash_r, const char **key_hash_r,
	const char **error_r);

static const char *ssl_err2str(unsigned long err, const char *data, int flags)
{
	const char *ret;
	char *buf;
	const size_t err_size = 256;

	buf = t_malloc_no0(err_size);
	/* will add \0 and the end */
	ERR_error_string_n(err, buf, err_size);
	ret = buf;

	if ((flags & ERR_TXT_STRING) != 0)
		ret = t_strdup_printf("%s: %s", buf, data);
	return ret;
}

static bool dcrypt_openssl_error(const char **error_r)
{
	string_t *errstr = NULL;
	unsigned long err;
	const char *data, *final_error;
	int flags;

	while ((err = openssl_get_error_data(&data, &flags)) != 0) {
		if (ERR_GET_REASON(err) == ERR_R_MALLOC_FAILURE)
			i_fatal_status(FATAL_OUTOFMEM, "OpenSSL malloc() failed");
		if (ERR_peek_error() == 0)
			break;
		if (errstr == NULL)
			errstr = t_str_new(128);
		else
			str_append(errstr, ", ");
		str_append(errstr, ssl_err2str(err, data, flags));
	}
	if (err == 0)
		final_error = "Unknown error";
	else
		final_error = ssl_err2str(err, data, flags);
	if (errstr == NULL)
		*error_r = final_error;
	else {
		str_printfa(errstr, ", %s", final_error);
		*error_r = str_c(errstr);
	}

	return FALSE;
}

/* ML-KEM support is detected at runtime by algorithm name. The NID macros
   can't be used for this: a libcrypto may well support ML-KEM without the
   headers it was built with declaring the NIDs, since adding NIDs renumbers
   the object table and breaks ABI. The OIDs are mapped here for the same
   reason: OBJ_txt2nid() and OBJ_txt2obj() would need the object table
   entries. */
static const struct {
	const char *name;
	const char *oid;
} dcrypt_kem_algorithms[] = {
	{ DCRYPT_ML_KEM_512, "2.16.840.1.101.3.4.4.1" },
	{ DCRYPT_ML_KEM_768, "2.16.840.1.101.3.4.4.2" },
	{ DCRYPT_ML_KEM_1024, "2.16.840.1.101.3.4.4.3" },
};

static const char *dcrypt_kem_name2oid(const char *name)
{
	unsigned int i;

	if (name == NULL)
		return NULL;
	for (i = 0; i < N_ELEMENTS(dcrypt_kem_algorithms); i++) {
		if (strcasecmp(name, dcrypt_kem_algorithms[i].name) == 0)
			return dcrypt_kem_algorithms[i].oid;
	}
	return NULL;
}

static const char *dcrypt_kem_oid2name(const char *oid)
{
	unsigned int i;

	for (i = 0; i < N_ELEMENTS(dcrypt_kem_algorithms); i++) {
		if (strcmp(oid, dcrypt_kem_algorithms[i].oid) == 0)
			return dcrypt_kem_algorithms[i].name;
	}
	return NULL;
}

static bool dcrypt_name_is_kem(const char *name)
{
	return dcrypt_kem_name2oid(name) != NULL;
}

static bool dcrypt_pkey_is_kem(const EVP_PKEY *pkey)
{
	return EVP_PKEY_is_a(pkey, DCRYPT_ML_KEM_512) == 1 ||
	       EVP_PKEY_is_a(pkey, DCRYPT_ML_KEM_768) == 1 ||
	       EVP_PKEY_is_a(pkey, DCRYPT_ML_KEM_1024) == 1;
}

static int
dcrypt_openssl_padding_mode(enum dcrypt_padding padding,
			    bool sig, const char **error_r)
{
	switch (padding) {
	case DCRYPT_PADDING_DEFAULT:
		if (sig) return RSA_PKCS1_PSS_PADDING;
		else return RSA_PKCS1_OAEP_PADDING;
	case DCRYPT_PADDING_RSA_PKCS1_OAEP:
		return RSA_PKCS1_OAEP_PADDING;
	case DCRYPT_PADDING_RSA_PKCS1_PSS:
		return RSA_PKCS1_PSS_PADDING;
	case DCRYPT_PADDING_RSA_PKCS1:
		return RSA_PKCS1_PADDING;
	case DCRYPT_PADDING_RSA_NO:
		return RSA_NO_PADDING;
	default:
		*error_r = "Unsupported padding mode";
		return -1;
	}
	i_unreached();
}

static bool dcrypt_openssl_initialize(const struct dcrypt_settings *set,
				      const char **error_r)
{
	if (set->crypto_device != NULL && set->crypto_device[0] != '\0') {
		if (dovecot_openssl_common_global_set_engine(
			set->crypto_device, error_r) <= 0)
			return FALSE;
	}
	return TRUE;
}

static bool
dcrypt_openssl_ctx_sym_create(const char *algorithm, enum dcrypt_sym_mode mode,
			      struct dcrypt_context_symmetric **ctx_r,
			      const char **error_r)
{
	struct dcrypt_context_symmetric *ctx;
	pool_t pool;
	const EVP_CIPHER *cipher;

	cipher = EVP_get_cipherbyname(algorithm);
	if (cipher == NULL) {
		*error_r = t_strdup_printf("Invalid cipher %s", algorithm);
		return FALSE;
	}

	/* allocate context */
	pool = pool_alloconly_create_clean("dcrypt openssl", 1024);
	ctx = p_new(pool, struct dcrypt_context_symmetric, 1);
	ctx->pool = pool;
	ctx->cipher = cipher;
	ctx->padding = 1;
	ctx->mode = (mode == DCRYPT_MODE_ENCRYPT ? 1 : 0);
	*ctx_r = ctx;
	return TRUE;
}

static void
dcrypt_openssl_ctx_sym_destroy(struct dcrypt_context_symmetric **ctx)
{
	pool_t pool = (*ctx)->pool;

	if ((*ctx)->ctx != NULL)
		EVP_CIPHER_CTX_free((*ctx)->ctx);
	pool_unref(&pool);
	*ctx = NULL;
}

static void
dcrypt_openssl_ctx_sym_set_key(struct dcrypt_context_symmetric *ctx,
			       const unsigned char *key, size_t key_len)
{
	p_free(ctx->pool, ctx->key);
	ctx->key = p_malloc(ctx->pool, EVP_CIPHER_key_length(ctx->cipher));
	memcpy(ctx->key, key, I_MIN(key_len,
	       (size_t)EVP_CIPHER_key_length(ctx->cipher)));
}

static void
dcrypt_openssl_ctx_sym_set_iv(struct dcrypt_context_symmetric *ctx,
			      const unsigned char *iv, size_t iv_len)
{
	p_free(ctx->pool, ctx->iv);
	if (EVP_CIPHER_iv_length(ctx->cipher) > 0) {
		ctx->iv = p_malloc(ctx->pool, EVP_CIPHER_iv_length(ctx->cipher));
		memcpy(ctx->iv, iv, I_MIN(iv_len,
		       (size_t)EVP_CIPHER_iv_length(ctx->cipher)));
	}
}

static void
dcrypt_openssl_ctx_sym_set_key_iv_random(struct dcrypt_context_symmetric *ctx)
{
	p_free(ctx->pool, ctx->key);
	p_free(ctx->pool, ctx->iv);
	ctx->key = p_malloc(ctx->pool, EVP_CIPHER_key_length(ctx->cipher));
	random_fill(ctx->key, EVP_CIPHER_key_length(ctx->cipher));
	if (EVP_CIPHER_iv_length(ctx->cipher) > 0) {
		ctx->iv = p_malloc(ctx->pool, EVP_CIPHER_iv_length(ctx->cipher));
		random_fill(ctx->iv, EVP_CIPHER_iv_length(ctx->cipher));
	}
}

static void
dcrypt_openssl_ctx_sym_set_padding(struct dcrypt_context_symmetric *ctx,
				   bool padding)
{
	ctx->padding = (padding?1:0);
}

static bool
dcrypt_openssl_ctx_sym_get_key(struct dcrypt_context_symmetric *ctx,
			       buffer_t *key)
{
	if (ctx->key == NULL)
		return FALSE;

	buffer_append(key, ctx->key, EVP_CIPHER_key_length(ctx->cipher));
	return TRUE;
}

static bool
dcrypt_openssl_ctx_sym_get_iv(struct dcrypt_context_symmetric *ctx,
			      buffer_t *iv)
{
	if (ctx->iv == NULL)
		return FALSE;

	buffer_append(iv, ctx->iv, EVP_CIPHER_iv_length(ctx->cipher));
	return TRUE;
}

static void
dcrypt_openssl_ctx_sym_set_aad(struct dcrypt_context_symmetric *ctx,
			       const unsigned char *aad, size_t aad_len)
{
	p_free(ctx->pool, ctx->aad);

	/* allow empty aad */
	ctx->aad = p_malloc(ctx->pool, I_MAX(1,aad_len));
	memcpy(ctx->aad, aad, aad_len);
	ctx->aad_len = aad_len;
}

static bool
dcrypt_openssl_ctx_sym_get_aad(struct dcrypt_context_symmetric *ctx,
			       buffer_t *aad)
{
	if (ctx->aad == NULL)
		return FALSE;

	buffer_append(aad, ctx->aad, ctx->aad_len);
	return TRUE;
}

static void
dcrypt_openssl_ctx_sym_set_tag(struct dcrypt_context_symmetric *ctx,
			       const unsigned char *tag, size_t tag_len)
{
	i_assert(tag_len > 0);
	p_free(ctx->pool, ctx->tag);
	/* unlike aad, tag cannot be empty */
	ctx->tag = p_malloc(ctx->pool, tag_len);
	memcpy(ctx->tag, tag, tag_len);
	ctx->tag_len = tag_len;
}

static bool
dcrypt_openssl_ctx_sym_get_tag(struct dcrypt_context_symmetric *ctx,
			       buffer_t *tag)
{
	if (ctx->tag == NULL)
		return FALSE;

	buffer_append(tag, ctx->tag, ctx->tag_len);
	return TRUE;
}

static unsigned int
dcrypt_openssl_ctx_sym_get_key_length(struct dcrypt_context_symmetric *ctx)
{
	return EVP_CIPHER_key_length(ctx->cipher);
}

static unsigned int
dcrypt_openssl_ctx_sym_get_iv_length(struct dcrypt_context_symmetric *ctx)
{
	return EVP_CIPHER_iv_length(ctx->cipher);
}

static unsigned int
dcrypt_openssl_ctx_sym_get_block_size(struct dcrypt_context_symmetric *ctx)
{
	return EVP_CIPHER_block_size(ctx->cipher);
}

static bool
dcrypt_openssl_ctx_sym_init(struct dcrypt_context_symmetric *ctx,
			    const char **error_r)
{
	int ec;
	int len;

	i_assert(ctx->key != NULL);
	i_assert(ctx->ctx == NULL);

	if ((ctx->ctx = EVP_CIPHER_CTX_new()) == NULL)
		return dcrypt_openssl_error(error_r);

	ec = EVP_CipherInit_ex(ctx->ctx, ctx->cipher, NULL,
			       ctx->key, ctx->iv, ctx->mode);
	if (ec != 1)
		return dcrypt_openssl_error(error_r);

	EVP_CIPHER_CTX_set_padding(ctx->ctx, ctx->padding);
	len = 0;
	if (ctx->aad != NULL) {
		if ((EVP_CIPHER_get_flags(ctx->cipher) &
		     EVP_CIPH_FLAG_AEAD_CIPHER) == 0) {
			*error_r = "AAD is only supported with AEAD ciphers";
			return FALSE;
		}
		ec = EVP_CipherUpdate(ctx->ctx, NULL, &len,
				      ctx->aad, ctx->aad_len);
	}
	if (ec != 1)
		return dcrypt_openssl_error(error_r);
	return TRUE;
}

static bool
dcrypt_openssl_ctx_sym_update(struct dcrypt_context_symmetric *ctx,
			      const unsigned char *data, size_t data_len,
			      buffer_t *result, const char **error_r)
{
	const size_t block_size = (size_t)EVP_CIPHER_block_size(ctx->cipher);
	size_t buf_used = result->used;
	unsigned char *buf;
	int outl;

	i_assert(ctx->ctx != NULL);

	/* From `man 3 evp_cipherupdate`:

	   EVP_EncryptUpdate() encrypts inl bytes from the buffer in and writes
	   the encrypted version to out. This function can be called multiple
	   times to encrypt successive blocks of data. The amount of data
	   written depends on the block alignment of the encrypted data: as a
	   result the amount of data written may be anything from zero bytes to
	   (inl + cipher_block_size - 1) so out should contain sufficient room.
	   The actual number of bytes written is placed in outl.
	 */

	buf = buffer_append_space_unsafe(result, data_len + block_size);
	outl = 0;
	if (EVP_CipherUpdate(ctx->ctx, buf, &outl, data, data_len) != 1) {
		buffer_set_used_size(result, buf_used);
		return dcrypt_openssl_error(error_r);
	}
	buffer_set_used_size(result, buf_used + outl);
	return TRUE;
}

static bool
dcrypt_openssl_ctx_sym_final(struct dcrypt_context_symmetric *ctx,
			     buffer_t *result, const char **error_r)
{
	const size_t block_size = (size_t)EVP_CIPHER_block_size(ctx->cipher);
	size_t buf_used = result->used;
	unsigned char *buf;
	int outl;
	int ec;

	i_assert(ctx->ctx != NULL);

	/* From `man 3 evp_cipherupdate`:

	   If padding is enabled (the default) then EVP_EncryptFinal_ex()
	   encrypts the "final" data, that is any data that remains in a partial
	   block. It uses standard block padding (aka PKCS padding). The
	   encrypted final data is written to out which should have sufficient
	   space for one cipher block. The number of bytes written is placed in
	   outl. After this function is called the encryption operation is
	   finished and no further calls to EVP_EncryptUpdate() should be made.
	 */

	buf = buffer_append_space_unsafe(result, block_size);
	outl = 0;

	/* when **DECRYPTING** set expected tag */
	if (ctx->mode == 0 && ctx->tag != NULL) {
		ec = EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_TAG,
					 ctx->tag_len, ctx->tag);
	} else {
		ec = 1;
	}

	if (ec == 1)
		ec = EVP_CipherFinal_ex(ctx->ctx, buf, &outl);

	if (ec == 1) {
		buffer_set_used_size(result, buf_used + outl);
		/* when **ENCRYPTING** recover tag */
		const unsigned long flags = EVP_CIPHER_get_flags(ctx->cipher);
		if (ctx->mode == 1 && (flags & EVP_CIPH_FLAG_AEAD_CIPHER) != 0) {
			/* tag should be NULL here */
			i_assert(ctx->tag == NULL);
			/* openssl claims taglen is always 16, go figure .. */
			ctx->tag = p_malloc(ctx->pool, EVP_GCM_TLS_TAG_LEN);
			ec = EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_GET_TAG,
						 EVP_GCM_TLS_TAG_LEN, ctx->tag);
			ctx->tag_len = EVP_GCM_TLS_TAG_LEN;
		}
	} else {
		buffer_set_used_size(result, buf_used);
	}

	if (ec == 0)
		*error_r = "data authentication failed";
	else if (ec < 0)
		dcrypt_openssl_error(error_r);

	EVP_CIPHER_CTX_free(ctx->ctx);
	ctx->ctx = NULL;

	return (ec == 1);
}

static bool
dcrypt_openssl_ctx_hmac_create(const char *algorithm,
			       struct dcrypt_context_hmac **ctx_r,
			       const char **error_r)
{
	struct dcrypt_context_hmac *ctx;
	pool_t pool;
	const EVP_MD *md = EVP_get_digestbyname(algorithm);
	if (md == NULL) {
		*error_r = t_strdup_printf("Invalid digest %s", algorithm);
		return FALSE;
	}
	EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
	if (mac == NULL) {
		*error_r = "No HMAC support";
		return FALSE;
	}
	/* allocate context */
	pool = pool_alloconly_create_clean("dcrypt openssl", 1024);
	ctx = p_new(pool, struct dcrypt_context_hmac, 1);
	ctx->pool = pool;
	ctx->mac = mac;
	ctx->md = md;
	*ctx_r = ctx;
	return TRUE;
}

static void
dcrypt_openssl_ctx_hmac_destroy(struct dcrypt_context_hmac **ctx)
{
	pool_t pool = (*ctx)->pool;
	EVP_MAC_CTX_free((*ctx)->ctx);
	EVP_MAC_free((*ctx)->mac);
	pool_unref(&pool);
	*ctx = NULL;
}

static void
dcrypt_openssl_ctx_hmac_set_key(struct dcrypt_context_hmac *ctx,
				const unsigned char *key, size_t key_len)
{
	p_free(ctx->pool, ctx->key);
	ctx->klen = I_MIN(key_len, 200 /* same as HMAC_MAX_MD_CBLOCK */);
	ctx->key = p_malloc(ctx->pool, ctx->klen);
	memcpy(ctx->key, key, ctx->klen);
}

static bool
dcrypt_openssl_ctx_hmac_get_key(struct dcrypt_context_hmac *ctx, buffer_t *key)
{
	if (ctx->key == NULL)
		return FALSE;
	buffer_append(key, ctx->key, ctx->klen);
	return TRUE;
}

static void
dcrypt_openssl_ctx_hmac_set_key_random(struct dcrypt_context_hmac *ctx)
{
	ctx->klen = 200; /* same as HMAC_MAX_MD_CBLOCK */
	ctx->key = p_malloc(ctx->pool, ctx->klen);
	random_fill(ctx->key, ctx->klen);
}

static unsigned int
dcrypt_openssl_ctx_hmac_get_digest_length(struct dcrypt_context_hmac *ctx)
{
	return EVP_MAC_CTX_get_mac_size(ctx->ctx);
}

static bool
dcrypt_openssl_ctx_hmac_init(struct dcrypt_context_hmac *ctx,
			     const char **error_r)
{
	int ec;

	i_assert(ctx->ctx == NULL);
	i_assert(ctx->mac != NULL);
	const char *name = EVP_MD_get0_name(ctx->md);
	OSSL_PARAM params[] = {
		OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, (void*)name, strlen(name)),
		OSSL_PARAM_END
	};
	ctx->ctx = EVP_MAC_CTX_new(ctx->mac);
	if (ctx->ctx == NULL)
		return dcrypt_openssl_error(error_r);
	ec = EVP_MAC_init(ctx->ctx, ctx->key, ctx->klen, params);
	if (ec != 1) {
		EVP_MAC_CTX_free(ctx->ctx);
		ctx->ctx = NULL;
		return dcrypt_openssl_error(error_r);
	}
	return TRUE;
}

static bool
dcrypt_openssl_ctx_hmac_update(struct dcrypt_context_hmac *ctx,
			       const unsigned char *data, size_t data_len,
			       const char **error_r)
{
	int ec;

	ec = EVP_MAC_update(ctx->ctx, data, data_len);
	if (ec != 1)
		return dcrypt_openssl_error(error_r);
	return TRUE;
}

static bool
dcrypt_openssl_ctx_hmac_final(struct dcrypt_context_hmac *ctx, buffer_t *result,
			      const char **error_r)
{
	int ec;
	size_t outl;
	size_t outsize = dcrypt_openssl_ctx_hmac_get_digest_length(ctx);
	unsigned char buf[outsize];
	ec = EVP_MAC_final(ctx->ctx, buf, &outl, outsize);
	EVP_MAC_CTX_free(ctx->ctx);
	ctx->ctx = NULL;
	if (ec == 1)
		buffer_append(result, buf, outl);
	else
		return dcrypt_openssl_error(error_r);
	return TRUE;
}

/* legacy function for old formats that generates
   hex encoded point from EC public key
 */
static const char *ec_key_get_pub_point_hex(const EVP_PKEY *pkey)
{
	/* get the public key */
	EVP_PKEY *pkey2 = NULL;
	unsigned char buf[EVP_PKEY_size(pkey)*2];
	size_t len;

	/* force compressed format */
	OSSL_PARAM *params = NULL;
	if (EVP_PKEY_todata(pkey, EVP_PKEY_PUBLIC_KEY, &params) == 0)
		i_unreached();
	OSSL_PARAM *param = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT);
	if (param != NULL)
		OSSL_PARAM_set_utf8_string(param, "compressed");
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_get_id(pkey), NULL);
	if (EVP_PKEY_fromdata_init(ctx) < 1 ||
	    EVP_PKEY_fromdata(ctx, &pkey2, EVP_PKEY_PUBLIC_KEY, params) < 1) {
		i_unreached();
	}
	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(params);

	EVP_PKEY_get_octet_string_param(pkey2, OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof(buf), &len);
	EVP_PKEY_free(pkey2);

	return binary_to_hex_ucase(buf, len);
}

static const char *dcrypt_EVP_PKEY_get_group_name(const EVP_PKEY *pkey)
{
	const char *group = EVP_PKEY_get0_type_name(pkey);
	if (strcmp(group, "EC") != 0)
		return group;
	char *buf = t_malloc0(128);
	size_t len = 128;
	int ec = EVP_PKEY_get_group_name(pkey, buf, 128, &len);
	i_assert(ec == 1 && len > 0);
	buf[len] = '\0';
	return buf;
}

static int dcrypt_EVP_PKEY_get_nid(const EVP_PKEY *pkey)
{
	return OBJ_txt2nid(dcrypt_EVP_PKEY_get_group_name(pkey));
}

static OSSL_PARAM dcrypt_construct_param_BN(const char *key, const BIGNUM *bn)
{
	int bn_len = BN_num_bytes(bn)+1;
	buffer_t *buf = t_buffer_create(bn_len);
	BN_bn2nativepad(bn, buffer_append_space_unsafe(buf, bn_len), bn_len);
	return OSSL_PARAM_construct_BN(key, buffer_get_modifiable_data(buf, NULL), buf->used);
}

static bool
dcrypt_openssl_ec_get_pubkey_point(const EC_GROUP *g, const BIGNUM *priv, EC_POINT **pub_r)
{
	bool ret = FALSE;
	BN_CTX *bnctx = BN_CTX_new();
	EC_POINT *pub = EC_POINT_new(g);
	EC_POINT_mul(g, pub, priv, NULL, NULL, bnctx);
	if (EC_POINT_is_at_infinity(g, pub) == 0 &&
	    EC_POINT_is_on_curve(g, pub, bnctx) == 1) {
		/* This point looks valid */
		*pub_r = pub;
		ret = TRUE;
	} else {
		EC_POINT_free(pub);
	}
	BN_CTX_free(bnctx);
	return ret;
}

static bool
dcrypt_evp_pkey_from_bn(int nid, BIGNUM *bn, EVP_PKEY **pkey_r, const char **error_r)
{
	i_assert(bn != NULL);

	EC_GROUP *ec_group = EC_GROUP_new_by_curve_name(nid);
	EC_POINT *pub;
	if (!dcrypt_openssl_ec_get_pubkey_point(ec_group, bn, &pub)) {
		*error_r = "Point is not on curve";
		EC_GROUP_free(ec_group);
		return FALSE;
	}

	char *group = (char*)OBJ_nid2sn(nid);
	unsigned char *pptr = NULL;
	size_t plen = EC_POINT_point2buf(ec_group, pub, POINT_CONVERSION_COMPRESSED, &pptr, NULL);
	EC_POINT_free(pub);
	EC_GROUP_free(ec_group);

	/* create OSSL PARAMS */
	OSSL_PARAM params[6];
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
	params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, "named_curve", 0);
	params[2] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "compressed", 0);
	params[3] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pptr, plen);
	params[4] = dcrypt_construct_param_BN(OSSL_PKEY_PARAM_PRIV_KEY, bn);
	params[5] = OSSL_PARAM_construct_end();

	EVP_PKEY_CTX *ctx =
	    EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	EVP_PKEY *pkey = EVP_PKEY_new();

	int ec;
	if ((ec = EVP_PKEY_fromdata_init(ctx)) != 1 ||
	    (ec = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params)) != 1) {
		/* pass */
	}

	EVP_PKEY_CTX_free(ctx);
	OPENSSL_free(pptr);

	if (ec != 1) {
		EVP_PKEY_free(pkey);
		return dcrypt_openssl_error(error_r);
	}

	*pkey_r = pkey;
	return TRUE;
}

static bool
dcrypt_evp_pkey_from_point(int nid, EC_POINT *point, EVP_PKEY **pkey_r, const char **error_r)
{
	char *group = (char*)OBJ_nid2sn(nid);
	EC_GROUP *ec_group = EC_GROUP_new_by_curve_name(nid);
	unsigned char *pptr = NULL;
	size_t plen = EC_POINT_point2buf(ec_group, point, POINT_CONVERSION_COMPRESSED, &pptr, NULL);
	EC_GROUP_free(ec_group);

	/* create OSSL PARAMS */
	OSSL_PARAM params[5];
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
	params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, "named_curve", 0);
	params[2] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "uncompressed", 0);
	params[3] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pptr, plen);
	params[4] = OSSL_PARAM_construct_end();

	EVP_PKEY_CTX *ctx =
	    EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	EVP_PKEY *pkey = EVP_PKEY_new();

	int ec;
	if ((ec = EVP_PKEY_fromdata_init(ctx)) != 1 ||
	    (ec = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params)) != 1) {
		/* pass */
	}
	OPENSSL_free(pptr);
	EVP_PKEY_CTX_free(ctx);
	if (ec != 1) {
		EVP_PKEY_free(pkey);
		return dcrypt_openssl_error(error_r);
	}
	*pkey_r = pkey;
	return TRUE;
}

static bool dcrypt_openssl_generate_xd_key(const char *curve, EVP_PKEY **key_r,
					   const char **error_r)
{
	EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, curve);
	if (pkey == NULL)
		return dcrypt_openssl_error(error_r);
	*key_r = pkey;
	return TRUE;
}

static bool
dcrypt_openssl_generate_ec_key(int nid, EVP_PKEY **key, const char **error_r)
{
	EVP_PKEY_CTX *pctx;
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *params = NULL;

	/* generate parameters for EC */
	pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (pctx == NULL ||
	    EVP_PKEY_paramgen_init(pctx) < 1 ||
	    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, nid) < 1 ||
	    EVP_PKEY_CTX_set_ec_param_enc(pctx, OPENSSL_EC_NAMED_CURVE) < 1 ||
	    EVP_PKEY_paramgen(pctx, &params) < 1)
	{
		dcrypt_openssl_error(error_r);
		EVP_PKEY_CTX_free(pctx);
		return FALSE;
	}

	/* generate key from parameters */
	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, params, NULL);
	if (ctx == NULL ||
	    EVP_PKEY_keygen_init(ctx) < 1 ||
	    EVP_PKEY_keygen(ctx, key) < 1)
	{
		dcrypt_openssl_error(error_r);
		EVP_PKEY_free(params);
		EVP_PKEY_CTX_free(pctx);
		EVP_PKEY_CTX_free(ctx);
		return FALSE;
	}

	EVP_PKEY_free(params);
	EVP_PKEY_CTX_free(pctx);
	EVP_PKEY_CTX_free(ctx);
	return TRUE;
}

static bool
dcrypt_openssl_generate_rsa_key(int bits, EVP_PKEY **key, const char **error_r)
{
	i_assert(bits >= 256);
	int ec = 0;

	EVP_PKEY_CTX *ctx;
	ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
	if (ctx == NULL ||
	    EVP_PKEY_keygen_init(ctx) < 1 ||
	    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) < 1 ||
	    EVP_PKEY_keygen(ctx, key) < 1) {
		dcrypt_openssl_error(error_r);
		ec = -1;
	}

	EVP_PKEY_CTX_free(ctx);
	return ec == 0;
}

static bool
dcrypt_openssl_kem_derive_secret_local(struct dcrypt_private_key *local_key,
				       buffer_t *R, buffer_t *S,
				       const char **error_r)
{
	if (dcrypt_key_type_private(local_key) != DCRYPT_KEY_KEM) {
		*error_r = "Unsupported key type";
		return FALSE;
	}

	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(NULL, local_key->key, NULL);
	if (EVP_PKEY_decapsulate_init(pctx, NULL) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}

	size_t glen;
	if (EVP_PKEY_decapsulate(pctx, NULL, &glen, R->data, R->used) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}

	unsigned char *gp = buffer_get_space_unsafe(S, 0, glen);
	if (EVP_PKEY_decapsulate(pctx, gp, &glen, R->data, R->used) != 1) {
		buffer_set_used_size(S, 0);
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}

	buffer_set_used_size(S, glen);
	EVP_PKEY_CTX_free(pctx);
	return TRUE;
}

static bool
dcrypt_openssl_kem_derive_secret_peer(struct dcrypt_public_key *peer_key,
				      buffer_t *R, buffer_t *S,
				      const char **error_r)
{
	if (dcrypt_key_type_public(peer_key) != DCRYPT_KEY_KEM) {
		*error_r = "Unsupported key type";
		return FALSE;
	}

	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer_key->key, NULL);
	if (EVP_PKEY_encapsulate_init(pctx, NULL) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}

	size_t wlen, glen;
	if (EVP_PKEY_encapsulate(pctx, NULL, &wlen, NULL, &glen) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}
	unsigned char *wp = buffer_get_space_unsafe(R, 0, wlen);
	unsigned char *gp = buffer_get_space_unsafe(S, 0, glen);
	if (EVP_PKEY_encapsulate(pctx, wp, &wlen, gp, &glen) != 1) {
		buffer_set_used_size(R, 0);
		buffer_set_used_size(S, 0);
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}
	buffer_set_used_size(R, wlen);
	buffer_set_used_size(S, glen);

	EVP_PKEY_CTX_free(pctx);
	return TRUE;

}

static bool
dcrypt_openssl_derive_secret(struct dcrypt_private_key *priv_key,
			     struct dcrypt_public_key *pub_key,
			     buffer_t *shared_secret,
			     const char **error_r)
{
	/* initialize */
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(priv_key->key, NULL);

	if (pctx == NULL ||
	    EVP_PKEY_derive_init(pctx) != 1 ||
	    EVP_PKEY_derive_set_peer(pctx, pub_key->key) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}

	/* derive */
	size_t len;
	if (EVP_PKEY_derive(pctx, NULL, &len) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}
	unsigned char buf[len];
	if (EVP_PKEY_derive(pctx, buf, &len) != 1) {
		EVP_PKEY_CTX_free(pctx);
		return dcrypt_openssl_error(error_r);
	}

	EVP_PKEY_CTX_free(pctx);
	buffer_append(shared_secret, buf, len);

	return TRUE;
}

static bool
dcrypt_openssl_derive_secret_local(struct dcrypt_private_key *local_key,
				   buffer_t *R, buffer_t *S,
				   const char **error_r)
{
	bool ret;
	i_assert(local_key != NULL && local_key->key != NULL);

	if (dcrypt_key_type_private(local_key) == DCRYPT_KEY_KEM) {
		return dcrypt_openssl_kem_derive_secret_local(local_key, R, S,
							      error_r);
	}

	EVP_PKEY *local = local_key->key;
	const char *group = dcrypt_EVP_PKEY_get_group_name(local);
	OSSL_PARAM params[5];

	if (IS_XD_CURVE(EVP_PKEY_get_id(local))) {
		params[0] = OSSL_PARAM_construct_utf8_string(
			OSSL_PKEY_PARAM_GROUP_NAME, (void *)group, 0);
		params[1] = OSSL_PARAM_construct_octet_string(
			OSSL_PKEY_PARAM_PUB_KEY, (void *)R->data, R->used);
		params[2] = OSSL_PARAM_construct_end();
	} else {
		params[0] = OSSL_PARAM_construct_utf8_string(
			OSSL_PKEY_PARAM_GROUP_NAME, (void *)group, 0);
		params[1] = OSSL_PARAM_construct_utf8_string(
			OSSL_PKEY_PARAM_EC_ENCODING, "named_curve", 0);
		params[2] = OSSL_PARAM_construct_utf8_string(
			OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
			"compressed", 0);
		params[3] = OSSL_PARAM_construct_octet_string(
			OSSL_PKEY_PARAM_PUB_KEY, (void *)R->data, R->used);
		params[4] = OSSL_PARAM_construct_end();
	}

	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(
		NULL, EVP_PKEY_get0_type_name(local), NULL);
	EVP_PKEY *peer = EVP_PKEY_new();

	if ((EVP_PKEY_fromdata_init(ctx)) != 1 ||
	    (EVP_PKEY_fromdata(ctx, &peer, EVP_PKEY_PUBLIC_KEY, params)) != 1) {
		EVP_PKEY_CTX_free(ctx);
		EVP_PKEY_free(peer);
		return dcrypt_openssl_error(error_r);
	}
	EVP_PKEY_CTX_free(ctx);

	struct dcrypt_public_key pub_key;
	i_zero(&pub_key);
	pub_key.key = peer;

	ret = dcrypt_openssl_derive_secret(local_key, &pub_key, S, error_r);

	EVP_PKEY_free(peer);
	return ret;
}

static bool
dcrypt_openssl_derive_secret_peer(struct dcrypt_public_key *peer_key,
				  buffer_t *R, buffer_t *S,
				  const char **error_r)
{
	i_assert(peer_key != NULL && peer_key->key != NULL);
	bool ret;

	if (dcrypt_key_type_public(peer_key) == DCRYPT_KEY_KEM) {
		return dcrypt_openssl_kem_derive_secret_peer(peer_key, R, S,
							     error_r);
	}

	/* ensure peer_key is EC key */
	EVP_PKEY *local = NULL;
	EVP_PKEY *peer = peer_key->key;

	if (IS_XD_CURVE(EVP_PKEY_get_id(peer))) {
		local = EVP_PKEY_Q_keygen(NULL, NULL,
					  OBJ_nid2sn(EVP_PKEY_get_id(peer)));
	} else if (EVP_PKEY_base_id(peer) != EVP_PKEY_EC) {
		*error_r = "Only ECC key can be used";
		return FALSE;
	} else {
		/* generate another key from same group */
		int nid = dcrypt_EVP_PKEY_get_nid(peer);
		if (!dcrypt_openssl_generate_ec_key(nid, &local, error_r))
			return FALSE;
	}

	struct dcrypt_private_key priv_key;
	i_zero(&priv_key);
	priv_key.key = local;

	if (!(ret = dcrypt_openssl_derive_secret(&priv_key, peer_key, S,
						      error_r))) {
		EVP_PKEY_free(local);
		return FALSE;
	}

	/* get ephemeral key (=R) */
	unsigned char *pub;
	size_t len = EVP_PKEY_get1_encoded_public_key(local, &pub);
	buffer_append(R, pub, len);
	OPENSSL_free(pub);
	EVP_PKEY_free(local);

	return ret;
}

static bool
dcrypt_openssl_pbkdf2(const unsigned char *password, size_t password_len,
		      const unsigned char *salt, size_t salt_len,
		      const char *hash, unsigned int rounds,
		      buffer_t *result, unsigned int result_len,
		      const char **error_r)
{
	int ret;
	i_assert(result_len > 0);
	i_assert(result != NULL);
	if (rounds == 0 || rounds > INT_MAX) {
		*error_r = "Invalid PBKDF2 rounds";
		return FALSE;
	}
	if (password_len > INT_MAX || salt_len > INT_MAX ||
	    result_len > INT_MAX) {
		*error_r = "PBKDF2 parameter too large";
		return FALSE;
	}
	/* determine MD */
	const EVP_MD *md = EVP_get_digestbyname(hash);
	if (md == NULL) {
		*error_r = t_strdup_printf("Invalid digest %s", hash);
		return FALSE;
	}

	unsigned char buffer[result_len];
	if ((ret = PKCS5_PBKDF2_HMAC((const char*)password, (int)password_len,
				     salt, (int)salt_len, (int)rounds,
				     md, (int)result_len, buffer)) == 1) {
		buffer_append(result, buffer, result_len);
	}
	safe_memset(buffer, 0, result_len);
	if (ret != 1)
		return dcrypt_openssl_error(error_r);
	return TRUE;
}

static bool
dcrypt_openssl_generate_keypair(struct dcrypt_keypair *pair_r,
				enum dcrypt_key_type kind, unsigned int bits,
				const char *curve, const char **error_r)
{
	EVP_PKEY *pkey = NULL;

	i_assert(pair_r != NULL);
	i_zero(pair_r);
	if (kind == DCRYPT_KEY_RSA) {
		if (dcrypt_openssl_generate_rsa_key(bits, &pkey, error_r)) {
			pair_r->priv = i_new(struct dcrypt_private_key, 1);
			pair_r->priv->key = pkey;
			pair_r->priv->ref++;
			pair_r->pub = NULL;
			dcrypt_openssl_private_to_public_key(pair_r->priv,
							     &pair_r->pub);
			return TRUE;
		} else {
			return dcrypt_openssl_error(error_r);
		}
	} else if (kind == DCRYPT_KEY_EC) {
		int nid = OBJ_sn2nid(curve);
		if (nid == NID_undef) {
			*error_r = t_strdup_printf("Unknown EC curve %s", curve);
			return FALSE;
		}
		if (IS_XD_CURVE(nid) || IS_ED_CURVE(nid)) {
			if (!dcrypt_openssl_generate_xd_key(curve, &pkey, error_r))
				return dcrypt_openssl_error(error_r);
		} else if (!dcrypt_openssl_generate_ec_key(nid, &pkey,
							   error_r)) {
			return dcrypt_openssl_error(error_r);
		}
		pair_r->priv = i_new(struct dcrypt_private_key, 1);
		pair_r->priv->key = pkey;
		pair_r->priv->ref++;
		pair_r->pub = NULL;
		dcrypt_openssl_private_to_public_key(pair_r->priv,
						     &pair_r->pub);
		return TRUE;
	} else if (kind == DCRYPT_KEY_KEM) {
		if (!dcrypt_name_is_kem(curve)) {
			*error_r = "Curve must be KEM key type";
			return FALSE;
		}
		/* OpenSSL has two names for kem curves,
		 * one with upper and one with lower case. */
		curve = t_str_lcase(curve);
		EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, curve);
		if (pkey == NULL)
			return dcrypt_openssl_error(error_r);
		pair_r->priv = i_new(struct dcrypt_private_key, 1);
		pair_r->priv->key = pkey;
		pair_r->priv->ref++;
		pair_r->pub = NULL;
		dcrypt_openssl_private_to_public_key(pair_r->priv,
						     &pair_r->pub);
		return TRUE;
	}

	*error_r = "Key type not supported in this build";
	return FALSE;
}

static bool
dcrypt_openssl_decrypt_point_v1(buffer_t *data, buffer_t *key, BIGNUM **point_r,
				const char **error_r)
{
	struct dcrypt_context_symmetric *dctx;
	buffer_t *tmp = t_buffer_create(64);

	if (!dcrypt_openssl_ctx_sym_create("aes-256-ctr", DCRYPT_MODE_DECRYPT,
					   &dctx, error_r))
		return FALSE;

	/* v1 KEYS have all-zero IV - have to use it ourselves too */
	dcrypt_openssl_ctx_sym_set_iv(dctx, (const unsigned char*)
		"\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0\x0", 16);
	dcrypt_openssl_ctx_sym_set_key(dctx, key->data, key->used);

	if (!dcrypt_openssl_ctx_sym_init(dctx, error_r) ||
	    !dcrypt_openssl_ctx_sym_update(dctx, data->data, data->used,
					   tmp, error_r) ||
	    !dcrypt_openssl_ctx_sym_final(dctx, tmp, error_r)) {
		dcrypt_openssl_ctx_sym_destroy(&dctx);
		return FALSE;
	}

	dcrypt_openssl_ctx_sym_destroy(&dctx);

	*point_r = BN_bin2bn(tmp->data, tmp->used, NULL);
	buffer_clear_safe(key);

	if (*point_r == NULL)
		return dcrypt_openssl_error(error_r);
	return TRUE;
}

static bool
dcrypt_openssl_decrypt_point_ec_v1(struct dcrypt_private_key *dec_key,
				   const char *data_hex,
				   const char *peer_key_hex, BIGNUM **point_r,
				   const char **error_r)
{
	buffer_t *peer_key, *data, key, *secret;
	bool res;

	data = t_buffer_create(128);
	peer_key = t_buffer_create(64);

	if (hex_to_binary(data_hex, data) != 0 ||
	    hex_to_binary(peer_key_hex, peer_key) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	secret = t_buffer_create(64);

	if (!dcrypt_openssl_derive_secret_local(dec_key, peer_key,
						     secret, error_r))
		return FALSE;

	/* run it thru SHA256 once */
	unsigned char digest[SHA256_DIGEST_LENGTH];
	SHA256(secret->data, secret->used, digest);
	buffer_clear_safe(secret);
	buffer_create_from_const_data(&key, digest, SHA256_DIGEST_LENGTH);

	/* then use this as key */
	res = dcrypt_openssl_decrypt_point_v1(data, &key, point_r, error_r);
	safe_memset(digest, 0, SHA256_DIGEST_LENGTH);

	return res;
}

static bool
dcrypt_openssl_decrypt_point_password_v1(const char *data_hex,
					 const char *password_hex,
					 const char *salt_hex, BIGNUM **point_r,
					 const char **error_r)
{
	buffer_t *salt, *data, *password, *key;

	if (strlen(data_hex) > DCRYPT_MAX_KEY_BUFFER_SIZE * 2 ||
	    strlen(salt_hex) > DCRYPT_MAX_KEY_BUFFER_SIZE * 2 ||
	    strlen(password_hex) > DCRYPT_MAX_KEY_BUFFER_SIZE * 2) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	data = t_buffer_create(128);
	salt = t_buffer_create(16);
	password = t_buffer_create(32);
	key = t_buffer_create(32);

	if (hex_to_binary(data_hex, data) != 0 ||
	    hex_to_binary(salt_hex, salt) != 0 ||
	    hex_to_binary(password_hex, password) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	/* aes-256-ctr uses 32 byte key, and v1 uses all-zero IV */
	if (!dcrypt_openssl_pbkdf2(password->data, password->used,
				   salt->data, salt->used,
				   "sha256", 16, key, 32, error_r))
		return FALSE;

	return dcrypt_openssl_decrypt_point_v1(data, key, point_r, error_r);
}

static bool
dcrypt_openssl_load_private_key_dovecot_v1(struct dcrypt_private_key **key_r,
					   int len, const char **input,
					   const char *password,
					   struct dcrypt_private_key *dec_key,
					   const char **error_r)
{
	int nid, enctype;
	BIGNUM *point = NULL;

	if (str_to_int(input[1], &nid) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	if (str_to_int(input[2], &enctype) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	/* decode and optionally decipher private key value */
	if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_NONE) {
		point = BN_secure_new();
		if (BN_hex2bn(&point, input[3]) < 1) {
			BN_free(point);
			return dcrypt_openssl_error(error_r);
		}
	} else if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PASSWORD) {
		/* by password */
		if (password == NULL) {
			*error_r = "password missing";
			return FALSE;
		}
		const char *enc_priv_pt = input[3];
		const char *salt = input[4];
		if (!dcrypt_openssl_decrypt_point_password_v1(
			enc_priv_pt, password, salt, &point, error_r)) {
			return FALSE;
		}
	} else if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PK) {
		/* by key */
		if (dec_key == NULL) {
			*error_r = "decrypt key missing";
			return FALSE;
		}
		const char *enc_priv_pt = input[3];
		const char *peer_key = input[4];
		if (!dcrypt_openssl_decrypt_point_ec_v1(
			dec_key, enc_priv_pt, peer_key, &point, error_r)) {
			return FALSE;
		}
	} else {
		*error_r = "Invalid key data";
		return FALSE;
	}

	EVP_PKEY *pkey = NULL;
	if (!dcrypt_evp_pkey_from_bn(nid, point, &pkey, error_r)) {
		BN_free(point);
		return FALSE;
	}
	BN_free(point);
	i_assert(pkey != NULL);
	unsigned char digest[SHA256_DIGEST_LENGTH];
	const char *id = ec_key_get_pub_point_hex(pkey);
	SHA256((const void*)id, strlen(id), digest);
	const char *digest_hex = binary_to_hex(digest, sizeof(digest));
	/* validate that the key was loaded correctly */
	if (strcmp(digest_hex, input[len-1]) != 0) {
		*error_r = "Key id mismatch after load";
		EVP_PKEY_free(pkey);
		return FALSE;
	}
	*key_r = i_new(struct dcrypt_private_key, 1);
	(*key_r)->key = pkey;
	(*key_r)->ref++;
	return TRUE;
}

/* encrypt/decrypt private keys */
static bool
dcrypt_openssl_cipher_key_dovecot_v2(const char *cipher,
				     enum dcrypt_sym_mode mode,
				     buffer_t *input, buffer_t *secret,
				     buffer_t *salt, const char *digalgo,
				     unsigned int rounds, buffer_t *result_r,
				     const char **error_r)
{
	struct dcrypt_context_symmetric *dctx;
	unsigned char tag[DCRYPT_AEAD_TAG_LEN];
	bool res, aead;

	if (!dcrypt_openssl_ctx_sym_create(cipher, mode, &dctx, error_r))
		return FALSE;
	unsigned long flags = EVP_CIPHER_get_flags(dctx->cipher);
	aead = (flags & EVP_CIPH_FLAG_AEAD_CIPHER) != 0;

	/* generate encryption key/iv based on secret/salt */
	size_t key_data_len = dcrypt_openssl_ctx_sym_get_key_length(dctx) +
			      dcrypt_openssl_ctx_sym_get_iv_length(dctx);
	buffer_t *key_data = t_buffer_create(key_data_len);

	res = dcrypt_openssl_pbkdf2(secret->data, secret->used,
		salt->data, salt->used, digalgo, rounds, key_data,
		key_data_len, error_r);

	if (!res) {
		dcrypt_openssl_ctx_sym_destroy(&dctx);
		return FALSE;
	}

	buffer_t *tmp = t_buffer_create(128);
	const unsigned char *kd = buffer_free_without_data(&key_data);

	/* perform ciphering */
	dcrypt_openssl_ctx_sym_set_key(dctx, kd,
		dcrypt_openssl_ctx_sym_get_key_length(dctx));
	dcrypt_openssl_ctx_sym_set_iv(dctx,
		kd + dcrypt_openssl_ctx_sym_get_key_length(dctx),
		dcrypt_openssl_ctx_sym_get_iv_length(dctx));

	if (!dcrypt_openssl_ctx_sym_init(dctx, error_r))
		res = FALSE;

	size_t input_size = input->used;

	/* v2 AEAD keys use empty AAD; setting AAD here would make
	   existing keys unreadable */
	if (res && aead && mode == DCRYPT_MODE_DECRYPT) {
		if (input_size < sizeof(tag)) {
			*error_r = "Corrupted data";
			res = FALSE;
		} else {
			/* take tag from end of the input */
			memcpy(tag, CONST_PTR_OFFSET(input->data,
					input_size - sizeof(tag)), sizeof(tag));
			input_size -= sizeof(tag);
			dcrypt_openssl_ctx_sym_set_tag(dctx, tag, sizeof(tag));
		}
	}

	if (!res ||
	    !dcrypt_openssl_ctx_sym_update(dctx, input->data,
					   input_size, tmp, error_r) ||
	    !dcrypt_openssl_ctx_sym_final(dctx, tmp, error_r)) {
		res = FALSE;
	} else {
		/* provide result if succeeded */
		if (aead && mode == DCRYPT_MODE_ENCRYPT)
			dcrypt_openssl_ctx_sym_get_tag(dctx, tmp);
		buffer_append_buf(result_r, tmp, 0, SIZE_MAX);
	}
	/* and ensure no data leaks */
	buffer_clear_safe(tmp);

	dcrypt_openssl_ctx_sym_destroy(&dctx);
	return res;
}

static bool
dcrypt_openssl_load_private_key_dovecot_v2(struct dcrypt_private_key **key_r,
					   int len, const char **input,
					   const char *password,
					   struct dcrypt_private_key *dec_key,
					   const char **error_r)
{
	int enctype;
	buffer_t *key_data = t_buffer_create(256);

	/* check for encryption type */
	if (str_to_int(input[2], &enctype) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	if (enctype < 0 || enctype > 2) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	/* match encryption type to field counts */
	if ((enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_NONE && len != 5) ||
	    (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PASSWORD && len != 9) ||
	    (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PK && len != 11)) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	/* get key type. The ML-KEM OIDs are mapped by dcrypt itself, since
	   the libcrypto's object table doesn't necessarily have them. */
	const char *kem_name = dcrypt_kem_oid2name(input[1]);
	int nid = NID_undef;

	if (kem_name == NULL) {
		nid = OBJ_txt2nid(input[1]);
		if (nid == NID_undef)
			return dcrypt_openssl_error(error_r);
	}

	if (strlen(input[3]) > DCRYPT_MAX_KEY_BUFFER_SIZE * 2) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	/* decode and possibly decipher private key value */
	if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_NONE) {
		if (hex_to_binary(input[3], key_data) != 0) {
			*error_r = "Corrupted data";
			return FALSE;
		}
	} else if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PK) {
		if (dec_key == NULL) {
			*error_r = "decrypt key missing";
			return FALSE;
		}
		unsigned int rounds;
		struct dcrypt_public_key *pubkey = NULL;
		if (str_to_uint(input[6], &rounds) != 0 ||
		    rounds == 0 || rounds > DCRYPT_MAX_PBKDF2_ROUNDS) {
			*error_r = "Corrupted data";
			return FALSE;
		}

		buffer_t *data = t_buffer_create(128);

		/* check that we have correct decryption key */
		dcrypt_openssl_private_to_public_key(dec_key, &pubkey);
		if (!dcrypt_openssl_public_key_id(pubkey, "sha256",
						  data, error_r)) {
			dcrypt_openssl_unref_public_key(&pubkey);
			return FALSE;
		}

		dcrypt_openssl_unref_public_key(&pubkey);

		if (strcmp(binary_to_hex(data->data, data->used),
			   input[9]) != 0) {
			*error_r = "No private key available";
			return FALSE;
		}

		size_t salt_len = strlen(input[4]);
		size_t data_len = strlen(input[7]);
		size_t peer_key_len = strlen(input[8]);
		if (salt_len > DCRYPT_MAX_KEY_BUFFER_SIZE * 2 ||
		    data_len > DCRYPT_MAX_KEY_BUFFER_SIZE * 2 ||
		    peer_key_len > DCRYPT_MAX_KEY_BUFFER_SIZE * 2) {
			*error_r = "Corrupted data";
			return FALSE;
		}

		buffer_t *salt, *peer_key, *secret;
		salt = t_buffer_create(salt_len/2);
		peer_key = t_buffer_create(peer_key_len/2);
		secret = t_buffer_create(128);

		buffer_clear_safe(data);
		if (hex_to_binary(input[4], salt) != 0 ||
		    hex_to_binary(input[8], peer_key) != 0 ||
		    hex_to_binary(input[7], data) != 0) {
			*error_r = "Corrupted data";
			return FALSE;
		}

		/* get us secret value to use for key/iv generation */
		if (dcrypt_key_type_private(dec_key) == DCRYPT_KEY_RSA) {
			if (!dcrypt_openssl_rsa_decrypt(dec_key,
				peer_key->data, peer_key->used, secret,
				DCRYPT_PADDING_RSA_PKCS1_OAEP, error_r))
				return FALSE;
		} else if (dcrypt_key_type_private(dec_key) == DCRYPT_KEY_KEM) {
			if (!dcrypt_openssl_kem_derive_secret_local(
				dec_key, peer_key, secret, error_r))
				return FALSE;
		} else {
			/* perform ECDH */
			if (!dcrypt_openssl_derive_secret_local(
				dec_key, peer_key, secret, error_r))
				return FALSE;
		}
		/* decrypt key */
		if (!dcrypt_openssl_cipher_key_dovecot_v2(input[3],
			DCRYPT_MODE_DECRYPT, data, secret, salt,
			input[5], rounds, key_data, error_r)) {
			return FALSE;
		}
	} else if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PASSWORD) {
		if (password == NULL) {
			*error_r = "password missing";
			return FALSE;
		}
		unsigned int rounds;
		if (str_to_uint(input[6], &rounds) != 0 ||
		    rounds == 0 || rounds > DCRYPT_MAX_PBKDF2_ROUNDS) {
			*error_r = "Corrupted data";
			return FALSE;
		}

		size_t salt_len = strlen(input[4]);
		size_t data_len = strlen(input[7]);
		if (salt_len > DCRYPT_MAX_KEY_BUFFER_SIZE * 2 ||
		    data_len > DCRYPT_MAX_KEY_BUFFER_SIZE * 2) {
			*error_r = "Corrupted data";
			return FALSE;
		}

		buffer_t *salt, secret, *data;
		salt = t_buffer_create(salt_len/2);
		buffer_create_from_const_data(&secret, password, strlen(password));
		data = t_buffer_create(data_len/2);
		if (hex_to_binary(input[4], salt) != 0 ||
		    hex_to_binary(input[7], data) != 0) {
			*error_r = "Corrupted data";
			return FALSE;
		}

		if (!dcrypt_openssl_cipher_key_dovecot_v2(input[3],
			DCRYPT_MODE_DECRYPT, data, &secret, salt,
			input[5], rounds, key_data, error_r)) {
			return FALSE;
		}
	}

	/* decode actual key */
	if (kem_name != NULL) {
		EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(NULL,
			kem_name, NULL, key_data->data, key_data->used);
		buffer_clear_safe(key_data);
		if (pkey == NULL)
			return dcrypt_openssl_error(error_r);

		*key_r = i_new(struct dcrypt_private_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
	} else if (EVP_PKEY_type(nid) == EVP_PKEY_RSA) {
		EVP_PKEY *pkey = NULL;
		size_t len;
		const unsigned char *ptr = buffer_get_data(key_data, &len);
		if (d2i_PrivateKey(EVP_PKEY_RSA, &pkey, &ptr, (long)len) == NULL) {
			buffer_clear_safe(key_data);
			return dcrypt_openssl_error(error_r);
		}
		buffer_clear_safe(key_data);
		*key_r = i_new(struct dcrypt_private_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
	} else if (IS_XD_CURVE(nid) || IS_ED_CURVE(nid)) {
		EVP_PKEY *pkey =
			EVP_PKEY_new_raw_private_key(nid, NULL, key_data->data,
						     key_data->used);
		if (pkey == NULL)
			return dcrypt_openssl_error(error_r);

		*key_r = i_new(struct dcrypt_private_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
	} else {
		BIGNUM *point = BN_secure_new();
		if (BN_mpi2bn(key_data->data, key_data->used, point) == NULL) {
			buffer_clear_safe(key_data);
			BN_free(point);
			return dcrypt_openssl_error(error_r);
		}
		buffer_clear_safe(key_data);
		EVP_PKEY *pkey = NULL;
		if (!dcrypt_evp_pkey_from_bn(nid, point, &pkey, error_r)) {
			BN_free(point);
			return FALSE;
		}
		BN_free(point);
		i_assert(pkey != NULL);
		*key_r = i_new(struct dcrypt_private_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
	}

	/* finally compare key to key id */
	str_truncate(key_data, 0);
	if (!dcrypt_openssl_private_key_id(*key_r, "sha256", key_data, error_r)) {
		dcrypt_openssl_unref_private_key(key_r);
		return FALSE;
	}

	if (strcmp(binary_to_hex(key_data->data, key_data->used),
		   input[len-1]) != 0) {
		dcrypt_openssl_unref_private_key(key_r);
		*error_r = "Key id mismatch after load";
		return FALSE;
	}

	return TRUE;
}

/* JWK Parameter names defined at https://www.iana.org/assignments/jose/jose.xhtml */

static const struct jwk_to_ssl_map_entry {
	const char *jwk_curve;
	int nid;
} jwk_to_ssl_curves[] = {
	/* See https://tools.ietf.org/search/rfc8422#appendix-A */
	{ .jwk_curve = "P-256", .nid = NID_X9_62_prime256v1 },
	{ .jwk_curve = "P-384", .nid = NID_secp384r1 },
	{ .jwk_curve = "P-521", .nid = NID_secp521r1 },
	{ .jwk_curve = "secp256k1", .nid = NID_secp256k1 },
	{ .jwk_curve = "Ed25519", .nid = NID_ED25519 },
	{ .jwk_curve = "Ed448", .nid = NID_ED448 },
	{ .jwk_curve = "X25519", .nid = NID_X25519 },
	{ .jwk_curve = "X448", .nid = NID_X448 },
	{ .jwk_curve = NULL, .nid = 0 }
};

static const char *key_usage_to_jwk_use(enum dcrypt_key_usage usage)
{
	switch (usage) {
	case DCRYPT_KEY_USAGE_NONE:
		return "";
	case DCRYPT_KEY_USAGE_ENCRYPT:
		return "enc";
	case DCRYPT_KEY_USAGE_SIGN:
		return "sig";
	};
	i_unreached();
}

static enum dcrypt_key_usage jwk_use_to_key_usage(const char *use)
{
	if (strcmp(use, "enc") == 0)
		return DCRYPT_KEY_USAGE_ENCRYPT;
	if (strcmp(use, "sig") == 0)
		return DCRYPT_KEY_USAGE_SIGN;
	return DCRYPT_KEY_USAGE_NONE;
}

static int jwk_curve_to_nid(const char *curve)
{
	/* use static mapping table to get correct input for OpenSSL */
	const struct jwk_to_ssl_map_entry *entry = jwk_to_ssl_curves;
	for (; entry->jwk_curve != NULL; entry++)
		if (strcmp(curve, entry->jwk_curve) == 0)
			return entry->nid;
	return 0;
}

static const char *nid_to_jwk_curve(int nid)
{
	const struct jwk_to_ssl_map_entry *entry = jwk_to_ssl_curves;
	for (; entry->jwk_curve != NULL; entry++)
		if (nid == entry->nid)
			return entry->jwk_curve;
	return NULL;
}

static bool load_jwk_ed_key(EVP_PKEY **key_r, bool want_private_key, int nid,
			    const char *x, const char *d, const char **error_r)
{
	bool ret;

	buffer_t *bx = t_base64url_decode_str(x);
	buffer_t *bd = NULL;

	/* FIXME: Support decryption */
	if (want_private_key) {
		if (d == NULL) {
			*error_r = "Missing d parameter";
			return FALSE;
		}
		bd = t_base64url_decode_str(d);
	}

	OSSL_PARAM params[4];
	params[0] = OSSL_PARAM_construct_octet_string(
		OSSL_PKEY_PARAM_PUB_KEY, (void *)bx->data, bx->used);

	if (want_private_key) {
		params[1] = OSSL_PARAM_construct_octet_string(
			OSSL_PKEY_PARAM_PRIV_KEY, (void *)bd->data, bd->used);
		params[2] = OSSL_PARAM_construct_end();
	} else {
		params[1] = OSSL_PARAM_construct_end();
	}

	/* create EVP key */
	EVP_PKEY_CTX *pctx =
		EVP_PKEY_CTX_new_from_name(NULL, OBJ_nid2sn(nid), NULL);
	if (EVP_PKEY_fromdata_init(pctx) != 1 ||
	    EVP_PKEY_fromdata(pctx, key_r,
			      want_private_key ? EVP_PKEY_KEYPAIR :
						       EVP_PKEY_PUBLIC_KEY,
			      params) != 1) {
		ret = dcrypt_openssl_error(error_r);
	} else {
		ret = TRUE;
	}
	EVP_PKEY_CTX_free(pctx);

	return ret;
}

/* Loads both public and private key */
static bool load_jwk_ec_key(EVP_PKEY **key_r, bool want_private_key, int nid,
			    const char *x, const char *y, const char *d,
			    const char **error_r)
{
	if (y == NULL) {
		*error_r = "Missing y parameter";
		return FALSE;
	}
	/* base64 decode x and y */
	buffer_t *bx = t_base64url_decode_str(x);
	buffer_t *by = t_base64url_decode_str(y);
	BIGNUM *pd = NULL;

	/* FIXME: Support decryption */
	if (want_private_key) {
		if (d == NULL) {
			*error_r = "Missing d parameter";
			return FALSE;
		}
		buffer_t *bd = t_base64url_decode_str(d);
		if ((pd = BN_bin2bn(bd->data, bd->used, pd)) == NULL)
			return dcrypt_openssl_error(error_r);
	}

	BIGNUM *px = NULL, *py = NULL;
	if ((px = BN_bin2bn(bx->data, bx->used, px)) == NULL ||
	    (py = BN_bin2bn(by->data, by->used, py)) == NULL) {
		BN_free(pd);
		BN_free(px);
		BN_free(py);
		return dcrypt_openssl_error(error_r);
	}

	EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
	EC_POINT *p = EC_POINT_new(g);
	BN_CTX *bnctx = BN_CTX_new();

	bool res;

	/* ensure it landed on the curve */
	if (EC_POINT_set_affine_coordinates(g, p, px, py, bnctx) == 1) {
		res = TRUE;
	} else {
		res = dcrypt_openssl_error(error_r);
	}

	EVP_PKEY *pkey = NULL;
	if (!res) {
		/* pass */
	} else if (want_private_key) {
		res = dcrypt_evp_pkey_from_bn(nid, pd, &pkey, error_r);
		/* check that we got same private key */
		if (res) {
			i_assert(pkey != NULL);
			BIGNUM *cx = BN_new();
			BIGNUM *cy = BN_new();
			if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &cx) != 1 ||
			    EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &cy) != 1)
				i_unreached();
			if (BN_cmp(px, cx) != 0 ||
			    BN_cmp(py, cy) != 0) {
				ERR_raise_data(ERR_R_EC_LIB, ERR_R_INVALID_PROPERTY_DEFINITION,
					       "Private key did not match with public key");
				EVP_PKEY_free(pkey);
				res = dcrypt_openssl_error(error_r);
			}
			BN_free(cx);
			BN_free(cy);
		}
	} else {
		res = dcrypt_evp_pkey_from_point(nid, p, &pkey, error_r);
		i_assert(pkey != NULL || !res);
	}

	BN_CTX_free(bnctx);
	EC_POINT_free(p);
	EC_GROUP_free(g);
	BN_free(pd);
	BN_free(px);
	BN_free(py);

	if (res == TRUE)
		*key_r = pkey;
	return res;
}

/* This function calculates missing parameters. The only required values
 * are e, n, d. If p_r and q_r are provided, they can be used directly
 * instead of deriving them.
 *
 * This functionality exists since OpenSSL 3.2, but it is hard to check
 * in configure, so we implement this here ourselves.
 */
static bool dcrypt_openssl_derive_rsa_param(BIGNUM *e, BIGNUM *n, BIGNUM *d,
					    BIGNUM *p_r, BIGNUM *q_r,
					    BIGNUM *dmp1_r, BIGNUM *dmq1_r,
					    BIGNUM *iqmp_r)
{
	BIGNUM *p = NULL, *q = NULL;
	BIGNUM *dmp1 = NULL, *dmq1 = NULL, *iqmp = NULL;
	BIGNUM *mphi;
	BN_CTX *ctx;
	BIGNUM *two, *a, *limit, *t;
	BIGNUM *cand, *k, *n1, *tmp;

	bool found = FALSE;
	bool ret = FALSE;

	if ((ctx = BN_CTX_new()) == NULL)
		return FALSE;

	mphi = BN_secure_new();
	BN_set_flags(mphi, BN_FLG_CONSTTIME);
	t = BN_secure_new();
	BN_set_flags(mphi, BN_FLG_CONSTTIME);
	a = BN_new();
	BN_set_flags(a, BN_FLG_CONSTTIME);
	two = BN_new();
	BN_set_flags(two, BN_FLG_CONSTTIME);
	limit = BN_new();
	k = BN_secure_new();
	BN_set_flags(k, BN_FLG_CONSTTIME);
	cand = BN_secure_new();
	BN_set_flags(cand, BN_FLG_CONSTTIME);
	n1 = BN_new();
	BN_set_flags(n1, BN_FLG_CONSTTIME);
	tmp = BN_secure_new();
	BN_set_flags(tmp, BN_FLG_CONSTTIME);
	p = BN_secure_new();
	BN_set_flags(p, BN_FLG_CONSTTIME);
	q = BN_secure_new();
	BN_set_flags(q, BN_FLG_CONSTTIME);
	BN_dec2bn(&two, "2");
	BN_copy(a, two);
	BN_dec2bn(&limit, "100");
	BN_sub(n1, n, BN_value_one());

	if (BN_is_zero(p_r) != 1 && BN_is_zero(q_r) != 1) {
		/* Make sure n is actually related to p and q*/
		if (BN_mul(tmp, p_r, q_r, ctx) != 1 ||
		    BN_cmp(tmp, n) != 0) {
			ret = FALSE;
			goto finally;
		}
		/* Then check that d is related to p and q */
		BIGNUM *p_1 = BN_secure_new();
		BN_set_flags(p_1, BN_FLG_CONSTTIME);
		BN_sub(p_1, p_r, BN_value_one());
		BIGNUM *q_1 = BN_secure_new();
		BN_set_flags(q_1, BN_FLG_CONSTTIME);
		BN_sub(q_1, q_r, BN_value_one());
		BN_mul(tmp, p_1, q_1, ctx);
		BIGNUM *tmp2 = BN_secure_new();
		BN_set_flags(tmp2, BN_FLG_CONSTTIME);
		BN_mod_mul(tmp2, d, e, tmp, ctx);
		ret = BN_cmp(tmp2, BN_value_one()) == 0;
		BN_free(tmp2);
		BN_free(p_1);
		BN_free(q_1);
		if (!ret)
			goto finally;
		BN_copy(p, p_r);
		BN_copy(q, q_r);
		goto have_pq;
	}

	/* calculate e*d - 1 */
	if (BN_mul(mphi, d, e, ctx) != 1)
		goto finally;
	if (BN_sub(mphi, mphi, BN_value_one()) != 1)
		goto finally;

	/* this is a multiple of phi(n), even */
	if (BN_copy(t, mphi) == NULL)
		goto finally;

	while (BN_is_odd(t) != 1)
		if (BN_rshift1(t, t) != 1)
			goto finally;

	/* Go through all multiplicative inverses in Zn. */
	for (; BN_cmp(a, limit) < 0; BN_add(a, a, two)) {
		if (BN_copy(k, t) == NULL)
			goto finally;
		while (BN_cmp(k, mphi) < 0) {
			if (BN_mod_exp(cand, a, k, n, ctx) != 1)
				goto finally;
			if (BN_cmp(cand, BN_value_one()) != 0 &&
			    BN_cmp(cand, n1) != 0) {
				if (BN_mod_exp(tmp, cand, two, n, ctx) != 1)
					goto finally;
				if (BN_cmp(tmp, BN_value_one()) == 0) {
					if (BN_add(tmp, cand, BN_value_one()) !=
						    1 ||
					    BN_gcd(q, tmp, n, ctx) != 1 ||
					    BN_div(p, tmp, n, q, ctx) != 1 ||
					    BN_is_zero(tmp) != 1) {
						ret = FALSE;
						goto finally;
					}
					found = TRUE;
					break;
				}
			}
			if (BN_lshift1(k, k) != 1)
				goto finally;
		}
		if (found)
			break;
	}

	if (!found)
		goto finally;
have_pq:
	dmp1 = BN_secure_new();
	dmq1 = BN_secure_new();
	iqmp = BN_secure_new();
	if (BN_sub(tmp, p, BN_value_one()) == 1 &&
	    BN_mod(dmp1, d, tmp, ctx) == 1 &&
	    BN_sub(tmp, q, BN_value_one()) == 1 &&
	    BN_mod(dmq1, d, tmp, ctx) == 1 &&
	    BN_mod_inverse(iqmp, q, p, ctx) != NULL) {
		BN_copy(p_r, p);
		BN_copy(q_r, q);
		BN_copy(dmp1_r, dmp1);
		BN_copy(dmq1_r, dmq1);
		BN_copy(iqmp_r, iqmp);
		ret = TRUE;
	}
	BN_free(dmp1);
	BN_free(dmq1);
	BN_free(iqmp);
finally:
	BN_free(p);
	BN_free(q);
	BN_free(tmp);
	BN_free(t);
	BN_free(k);
	BN_free(a);
	BN_free(limit);
	BN_free(cand);
	BN_free(two);
	BN_free(n1);
	BN_free(mphi);
	BN_CTX_free(ctx);
	return ret;
}

/* Loads both public and private key */
static bool load_jwk_rsa_key(EVP_PKEY **key_r, bool want_private_key,
			     const struct json_tree_node *root,
			     const char *password ATTR_UNUSED,
			     struct dcrypt_private_key *dec_key ATTR_UNUSED,
			     const char **error_r)
{
	const char *n, *e, *d = NULL, *p = NULL, *q = NULL;
	const char *dp = NULL, *dq = NULL, *qi = NULL;
	const struct json_tree_node *node;

	/* n and e must be present */
	if ((node = json_tree_node_get_member(root, "n")) == NULL ||
	    !json_tree_node_try_get_str(node, &n)) {
		*error_r = "Missing n parameter";
		return FALSE;
	}

	if ((node = json_tree_node_get_member(root, "e")) == NULL ||
	    !json_tree_node_try_get_str(node, &e)) {
		*error_r = "Missing e parameter";
		return FALSE;
	}

	if (want_private_key) {
		if ((node = json_tree_node_get_member(root, "d")) == NULL ||
		    !json_tree_node_try_get_str(node, &d)) {
			*error_r = "Missing d parameter";
			return FALSE;
		}
		if ((node = json_tree_node_get_member(root, "p")) != NULL)
			(void)json_tree_node_try_get_str(node, &p);
		if ((node = json_tree_node_get_member(root, "q")) != NULL)
			(void)json_tree_node_try_get_str(node, &q);
		if ((p != NULL && q == NULL) || (p == NULL && q != NULL)) {
			*error_r = "p and q have to be both present";
			return FALSE;
		}

	        if ((node = json_tree_node_get_member(root, "dp")) != NULL)
			(void)json_tree_node_try_get_str(node, &dp);
	        if ((node = json_tree_node_get_member(root, "dq")) != NULL)
			(void)json_tree_node_try_get_str(node, &dq);
	        if ((node = json_tree_node_get_member(root, "qi")) != NULL)
			(void)json_tree_node_try_get_str(node, &qi);
		if ((dq != NULL || dp != NULL || qi != NULL) &&
		    (dp == NULL || dq == NULL || qi == NULL)) {
			*error_r = "dp, dq, and qi must be present together";
			return FALSE;
		}
	}

	/* convert into BIGNUMs */
	BIGNUM *pn, *pe, *pd;
	BIGNUM *pp = NULL, *pq = NULL, *pdp = NULL, *pdq = NULL, *pqi = NULL;
	buffer_t *bn = t_base64url_decode_str(n);
	buffer_t *be = t_base64url_decode_str(e);
	if (want_private_key) {
		pd = BN_secure_new();
		BN_set_flags(pd, BN_FLG_CONSTTIME);
		buffer_t *bd = t_base64url_decode_str(d);
		if (BN_bin2bn(bd->data, bd->used, pd) == NULL) {
			BN_free(pd);
			return dcrypt_openssl_error(error_r);
		}
		pp = BN_secure_new();
		BN_set_flags(pp, BN_FLG_CONSTTIME);
		pq = BN_secure_new();
		BN_set_flags(pq, BN_FLG_CONSTTIME);
		if (p != NULL) {
			buffer_t *bp = t_base64url_decode_str(p);
			buffer_t *bq = t_base64url_decode_str(q);

			if (BN_bin2bn(bp->data, bp->used, pp) == NULL ||
			    BN_bin2bn(bq->data, bq->used, pq) == NULL) {
				BN_free(pd);
				BN_free(pp);
				BN_free(pq);
				return dcrypt_openssl_error(error_r);
			}
		}
		pdp = BN_secure_new();
		pdq = BN_secure_new();
		pqi = BN_secure_new();
		if (dp != NULL) {
			buffer_t *bdp = t_base64url_decode_str(dp);
			buffer_t *bdq = t_base64url_decode_str(dq);
			buffer_t *bqi = t_base64url_decode_str(qi);

			if (BN_bin2bn(bdp->data, bdp->used, pdp) == NULL ||
			    BN_bin2bn(bdq->data, bdq->used, pdq) == NULL ||
			    BN_bin2bn(bqi->data, bqi->used, pqi) == NULL) {
				BN_free(pd);
				BN_free(pp);
				BN_free(pq);
				BN_free(pdp);
				BN_free(pdq);
				BN_free(pqi);
				return dcrypt_openssl_error(error_r);
			}
		}
	} else {
		pd = NULL;
	}

	pn = BN_new();
	BN_set_flags(pn, BN_FLG_CONSTTIME);
	pe = BN_new();
	BN_set_flags(pe, BN_FLG_CONSTTIME);

	if (BN_bin2bn(bn->data, bn->used, pn) == NULL ||
	    BN_bin2bn(be->data, be->used, pe) == NULL) {
		BN_free(pn);
		BN_free(pe);
		if (want_private_key) {
			BN_free(pd);
			BN_free(pp);
			BN_free(pq);
			BN_free(pdp);
			BN_free(pdq);
			BN_free(pqi);
		}
		return dcrypt_openssl_error(error_r);
	}

	if (want_private_key) {
		if (dp == NULL &&
		    !dcrypt_openssl_derive_rsa_param(pe, pn, pd, pp, pq, pdp,
						     pdq, pqi)) {
			BN_free(pn);
			BN_free(pe);
			BN_free(pd);
			BN_free(pp);
			BN_free(pq);
			BN_free(pdp);
			BN_free(pdq);
			BN_free(pqi);
			*error_r = "Cannot derive rsa primes";
			return FALSE;
		}
	}

	/* create pkey */
	OSSL_PARAM_BLD *build = OSSL_PARAM_BLD_new();

	OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_N, pn);
	OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_E, pe);

	if (want_private_key) {
		OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_D, pd);
		OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_FACTOR1, pp);
		OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_FACTOR2, pq);
		OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_EXPONENT1,
				       pdp);
		OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_EXPONENT2,
				       pdq);
		OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
				       pqi);
	}

	OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(build);

	/* then load the key */
	EVP_PKEY_CTX *ctx =
	    EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
	EVP_PKEY *pkey = EVP_PKEY_new();

	int ec;
	if ((ec = EVP_PKEY_fromdata_init(ctx)) != 1 ||
	    (ec = EVP_PKEY_fromdata(ctx, &pkey, want_private_key ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params)) != 1) {
		/* pass */
	}
	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(build);
	BN_free(pn);
	BN_free(pe);

	if (want_private_key) {
		BN_free(pp);
		BN_free(pq);
		BN_free(pdp);
		BN_free(pdq);
		BN_free(pqi);
		BN_free(pd);
	}

	if (ec != 1) {
		EVP_PKEY_free(pkey);
		return dcrypt_openssl_error(error_r);
	}

	*key_r = pkey;

	return TRUE;
}


static bool load_jwk_curve_key(EVP_PKEY **key_r, bool want_private_key,
			       const struct json_tree_node *root,
			       const char *password ATTR_UNUSED,
			       struct dcrypt_private_key *dec_key ATTR_UNUSED,
			       const char **error_r)
{
	i_assert(password == NULL && dec_key == NULL);
	const char *crv, *x, *y = NULL, *d = NULL;
	const struct json_tree_node *node;

	if ((node = json_tree_node_get_member(root, "crv")) == NULL ||
	    !json_tree_node_try_get_str(node, &crv)) {
		*error_r = "Missing crv parameter";
		return FALSE;
	}

	if ((node = json_tree_node_get_member(root, "x")) == NULL ||
	    !json_tree_node_try_get_str(node, &x)) {
		*error_r = "Missing x parameter";
		return FALSE;
	}

	if ((node = json_tree_node_get_member(root, "y")) != NULL)
		(void)json_tree_node_try_get_str(node, &y);

	if (want_private_key) {
		if ((node = json_tree_node_get_member(root, "d")) == NULL ||
		    !json_tree_node_try_get_str(node, &d)) {
			*error_r = "Missing d parameter";
			return FALSE;
		}
	}

	int nid = jwk_curve_to_nid(crv);
	if (nid == 0) {
		*error_r = t_strdup_printf("Unsupported curve: %s", crv);
		return FALSE;
	}

	if (IS_XD_CURVE(nid) || IS_ED_CURVE(nid)) {
		return load_jwk_ed_key(key_r, want_private_key, nid, x, d,
				       error_r);
	} else {
		return load_jwk_ec_key(key_r, want_private_key, nid, x, y, d,
				       error_r);
	}
}

static bool
dcrypt_openssl_load_private_key_jwk(struct dcrypt_private_key **key_r,
				    const char *data, const char *password,
				    struct dcrypt_private_key *dec_key,
				    const char **error_r)
{
	const char *kty;
	const char *error;
	const struct json_tree_node *root, *node;
	struct json_tree *key_tree;
	EVP_PKEY *pkey = NULL;
	bool ret;

	if (strlen(data) > DCRYPT_MAX_KEY_BUFFER_SIZE * 4) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	if (parse_jwk_key(data, &key_tree, &error) != 0) {
		*error_r = t_strdup_printf("Cannot load JWK private key: %s",
					   error);
		return FALSE;
	}

	root = json_tree_get_root(key_tree);

	/* check key type */
	if ((node = json_tree_node_get_member(root, "kty")) == NULL) {
		*error_r = "Cannot load JWK private key: no kty parameter";
		json_tree_unref(&key_tree);
		return FALSE;
	}

	if (!json_tree_node_try_get_str(node, &kty)) {
		error = "Missing key type";
		ret = FALSE;
	} else if (strcmp(kty, "EC") == 0 || strcmp(kty, "OKP") == 0) {
		ret = load_jwk_curve_key(&pkey, TRUE, root, password, dec_key,
					 &error);
	} else if (strcmp(kty, "RSA") == 0) {
		ret = load_jwk_rsa_key(&pkey, TRUE, root, password, dec_key, &error);
	} else {
		error = "Unsupported key type";
		ret = FALSE;
	}

	/* Ensure the key we loaded was good */
	if (ret) {
		EVP_PKEY_CTX *pctx =
			EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
		int ec = EVP_PKEY_pairwise_check(pctx);
		EVP_PKEY_CTX_free(pctx);
		if (ec != 1) {
			ret = dcrypt_openssl_error(&error);
			EVP_PKEY_free(pkey);
		}
	}

	i_assert(ret || error != NULL);

	if (!ret)
		*error_r = t_strdup_printf("Cannot load JWK private key: %s", error);
	else {
		*key_r = i_new(struct dcrypt_private_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
		/* check if kid is present */
		if ((node = json_tree_node_get_member(root, "kid")) != NULL) {
			const char *kid;

			if (json_tree_node_try_get_str(node, &kid))
				(*key_r)->key_id = i_strdup_empty(kid);
		}
		/* check if use is present */
		if ((node = json_tree_node_get_member(root, "use")) != NULL) {
			const char *use;

			if (json_tree_node_try_get_str(node, &use))
				(*key_r)->usage = jwk_use_to_key_usage(use);
		}
	}

	json_tree_unref(&key_tree);

	return ret;
}

static bool
dcrypt_openssl_load_public_key_jwk(struct dcrypt_public_key **key_r,
				   const char *data, const char **error_r)
{
	const char *kty;
	const char *error;
	const struct json_tree_node *root, *node;
	struct json_tree *key_tree;
	EVP_PKEY *pkey = NULL;
	bool ret;

	if (strlen(data) > DCRYPT_MAX_KEY_BUFFER_SIZE * 4) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	if (parse_jwk_key(data, &key_tree, &error) != 0) {
		*error_r = t_strdup_printf("Cannot load JWK public key: %s",
					   error);
		return FALSE;
	}

	root = json_tree_get_root(key_tree);

	/* check key type */
	if ((node = json_tree_node_get_member(root, "kty")) == NULL) {
		*error_r = "Cannot load JWK public key: no kty parameter";
		json_tree_unref(&key_tree);
		return FALSE;
	}

	if (!json_tree_node_try_get_str(node, &kty)) {
		error = "Missing key type";
		ret = FALSE;
	} else if (strcmp(kty, "EC") == 0 || strcmp(kty, "OKP") == 0) {
		ret = load_jwk_curve_key(&pkey, FALSE, root, NULL, NULL,
					 &error);
	} else if (strcmp(kty, "RSA") == 0) {
		ret = load_jwk_rsa_key(&pkey, FALSE, root, NULL, NULL, &error);
	} else {
		error = "Unsupported key type";
		ret = FALSE;
	}

	/* Ensure the key we loaded was good */
	if (ret) {
		EVP_PKEY_CTX *pctx =
			EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
		int ec = EVP_PKEY_public_check_quick(pctx);
		EVP_PKEY_CTX_free(pctx);
		if (ec != 1) {
			ret = dcrypt_openssl_error(&error);
			EVP_PKEY_free(pkey);
		}
	}

	i_assert(ret || error != NULL);

	if (!ret)
		*error_r = t_strdup_printf("Cannot load JWK public key: %s", error);
	else {
		*key_r = i_new(struct dcrypt_public_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
		/* check if kid is present */
		if ((node = json_tree_node_get_member(root, "kid")) != NULL) {
			const char *kid;

			if (json_tree_node_try_get_str(node, &kid))
				(*key_r)->key_id = i_strdup_empty(kid);
		}
		/* check if use is present */
		if ((node = json_tree_node_get_member(root, "use")) != NULL) {
			const char *use;

			if (json_tree_node_try_get_str(node, &use))
				(*key_r)->usage = jwk_use_to_key_usage(use);
		}
	}

	json_tree_unref(&key_tree);

	return ret;
}


static int bn2base64url(const BIGNUM *bn, string_t *dest)
{
	int len = BN_num_bytes(bn);
	unsigned char data[len];
	if (BN_bn2bin(bn, data) != len)
		return -1;
	base64url_encode(BASE64_ENCODE_FLAG_NO_PADDING, SIZE_MAX, data, len, dest);
	return 0;
}

static bool store_jwk_rsa_key(EVP_PKEY *pkey, bool is_private_key,
			      enum dcrypt_key_usage usage, const char *key_id,
			      const char *cipher ATTR_UNUSED,
			      const char *password ATTR_UNUSED,
			      struct dcrypt_public_key *enc_key ATTR_UNUSED,
			      string_t *dest, const char **error_r)
{
	i_assert(cipher == NULL && password == NULL && enc_key == NULL);

	const char *use = key_usage_to_jwk_use(usage);
	string_t *temp = t_str_new(256);
	string_t *b64url_temp = t_str_new(256);
	struct json_ostream *joutput = json_ostream_create_str(temp, 0);

	json_ostream_ndescend_object(joutput, NULL);
	json_ostream_nwrite_string(joutput, "kty", "RSA");
	BIGNUM *bn = BN_secure_new();
	EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bn);
	bn2base64url(bn, b64url_temp);
	json_ostream_nwrite_string_buffer(joutput, "n", b64url_temp);
	str_truncate(b64url_temp, 0);
	EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &bn);
	bn2base64url(bn, b64url_temp);
	json_ostream_nwrite_string_buffer(joutput, "e", b64url_temp);
	str_truncate(b64url_temp, 0);
	if (usage != DCRYPT_KEY_USAGE_NONE)
		json_ostream_nwrite_string(joutput, "use", use);
	if (key_id != NULL)
		json_ostream_nwrite_string(joutput, "kid", key_id);
	if (is_private_key) {
		if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_D, &bn) !=
		    1) {
			json_ostream_nfinish_destroy(&joutput);
			BN_free(bn);
			return dcrypt_openssl_error(error_r);
		}
		bn2base64url(bn, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "d", b64url_temp);
		str_truncate(b64url_temp, 0);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, &bn);
		bn2base64url(bn, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "p", b64url_temp);
		str_truncate(b64url_temp, 0);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, &bn);
		bn2base64url(bn, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "q", b64url_temp);
		str_truncate(b64url_temp, 0);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1, &bn);
		bn2base64url(bn, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "dp", b64url_temp);
		str_truncate(b64url_temp, 0);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2, &bn);
		bn2base64url(bn, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "dq", b64url_temp);
		str_truncate(b64url_temp, 0);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &bn);
		bn2base64url(bn, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "qi", b64url_temp);
		str_truncate(b64url_temp, 0);

	}

	json_ostream_nascend_object(joutput);
	json_ostream_nfinish_destroy(&joutput);
	str_append_str(dest, temp);
	BN_free(bn);
	return TRUE;
}

static bool store_jwk_ed_key(EVP_PKEY *pkey, bool is_private_key,
			     enum dcrypt_key_usage usage ATTR_UNUSED,
			     const char *key_id, const char *cipher ATTR_UNUSED,
			     const char *password ATTR_UNUSED,
			     struct dcrypt_public_key *enc_key ATTR_UNUSED,
			     string_t *dest, const char **error_r)
{
	i_assert(cipher == NULL && password == NULL && enc_key == NULL);
	size_t len;
	unsigned char *buf;
	buffer_t *bx;
	buffer_t *bd = NULL;
	int nid = dcrypt_EVP_PKEY_get_nid(pkey);
	const char *curve = nid_to_jwk_curve(nid);

	EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0,
					&len);
	bx = t_buffer_create(len);
	buf = buffer_append_space_unsafe(bx, len);
	EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, buf, len,
					&len);
	i_assert(bx->used == len);

	if (is_private_key) {
		EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
						NULL, 0, &len);
		bd = t_buffer_create(len);
		buf = buffer_append_space_unsafe(bd, len);
		EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
						buf, len, &len);
		i_assert(bd->used == len);
	}

	/* store */
	string_t *temp = t_str_new(256);
	string_t *b64url_temp = t_str_new(256);
	struct json_ostream *joutput = json_ostream_create_str(temp, 0);

	json_ostream_ndescend_object(joutput, NULL);
	json_ostream_nwrite_string(joutput, "kty", "OKP");
	json_ostream_nwrite_string(joutput, "crv", curve);
	base64url_encode(BASE64_ENCODE_FLAG_NO_PADDING, SIZE_MAX, bx->data,
			 bx->used, b64url_temp);
	json_ostream_nwrite_string_buffer(joutput, "x", b64url_temp);

	if (IS_XD_CURVE(nid))
		json_ostream_nwrite_string(joutput, "use", "enc");
	else if (IS_ED_CURVE(nid))
		json_ostream_nwrite_string(joutput, "use", "sig");
	else
		i_unreached();
	if (key_id != NULL)
		json_ostream_nwrite_string(joutput, "kid", key_id);

	if (is_private_key) {
		if (bd == NULL) {
			*error_r = "No private key available";
			json_ostream_destroy(&joutput);
			return FALSE;
		}
		str_truncate(b64url_temp, 0);
		base64url_encode(BASE64_ENCODE_FLAG_NO_PADDING, SIZE_MAX,
				 bd->data, bd->used, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "d", b64url_temp);
	}
	json_ostream_nascend_object(joutput);
	json_ostream_nfinish_destroy(&joutput);
	str_append_str(dest, temp);

	return TRUE;
}

/* FIXME: Add encryption support */
/* FIXME: Add support for 'algo' field */
static bool store_jwk_ec_key(EVP_PKEY *pkey, bool is_private_key,
			     enum dcrypt_key_usage usage,
			     const char *key_id,
			     const char *cipher ATTR_UNUSED,
			     const char *password ATTR_UNUSED,
			     struct dcrypt_public_key *enc_key ATTR_UNUSED,
			     string_t *dest, const char **error_r)
{
	i_assert(cipher == NULL && password == NULL && enc_key == NULL);

	BIGNUM *x = NULL, *y = NULL;
	if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1 ||
	    EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1)
		i_unreached();

	int nid = dcrypt_EVP_PKEY_get_nid(pkey);
	const char *curve = nid_to_jwk_curve(nid);
	const char *use = key_usage_to_jwk_use(usage);
	string_t *temp = t_str_new(256);
	string_t *b64url_temp = t_str_new(256);
	struct json_ostream *joutput = json_ostream_create_str(temp, 0);

	json_ostream_ndescend_object(joutput, NULL);
	json_ostream_nwrite_string(joutput, "kty", "EC");
	json_ostream_nwrite_string(joutput, "crv", curve);
	bn2base64url(x, b64url_temp);
	json_ostream_nwrite_string_buffer(joutput, "x", b64url_temp);
	str_truncate(b64url_temp, 0);
	bn2base64url(y, b64url_temp);
	json_ostream_nwrite_string_buffer(joutput, "y", b64url_temp);

	if (usage != DCRYPT_KEY_USAGE_NONE)
		json_ostream_nwrite_string(joutput, "use", use);
	if (key_id != NULL)
		json_ostream_nwrite_string(joutput, "kid", key_id);
	BN_free(x);
	BN_free(y);

	if (is_private_key) {
		BIGNUM *d = NULL;
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d);
		if (d == NULL) {
			*error_r = "No private key available";
			json_ostream_nfinish_destroy(&joutput);
			return FALSE;
		}
		str_truncate(b64url_temp, 0);
		bn2base64url(d, b64url_temp);
		json_ostream_nwrite_string_buffer(joutput, "d", b64url_temp);
		BN_free(d);
	}
	json_ostream_nascend_object(joutput);
	json_ostream_nfinish_destroy(&joutput);
	str_append_str(dest, temp);
	return TRUE;
}

static bool store_jwk_key(EVP_PKEY *pkey, bool is_private_key,
			  enum dcrypt_key_usage usage,
			  const char *key_id,
			  const char *cipher,
			  const char *password,
			  struct dcrypt_public_key *enc_key,
			  string_t *dest, const char **error_r)
{
	if (cipher != NULL || password != NULL || enc_key != NULL) {
		*error_r = "Encryption not supported";
		return FALSE;
	}
	int nid = EVP_PKEY_base_id(pkey);
	if (nid == EVP_PKEY_RSA) {
		return store_jwk_rsa_key(pkey, is_private_key, usage, key_id,
					 cipher, password, enc_key, dest,
					 error_r);
	} else if (nid == EVP_PKEY_EC) {
		return store_jwk_ec_key(pkey, is_private_key, usage, key_id,
					cipher, password, enc_key, dest, error_r);
	} else if (IS_XD_CURVE(nid) || IS_ED_CURVE(nid)) {
		return store_jwk_ed_key(pkey, is_private_key, usage, key_id,
					cipher, password, enc_key, dest,
					error_r);
	}
	*error_r = "Unsupported key type";
	return FALSE;
}

static bool
dcrypt_openssl_load_private_key_dovecot(struct dcrypt_private_key **key_r,
					const char *data, const char *password,
					struct dcrypt_private_key *key,
					enum dcrypt_key_version version,
					const char **error_r)
{
	const char **input = t_strsplit(data, ":\t");
	size_t len = str_array_length(input);

	switch (version) {
	case DCRYPT_KEY_VERSION_1:
		return dcrypt_openssl_load_private_key_dovecot_v1(
			key_r, len, input, password, key, error_r);
	case DCRYPT_KEY_VERSION_2:
		return dcrypt_openssl_load_private_key_dovecot_v2(
			key_r, len, input, password, key, error_r);
	case DCRYPT_KEY_VERSION_NA:
		i_unreached();
	}
	return FALSE;
}

static bool
dcrypt_openssl_load_public_key_dovecot_v1(struct dcrypt_public_key **key_r,
					  int len, const char **input,
					  const char **error_r)
{
	int nid;
	if (str_to_int(input[1], &nid) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	if (strlen(input[2]) > DCRYPT_MAX_KEY_BUFFER_SIZE * 2) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
	BN_CTX *bnctx = BN_CTX_new();
	if (bnctx == NULL)
		dcrypt_openssl_error(error_r);
	EC_POINT *point = EC_POINT_new(g);
	if (point == NULL)
		 dcrypt_openssl_error(error_r);

	if (EC_POINT_hex2point(g, input[2], point, bnctx) == NULL) {
		BN_CTX_free(bnctx);
		EC_POINT_free(point);
		EC_GROUP_free(g);
		dcrypt_openssl_error(error_r);
		return FALSE;
	}
	BN_CTX_free(bnctx);

	EVP_PKEY *pkey = NULL;
	if (!dcrypt_evp_pkey_from_point(nid, point, &pkey, error_r)) {
		EC_POINT_free(point);
		EC_GROUP_free(g);
		return FALSE;
	}
	EC_POINT_free(point);
	EC_GROUP_free(g);
	i_assert(pkey != NULL);
	/* make sure digest matches */
	buffer_t *digest = t_buffer_create(32);
	struct dcrypt_public_key tmp;
	i_zero(&tmp);
	tmp.key = pkey;
	if (!dcrypt_openssl_public_key_id_old(&tmp, digest, error_r)) {
		EVP_PKEY_free(pkey);
		return FALSE;
	}

	if (strcmp(binary_to_hex(digest->data, digest->used),
		   input[len-1]) != 0) {
		*error_r = "Key id mismatch after load";
		EVP_PKEY_free(pkey);
		return FALSE;
	}
	*key_r = i_new(struct dcrypt_public_key, 1);
	(*key_r)->key = pkey;
	(*key_r)->ref++;
	return TRUE;
}

static bool
dcrypt_openssl_load_public_key_dovecot_v2(struct dcrypt_public_key **key_r,
					  int len, const char **input,
					  const char **error_r)
{
	size_t keylen = strlen(input[1])/2;
	if (keylen > DCRYPT_MAX_KEY_BUFFER_SIZE) {
		*error_r = "Corrupted key size";
		return FALSE;
	}
	buffer_t *keybuf = buffer_create_dynamic(pool_datastack_create(), keylen);
	if (hex_to_binary(input[1], keybuf) != 0) {
		*error_r = "Corrupted data";
		return FALSE;
	}
	const unsigned char *ptr = keybuf->data;

	EVP_PKEY *pkey = NULL;
	if (d2i_PUBKEY(&pkey, &ptr, keybuf->used) == NULL) {
		EVP_PKEY_free(pkey);
		dcrypt_openssl_error(error_r);
		return FALSE;
	}

	/* make sure digest matches */
	buffer_t *digest = t_buffer_create(32);
	struct dcrypt_public_key tmpkey = {
		.key = pkey
	};
	if (!dcrypt_openssl_public_key_id(&tmpkey, "sha256", digest, error_r)) {
		EVP_PKEY_free(pkey);
		return FALSE;
	}
	if (strcmp(binary_to_hex(digest->data, digest->used), input[len-1]) != 0) {
		*error_r = "Key id mismatch after load";
		EVP_PKEY_free(pkey);
		return FALSE;
	}

	*key_r = i_new(struct dcrypt_public_key, 1);
	(*key_r)->key = pkey;
	(*key_r)->ref++;
	return TRUE;
}

static bool
dcrypt_openssl_load_public_key_dovecot(struct dcrypt_public_key **key_r,
				       const char *data,
				       enum dcrypt_key_version version,
				       const char **error_r)
{
	const char **input = t_strsplit(data, ":\t");
	size_t len = str_array_length(input);

	switch (version) {
	case DCRYPT_KEY_VERSION_1:
		return dcrypt_openssl_load_public_key_dovecot_v1(
			key_r, len, input, error_r);
	case DCRYPT_KEY_VERSION_2:
		return dcrypt_openssl_load_public_key_dovecot_v2(
			key_r, len, input, error_r);
	case DCRYPT_KEY_VERSION_NA:
		i_unreached();
	}
	return FALSE;
}

static bool
dcrypt_openssl_encrypt_private_key_dovecot(buffer_t *key, int enctype,
					   const char *cipher,
					   const char *password,
					   struct dcrypt_public_key *enc_key,
					   buffer_t *destination,
					   const char **error_r)
{
	bool res;
	unsigned char *ptr;

	unsigned char salt[DCRYPT_DOVECOT_SALT_LEN];
	buffer_t *peer_key = t_buffer_create(128);
	buffer_t *secret = t_buffer_create(128);
	cipher = t_str_lcase(cipher);

	str_append(destination, cipher);
	str_append_c(destination, ':');
	random_fill(salt, sizeof(salt));
	binary_to_hex_append(destination, salt, sizeof(salt));
	buffer_t saltbuf;
	buffer_create_from_const_data(&saltbuf, salt, sizeof(salt));

	/* so we don't have to make new version if we ever upgrade these */
	str_append(destination, t_strdup_printf(":%s:%d:",
		DCRYPT_DOVECOT_KEY_ENCRYPT_HASH,
		DCRYPT_DOVECOT_KEY_ENCRYPT_ROUNDS));

	if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PK) {
		int nid = EVP_PKEY_base_id(enc_key->key);
		if (nid == EVP_PKEY_RSA) {
			size_t used = buffer_get_used_size(secret);
			/* peer key, in this case, is encrypted secret,
			   which is 16 bytes of data */
			ptr = buffer_append_space_unsafe(secret, 16);
			random_fill(ptr, 16);
			buffer_set_used_size(secret, used+16);
			if (!dcrypt_rsa_encrypt(enc_key, secret->data,
						secret->used, peer_key,
						DCRYPT_PADDING_RSA_PKCS1_OAEP,
						error_r)) {
				return FALSE;
			}
		} else if (nid == EVP_PKEY_EC || IS_XD_CURVE(nid)) {
			/* generate secret by ECDHE */
			if (!dcrypt_openssl_derive_secret_peer(
				enc_key, peer_key, secret, error_r)) {
				return FALSE;
			}
		} else if (dcrypt_key_type_public(enc_key) == DCRYPT_KEY_KEM) {
			if (!dcrypt_openssl_kem_derive_secret_peer(
				enc_key, peer_key, secret, error_r))
				return FALSE;
		} else {
			*error_r = "Unsupported key type";
			return FALSE;
		}
		/* add encryption key id, reuse peer_key buffer */
	} else if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PASSWORD) {
		str_append(secret, password);
	}

	/* encrypt key using secret and salt */
	buffer_t *tmp = t_buffer_create(128);
	res = dcrypt_openssl_cipher_key_dovecot_v2(cipher,
		DCRYPT_MODE_ENCRYPT, key, secret, &saltbuf,
		DCRYPT_DOVECOT_KEY_ENCRYPT_HASH,
		DCRYPT_DOVECOT_KEY_ENCRYPT_ROUNDS, tmp, error_r);
	buffer_clear_safe(secret);
	binary_to_hex_append(destination, tmp->data, tmp->used);

	/* some additional fields or private key version */
	if (enctype == DCRYPT_DOVECOT_KEY_ENCRYPT_PK) {
		str_append_c(destination, ':');

		/* for RSA, this is the actual encrypted secret */
		binary_to_hex_append(destination,
				     peer_key->data, peer_key->used);
		str_append_c(destination, ':');

		buffer_clear_safe(peer_key);
		if (!dcrypt_openssl_public_key_id(enc_key, "sha256",
						  peer_key, error_r))
			return FALSE;
		binary_to_hex_append(destination,
				     peer_key->data, peer_key->used);
	}
	return res;
}

static bool
dcrypt_openssl_store_private_key_dovecot(struct dcrypt_private_key *key,
					 const char *cipher,
					 buffer_t *destination,
					 const char *password,
					 struct dcrypt_public_key *enc_key,
					 const char **error_r)
{
	size_t dest_used = buffer_get_used_size(destination);
	const char *cipher2 = NULL;
	EVP_PKEY *pkey = key->key;
	char objtxt[OID_TEXT_MAX_LEN];
	int enctype = DCRYPT_KEY_ENCRYPTION_TYPE_NONE;
	const char *kem_oid =
		dcrypt_kem_name2oid(EVP_PKEY_get0_type_name(pkey));

	if (kem_oid != NULL) {
		/* The ML-KEM OIDs aren't necessarily in the libcrypto's
		   object table, so they are mapped by dcrypt itself. */
		if (i_strocpy(objtxt, kem_oid, sizeof(objtxt)) < 0) {
			*error_r = "Object identifier too long";
			return FALSE;
		}
	} else {
		ASN1_OBJECT *obj;

		if (EVP_PKEY_base_id(pkey) == EVP_PKEY_EC) {
			obj = OBJ_nid2obj(dcrypt_EVP_PKEY_get_nid(pkey));
		} else {
			const char *type = EVP_PKEY_get0_type_name(pkey);
			obj = OBJ_txt2obj(type, 0);
		}
		if (obj == NULL)
			return dcrypt_openssl_error(error_r);

		int len = OBJ_obj2txt(objtxt, sizeof(objtxt), obj, 1);
		if (len < 1)
			return dcrypt_openssl_error(error_r);
		if (len >= (int)sizeof(objtxt)) {
			*error_r = "Object identifier too long";
			return FALSE;
		}
	}

	buffer_t *buf = t_buffer_create(256);

	/* convert key to private key value */
	if (EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA) {
		unsigned char *ptr = NULL;
		int len = i2d_PrivateKey(pkey, &ptr);
		if (len < 1)
			return dcrypt_openssl_error(error_r);
		buffer_append(buf, ptr, len);
		OPENSSL_clear_free(ptr, len);
	} else if (EVP_PKEY_base_id(pkey) == EVP_PKEY_EC) {
		unsigned char *ptr;
		BIGNUM *pk = NULL;
		if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &pk) < 1) {
			*error_r = "Private key not available";
			return FALSE;
		}
		/* serialize to MPI which is portable */
		int len = BN_bn2mpi(pk, NULL);
		ptr = buffer_append_space_unsafe(buf, len);
		BN_bn2mpi(pk, ptr);
		BN_free(pk);
	} else {
		/* should work for most key types */
		size_t len;
		EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, &len);
		unsigned char *ptr = buffer_append_space_unsafe(buf, len);
		EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
						ptr, len, &len);
		if (len == SIZE_MAX)
			return dcrypt_openssl_error(error_r);
		buffer_set_used_size(buf, len);
	}

	/* see if we want ECDH based or password based encryption */
	if (cipher != NULL && str_begins_icase(cipher, "ecdh-", &cipher2)) {
		i_assert(enc_key != NULL);
		i_assert(password == NULL);
		enctype = DCRYPT_DOVECOT_KEY_ENCRYPT_PK;
	} else if (cipher != NULL) {
		i_assert(enc_key == NULL);
		i_assert(password != NULL);
		enctype = DCRYPT_DOVECOT_KEY_ENCRYPT_PASSWORD;
		cipher2 = cipher;
	} else if (enctype == DCRYPT_KEY_ENCRYPTION_TYPE_NONE) {
		i_assert(enc_key == NULL && password == NULL);
	}

	/* put in OID and encryption type */
	str_append(destination, t_strdup_printf("2:%s:%d:",
		objtxt, enctype));

	/* perform encryption if desired */
	if (enctype != DCRYPT_KEY_ENCRYPTION_TYPE_NONE) {
		if (!dcrypt_openssl_encrypt_private_key_dovecot(buf,
			enctype, cipher2, password, enc_key, destination,
			error_r)) {
			buffer_set_used_size(destination, dest_used);
			return FALSE;
		}
	} else {
		binary_to_hex_append(destination, buf->data, buf->used);
	}

	/* append public key id */
	str_append_c(destination, ':');
	buffer_clear_safe(buf);
	bool res = dcrypt_openssl_private_key_id(key, "sha256", buf, error_r);
	binary_to_hex_append(destination, buf->data, buf->used);

	if (!res) {
		/* well, that didn't end well */
		buffer_set_used_size(destination, dest_used);
		return FALSE;
	}
	return TRUE;
}

static bool
dcrypt_openssl_store_public_key_dovecot(struct dcrypt_public_key *key,
					buffer_t *destination,
					const char **error_r)
{
	EVP_PKEY *pubkey = key->key;
	unsigned char *tmp = NULL;
	size_t dest_used = buffer_get_used_size(destination);

	int rv = i2d_PUBKEY(pubkey, &tmp);

	if (tmp == NULL)
		return dcrypt_openssl_error(error_r);

	/* then store it */
	str_append_c(destination, '2');
	str_append_c(destination, ':');
	binary_to_hex_append(destination, tmp, rv);
	OPENSSL_free(tmp);

	/* append public key ID */
	str_append_c(destination, ':');

	buffer_t *buf = t_buffer_create(32);
	bool res = dcrypt_openssl_public_key_id(key, "sha256", buf, error_r);

	if (!res) {
		buffer_set_used_size(destination, dest_used);
		return FALSE;
	}

	str_append(destination, binary_to_hex(buf->data, buf->used));
	return TRUE;
}

static bool
dcrypt_openssl_load_private_key(struct dcrypt_private_key **key_r,
				const char *data, const char *password,
				struct dcrypt_private_key *dec_key,
				const char **error_r)
{
	i_assert(key_r != NULL);

	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	if (!dcrypt_openssl_key_string_get_info(data, &format, &version,
				&kind, NULL, NULL, NULL, error_r))
		return FALSE;
	if (kind != DCRYPT_KEY_KIND_PRIVATE) {
		*error_r = "key is not private";
		return FALSE;
	}

	if (format == DCRYPT_FORMAT_JWK) {
		bool ret;
		T_BEGIN {
			ret = dcrypt_openssl_load_private_key_jwk(key_r, data, password,
								  dec_key, error_r);
		} T_END_PASS_STR_IF(!ret, error_r);
		return ret;
	}

	if (format == DCRYPT_FORMAT_DOVECOT) {
		bool ret;
		T_BEGIN {
			ret = dcrypt_openssl_load_private_key_dovecot(key_r, data,
					password, dec_key, version, error_r);
		} T_END_PASS_STR_IF(!ret, error_r);
		return ret;
	}

	if (strlen(data) > DCRYPT_MAX_KEY_BUFFER_SIZE * 4) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	EVP_PKEY *key = NULL, *key2;
	BIO *key_in = BIO_new_mem_buf((void*)data, strlen(data));
	key = EVP_PKEY_new();
	key2 = PEM_read_bio_PrivateKey(key_in, &key, NULL, (void*)password);
	BIO_vfree(key_in);

	if (key2 == NULL) {
		EVP_PKEY_free(key);
		return dcrypt_openssl_error(error_r);
	}

	*key_r = i_new(struct dcrypt_private_key, 1);
	(*key_r)->key = key;
	(*key_r)->ref++;

	return TRUE;
}

static bool
dcrypt_openssl_load_public_key(struct dcrypt_public_key **key_r,
			       const char *data, const char **error_r)
{
	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	i_assert(key_r != NULL);

	if (!dcrypt_openssl_key_string_get_info(data, &format, &version,
						&kind, NULL, NULL, NULL,
						error_r))
		return FALSE;
	/* JWK private keys can be loaded as public */
	if (kind != DCRYPT_KEY_KIND_PUBLIC && format != DCRYPT_FORMAT_JWK) {
		*error_r = "key is not public";
		return FALSE;
	}

	if (format == DCRYPT_FORMAT_JWK) {
		bool ret;
		T_BEGIN {
			ret = dcrypt_openssl_load_public_key_jwk(key_r, data, error_r);
		} T_END_PASS_STR_IF(!ret, error_r);
		return ret;
	}
	if (format == DCRYPT_FORMAT_DOVECOT) {
		bool ret;
		T_BEGIN {
			ret = dcrypt_openssl_load_public_key_dovecot(key_r, data,
								     version, error_r);
		} T_END_PASS_STR_IF(!ret, error_r);
		return ret;
	}

	if (strlen(data) > DCRYPT_MAX_KEY_BUFFER_SIZE * 4) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	EVP_PKEY *key = NULL;
	BIO *key_in = BIO_new_mem_buf((void*)data, strlen(data));
	if (key_in == NULL)
		return dcrypt_openssl_error(error_r);

	key = PEM_read_bio_PUBKEY(key_in, &key, NULL, NULL);
	if (BIO_reset(key_in) <= 0)
		i_unreached();

	BIO_vfree(key_in);

	if (key == NULL)
		return dcrypt_openssl_error(error_r);

	*key_r = i_new(struct dcrypt_public_key, 1);
	(*key_r)->key = key;
	(*key_r)->ref++;

	return TRUE;
}

static bool
dcrypt_openssl_store_private_key(struct dcrypt_private_key *key,
				 enum dcrypt_key_format format,
				 const char *cipher, buffer_t *destination,
				 const char *password,
				 struct dcrypt_public_key *enc_key,
				 const char **error_r)
{
	i_assert(key != NULL && key->key != NULL);

	int ec;
	if (format == DCRYPT_FORMAT_DOVECOT) {
		return dcrypt_openssl_store_private_key_dovecot(key, cipher, destination,
								password, enc_key, error_r);
	}
	EVP_PKEY *pkey = key->key;

	if (format == DCRYPT_FORMAT_JWK) {
		return store_jwk_key(pkey, TRUE, key->usage, key->key_id,
				     cipher, password, enc_key,
				     destination, error_r);
	}


	BIO *key_out = BIO_new(BIO_s_mem());
	if (key_out == NULL)
		return dcrypt_openssl_error(error_r);

	const EVP_CIPHER *algo = NULL;
	if (cipher != NULL) {
		algo = EVP_get_cipherbyname(cipher);
		if (algo == NULL) {
			*error_r = t_strdup_printf("Invalid cipher %s", cipher);
			return FALSE;
		}
	}

	ec = PEM_write_bio_PrivateKey(key_out, pkey, algo,
				      NULL, 0, NULL, (void*)password);

	if (BIO_flush(key_out) <= 0)
		ec = -1;

	if (ec != 1) {
		BIO_vfree(key_out);
		return dcrypt_openssl_error(error_r);
	}

	long bs;
	char *buf;
	bs = BIO_get_mem_data(key_out, &buf);
	buffer_append(destination, buf, bs);
	BIO_vfree(key_out);

	return TRUE;
}

static bool
dcrypt_openssl_store_public_key(struct dcrypt_public_key *key,
				enum dcrypt_key_format format,
				buffer_t *destination, const char **error_r)
{
	int ec;

	i_assert(key != NULL && key->key != NULL);

	if (format == DCRYPT_FORMAT_DOVECOT) {
		return dcrypt_openssl_store_public_key_dovecot(key, destination,
							       error_r);
	}

	EVP_PKEY *pkey = key->key;

	if (format == DCRYPT_FORMAT_JWK) {
		bool ret;
		ret = store_jwk_key(pkey, FALSE, key->usage, key->key_id,
				    NULL, NULL, NULL,
				    destination, error_r);
		return ret;
	}

	BIO *key_out = BIO_new(BIO_s_mem());
	if (key_out == NULL)
		return dcrypt_openssl_error(error_r);

	ec = PEM_write_bio_PUBKEY(key_out, pkey);

	if (ec != 1) {
		BIO_vfree(key_out);
		return dcrypt_openssl_error(error_r);
	}

	long bs;
	char *buf;
	bs = BIO_get_mem_data(key_out, &buf);
	buffer_append(destination, buf, bs);
	BIO_vfree(key_out);

	return TRUE;
}

static void
dcrypt_openssl_new_private_to_public_key(struct dcrypt_private_key *priv_key,
					 struct dcrypt_public_key **pub_key_r)
{
	EVP_PKEY *pkey = priv_key->key;
	EVP_PKEY *pk;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);

	pk = EVP_PKEY_new();
	if (pk == NULL)
		i_fatal_status(FATAL_OUTOFMEM, "%s(): OpenSSL malloc() failed", __func__);

	if (EVP_PKEY_todata(pkey, EVP_PKEY_PUBLIC_KEY, &params) < 1 ||
	    EVP_PKEY_fromdata_init(ctx) < 1 ||
	    EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_PUBLIC_KEY, params) < 1) {
		const char *error;
		(void)dcrypt_openssl_error(&error);
		i_fatal("%s(): OpenSSL error: %s", __func__, error);
	}
	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(params);

	*pub_key_r = i_new(struct dcrypt_public_key, 1);
	(*pub_key_r)->key = pk;
	(*pub_key_r)->ref++;
}

static void
dcrypt_openssl_private_to_public_key(struct dcrypt_private_key *priv_key,
				     struct dcrypt_public_key **pub_key_r)
{
	i_assert(priv_key != NULL && pub_key_r != NULL);

	EVP_PKEY *pkey = priv_key->key;
	EVP_PKEY *pk;

	if (dcrypt_key_type_private(priv_key) != DCRYPT_KEY_EC) {
		dcrypt_openssl_new_private_to_public_key(priv_key, pub_key_r);
		return;
	}

	pk = EVP_PKEY_new();
	if (pk == NULL)
		i_fatal_status(FATAL_OUTOFMEM, "%s(): OpenSSL malloc() failed", __func__);

	OSSL_PARAM *params = NULL;
	if (EVP_PKEY_todata(pkey, EVP_PKEY_PUBLIC_KEY, &params) == 0) {
		const char *error;
		(void)dcrypt_openssl_error(&error);
		i_fatal("%s(): OpenSSL error: %s", __func__, error);
	}

	/* keep the key format compressed */
	OSSL_PARAM *param = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT);
	if (param != NULL)
		OSSL_PARAM_set_utf8_string(param, "compressed");
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (EVP_PKEY_fromdata_init(ctx) < 1 ||
	    EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_PUBLIC_KEY, params) < 1) {
		const char *error;
		(void)dcrypt_openssl_error(&error);
		i_fatal("%s(): OpenSSL error: %s", __func__, error);
	}
	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(params);

	*pub_key_r = i_new(struct dcrypt_public_key, 1);
	(*pub_key_r)->key = pk;
	(*pub_key_r)->ref++;
}

static bool
dcrypt_openssl_key_string_get_info(
	const char *key_data, enum dcrypt_key_format *format_r,
	enum dcrypt_key_version *version_r, enum dcrypt_key_kind *kind_r,
	enum dcrypt_key_encryption_type *encryption_type_r,
	const char **encryption_key_hash_r, const char **key_hash_r,
	const char **error_r)
{
	enum dcrypt_key_format format = DCRYPT_FORMAT_PEM;
	enum dcrypt_key_version version = DCRYPT_KEY_VERSION_NA;
	enum dcrypt_key_encryption_type encryption_type =
		DCRYPT_KEY_ENCRYPTION_TYPE_NONE;
	enum dcrypt_key_kind kind = DCRYPT_KEY_KIND_PUBLIC;
	char *encryption_key_hash = NULL;
	char *key_hash = NULL;

	i_assert(key_data != NULL);

	/* is it PEM key */
	if (str_begins(key_data, "-----BEGIN ", &key_data)) {
		format = DCRYPT_FORMAT_PEM;
		version = DCRYPT_KEY_VERSION_NA;
		if (str_begins_with(key_data, "RSA ")) {
			*error_r = "RSA private key format not supported, convert it to PKEY format with openssl pkey";
			return FALSE;
		}
		if (str_begins(key_data, "ENCRYPTED ", &key_data))
			encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_PASSWORD;
		if (str_begins_with(key_data, "PRIVATE KEY-----"))
			kind = DCRYPT_KEY_KIND_PRIVATE;
		else if (str_begins_with(key_data, "PUBLIC KEY-----"))
			kind = DCRYPT_KEY_KIND_PUBLIC;
		else {
			*error_r = "Unknown/invalid PEM key type";
			return FALSE;
		}
	} else if (*key_data == '{') {
		/* possibly a JWK key */
		format = DCRYPT_FORMAT_JWK;
		version = DCRYPT_KEY_VERSION_NA;
		struct json_tree *tree;
		const struct json_tree_node *root, *node;
		const char *value, *error;
		if (parse_jwk_key(key_data, &tree, &error) != 0) {
			*error_r = "Unknown/invalid key data";
			return FALSE;
		}

		/* determine key type */
		root = json_tree_get_root(tree);
		if ((node = json_tree_node_get_member(root, "kty")) == NULL ||
		    !json_tree_node_try_get_str(node, &value)) {
			json_tree_unref(&tree);
			*error_r = "Invalid JWK key: Missing kty parameter";
			return FALSE;
		} else if (strcmp(value, "RSA") == 0) {
			if (json_tree_node_get_member(root, "d") != NULL)
				kind = DCRYPT_KEY_KIND_PRIVATE;
			else
				kind = DCRYPT_KEY_KIND_PUBLIC;
		} else if (strcmp(value, "EC") == 0 || strcmp(value, "OKP") == 0) {
			if (json_tree_node_get_member(root, "d") != NULL)
				kind = DCRYPT_KEY_KIND_PRIVATE;
			else
				kind = DCRYPT_KEY_KIND_PUBLIC;
		} else if (strcmp(value, "OKP") == 0) {
			if (json_tree_node_get_member(root, "d") != NULL)
				kind = DCRYPT_KEY_KIND_PRIVATE;
			else
				kind = DCRYPT_KEY_KIND_PUBLIC;

		} else {
			json_tree_unref(&tree);
			*error_r = "Unsupported JWK key type";
			return FALSE;
		}
		json_tree_unref(&tree);
	} else {
		if (str_begins_with(key_data, "1:")) {
			*error_r = "Dovecot v1 key format uses tab to separate fields";
			return FALSE;
		} else if (str_begins_with(key_data, "2\t")) {
			*error_r = "Dovecot v2 key format uses colon to separate fields";
			return FALSE;
		}
		const char **fields = t_strsplit(key_data, ":\t");
		int nfields = str_array_length(fields);

		if (nfields < 2) {
			*error_r = "Unknown key format";
			return FALSE;
		}

		format = DCRYPT_FORMAT_DOVECOT;

		/* field 1 - version */
		if (strcmp(fields[0], "1") == 0) {
			version = DCRYPT_KEY_VERSION_1;
			if (nfields == 4) {
				kind = DCRYPT_KEY_KIND_PUBLIC;
			} else if (nfields == 5 && strcmp(fields[2],"0") == 0) {
				kind = DCRYPT_KEY_KIND_PRIVATE;
				encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_NONE;
			} else if (nfields == 6 && strcmp(fields[2],"2") == 0) {
				kind = DCRYPT_KEY_KIND_PRIVATE;
				encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_PASSWORD;
			} else if (nfields == 7 && strcmp(fields[2],"1") == 0) {
				kind = DCRYPT_KEY_KIND_PRIVATE;
				encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_KEY;
				if (encryption_key_hash_r != NULL)
					encryption_key_hash = i_strdup(fields[nfields-2]);
			} else {
				*error_r = "Invalid dovecot v1 encoding";
				return FALSE;
			}
		} else if (strcmp(fields[0], "2") == 0) {
			version = DCRYPT_KEY_VERSION_2;
			if (nfields == 3) {
				kind = DCRYPT_KEY_KIND_PUBLIC;
			} else if (nfields == 5 && strcmp(fields[2],"0") == 0) {
				kind = DCRYPT_KEY_KIND_PRIVATE;
				encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_NONE;
			} else if (nfields == 9 && strcmp(fields[2],"2") == 0) {
				kind = DCRYPT_KEY_KIND_PRIVATE;
				encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_PASSWORD;
			} else if (nfields == 11 && strcmp(fields[2],"1") == 0) {
				kind = DCRYPT_KEY_KIND_PRIVATE;
				encryption_type = DCRYPT_KEY_ENCRYPTION_TYPE_KEY;
				if (encryption_key_hash_r != NULL)
					encryption_key_hash = i_strdup(fields[nfields-2]);
			} else {
				*error_r = "Invalid dovecot v2 encoding";
				return FALSE;
			}
		} else {
			*error_r = "Invalid dovecot key version";
			return FALSE;
		}

		/* last field is always key hash */
		if (key_hash_r != NULL)
			key_hash = i_strdup(fields[nfields-1]);
	}

	if (format_r != NULL) *format_r = format;
	if (version_r != NULL) *version_r = version;
	if (encryption_type_r != NULL) *encryption_type_r = encryption_type;
	if (encryption_key_hash_r != NULL) {
		*encryption_key_hash_r = t_strdup(encryption_key_hash);
		i_free(encryption_key_hash);
	}
	if (kind_r != NULL) *kind_r = kind;
	if (key_hash_r != NULL) {
		*key_hash_r = t_strdup(key_hash);
		i_free(key_hash);
	}
	return TRUE;
}

static void dcrypt_openssl_ref_public_key(struct dcrypt_public_key *key)
{
	i_assert(key != NULL && key->ref > 0);
	key->ref++;
}

static void dcrypt_openssl_ref_private_key(struct dcrypt_private_key *key)
{
	i_assert(key != NULL && key->ref > 0);
	key->ref++;
}

static void dcrypt_openssl_unref_public_key(struct dcrypt_public_key **key)
{
	i_assert(key != NULL);
	struct dcrypt_public_key *_key = *key;
	if (_key == NULL)
		return;
	i_assert(_key->ref > 0);
	*key = NULL;
	if (--_key->ref > 0) return;
	EVP_PKEY_free(_key->key);
	i_free(_key->key_id);
	i_free(_key);
}

static void dcrypt_openssl_unref_private_key(struct dcrypt_private_key **key)
{
	i_assert(key != NULL);
	struct dcrypt_private_key *_key = *key;
	if (_key == NULL)
		return;
	i_assert(_key->ref > 0);
	*key = NULL;
	if (--_key->ref > 0) return;
	EVP_PKEY_free(_key->key);
	i_free(_key->key_id);
	i_free(_key);
}

static void dcrypt_openssl_unref_keypair(struct dcrypt_keypair *keypair)
{
	i_assert(keypair != NULL);
	dcrypt_openssl_unref_public_key(&keypair->pub);
	dcrypt_openssl_unref_private_key(&keypair->priv);
}

static bool
dcrypt_openssl_rsa_encrypt(struct dcrypt_public_key *key,
			   const unsigned char *data, size_t data_len,
			   buffer_t *result, enum dcrypt_padding padding,
			   const char **error_r)
{
	i_assert(key != NULL && key->key != NULL);
	int ec, pad = dcrypt_openssl_padding_mode(padding, FALSE, error_r);
	if (pad == -1)
		return FALSE;
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key->key, NULL);
	size_t outl = EVP_PKEY_size(key->key);
	unsigned char buf[outl];

	if (ctx == NULL ||
	    EVP_PKEY_encrypt_init(ctx) < 1 ||
	    EVP_PKEY_CTX_set_rsa_padding(ctx, pad) < 1 ||
	    EVP_PKEY_encrypt(ctx, buf, &outl, data, data_len) < 1) {
		dcrypt_openssl_error(error_r);
		ec = -1;
	} else {
		buffer_append(result, buf, outl);
		ec = 0;
	}

	EVP_PKEY_CTX_free(ctx);

	return ec == 0;
}

static bool
dcrypt_openssl_rsa_decrypt(struct dcrypt_private_key *key,
			   const unsigned char *data, size_t data_len,
			   buffer_t *result, enum dcrypt_padding padding,
			   const char **error_r)
{
	i_assert(key != NULL && key->key != NULL);
	int ec, pad = dcrypt_openssl_padding_mode(padding, FALSE, error_r);
	if (pad == -1)
		return FALSE;
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key->key, NULL);
	size_t outl = EVP_PKEY_size(key->key);
	unsigned char buf[outl];

	if (ctx == NULL ||
	    EVP_PKEY_decrypt_init(ctx) < 1 ||
	    EVP_PKEY_CTX_set_rsa_padding(ctx, pad) < 1 ||
	    EVP_PKEY_decrypt(ctx, buf, &outl, data, data_len) < 1) {
		dcrypt_openssl_error(error_r);
		ec = -1;
	} else {
		buffer_append(result, buf, outl);
		ec = 0;
	}

	EVP_PKEY_CTX_free(ctx);

	return ec == 0;
}

static const char *
dcrypt_openssl_oid2name(const unsigned char *oid, size_t oid_len,
			const char **error_r)
{
	const char *name;
	i_assert(oid != NULL);
	ASN1_OBJECT *obj = d2i_ASN1_OBJECT(NULL, &oid, oid_len);
	if (obj == NULL) {
		dcrypt_openssl_error(error_r);
		return NULL;
	}
	int nid = OBJ_obj2nid(obj);
#ifdef OBJ_CHACHA20_POLY1305_MISSING
	if (OBJ_cmp(obj, CHACHA20_POLY1305_OBJ) == 0)
		name = LN_chacha20_poly1305;
	else
		name = (nid == NID_undef ? NULL : OBJ_nid2sn(nid));
#else
	name = (nid == NID_undef ? NULL : OBJ_nid2sn(nid));
#endif
	ASN1_OBJECT_free(obj);
	if (name == NULL)
		*error_r = "Unknown OID";
	return name;
}

static bool
dcrypt_openssl_name2oid(const char *name, buffer_t *oid, const char **error_r)
{
	i_assert(name != NULL);
	ASN1_OBJECT *obj = OBJ_txt2obj(name, 0);
	if (obj == NULL)
		return dcrypt_openssl_error(error_r);

	size_t len = OBJ_length(obj);
#ifdef OBJ_CHACHA20_POLY1305_MISSING
	if (len == 0 && strcasecmp(name, LN_chacha20_poly1305) == 0) {
		ASN1_OBJECT_free(obj);
		obj = OBJ_dup(CHACHA20_POLY1305_OBJ);
	} else
#endif
	if (len == 0) {
		*error_r = "Object has no OID assigned";
		return FALSE;
	}
	len = i2d_ASN1_OBJECT(obj, NULL);
	unsigned char *bufptr = buffer_append_space_unsafe(oid, len);
	i2d_ASN1_OBJECT(obj, &bufptr);
	ASN1_OBJECT_free(obj);
	if (bufptr == NULL)
		return dcrypt_openssl_error(error_r);
	return TRUE;
}

static enum dcrypt_key_type
dcrypt_openssl_private_key_type(struct dcrypt_private_key *key)
{
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *priv = key->key;
	if (dcrypt_pkey_is_kem(priv))
		return DCRYPT_KEY_KEM;
	int id = EVP_PKEY_base_id(priv);
	if (id == EVP_PKEY_RSA)
		return DCRYPT_KEY_RSA;
	else if (id == EVP_PKEY_EC || IS_XD_CURVE(id) || IS_ED_CURVE(id))
		return DCRYPT_KEY_EC;
	else
		return DCRYPT_KEY_UNKNOWN;
}

static enum dcrypt_key_type
dcrypt_openssl_public_key_type(struct dcrypt_public_key *key)
{
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *pub = key->key;
	if (dcrypt_pkey_is_kem(pub))
		return DCRYPT_KEY_KEM;
	int id = EVP_PKEY_base_id(pub);
	if (id == EVP_PKEY_RSA)
		return DCRYPT_KEY_RSA;
	else if (id == EVP_PKEY_EC || IS_XD_CURVE(id) || IS_ED_CURVE(id))
		return DCRYPT_KEY_EC;
	else
		return DCRYPT_KEY_UNKNOWN;
}

/** this is the v1 old legacy way of doing key id's **/
static bool
dcrypt_openssl_public_key_id_old(struct dcrypt_public_key *key,
				 buffer_t *result, const char **error_r)
{
	unsigned char buf[SHA256_DIGEST_LENGTH];
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *pub = key->key;

	if (dcrypt_openssl_public_key_type(key) != DCRYPT_KEY_EC) {
		*error_r = "Only EC key supported";
		return FALSE;
	}

	const char *pub_pt_hex = ec_key_get_pub_point_hex(pub);
	if (pub_pt_hex == NULL)
		return dcrypt_openssl_error(error_r);
	/* digest this */
	SHA256((const void*)pub_pt_hex, strlen(pub_pt_hex), buf);
	buffer_append(result, buf, SHA256_DIGEST_LENGTH);
	return TRUE;
}

static bool
dcrypt_openssl_private_key_id_old(struct dcrypt_private_key *key,
				  buffer_t *result, const char **error_r)
{
	unsigned char buf[SHA256_DIGEST_LENGTH];
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *priv = key->key;

	if (dcrypt_openssl_private_key_type(key) != DCRYPT_KEY_EC) {
		*error_r = "Only EC key supported";
		return FALSE;
	}

	const char *pub_pt_hex = ec_key_get_pub_point_hex(priv);
	if (pub_pt_hex == NULL)
		return dcrypt_openssl_error(error_r);
	/* digest this */
	SHA256((const void*)pub_pt_hex, strlen(pub_pt_hex), buf);
	buffer_append(result, buf, SHA256_DIGEST_LENGTH);
	return TRUE;
}

/** this is the new which uses H(der formatted public key) **/
static bool
dcrypt_openssl_public_key_id_evp(EVP_PKEY *key,
				 const EVP_MD *md, buffer_t *result,
				 const char **error_r)
{
	bool res = FALSE;
	unsigned char buf[EVP_MD_size(md)], *ptr;
	EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "compressed");
	BIO *b = BIO_new(BIO_s_mem());
	if (b == NULL || i2d_PUBKEY_bio(b, key) < 1) {
		BIO_vfree(b);
		return dcrypt_openssl_error(error_r);
	}
	long len = BIO_get_mem_data(b, &ptr);
	unsigned int hlen = sizeof(buf);
	/* then hash it */
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	if (ctx == NULL ||
	    EVP_DigestInit_ex(ctx, md, NULL) < 1 ||
	    EVP_DigestUpdate(ctx, (const unsigned char*)ptr, len) < 1 ||
	    EVP_DigestFinal_ex(ctx, buf, &hlen) < 1) {
		res = dcrypt_openssl_error(error_r);
	} else {
		buffer_append(result, buf, hlen);
		res = TRUE;
	}
	EVP_MD_CTX_free(ctx);
	BIO_vfree(b);

	return res;
}

static bool
dcrypt_openssl_public_key_id(struct dcrypt_public_key *key,
			     const char *algorithm, buffer_t *result,
			     const char **error_r)
{
	const EVP_MD *md = EVP_get_digestbyname(algorithm);
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *pub = key->key;

	if (md == NULL) {
		*error_r = t_strdup_printf("Unknown cipher %s", algorithm);
		return FALSE;
	}

	return dcrypt_openssl_public_key_id_evp(pub, md, result, error_r);
}

static bool
dcrypt_openssl_private_key_id(struct dcrypt_private_key *key,
			      const char *algorithm, buffer_t *result,
			      const char **error_r)
{
	const EVP_MD *md = EVP_get_digestbyname(algorithm);
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *priv = key->key;

	if (md == NULL) {
		*error_r = t_strdup_printf("Unknown cipher %s", algorithm);
		return FALSE;
	}

	return dcrypt_openssl_public_key_id_evp(priv, md, result, error_r);
}

static inline size_t dcrypt_openssl_ec_rs_len(const EVP_PKEY *key)
{
	return ((size_t)EVP_PKEY_bits(key) + 7) / 8;
}

static bool
dcrypt_x962_remove_der(buffer_t *signature_r, size_t offset, size_t rs_len)
{
	const unsigned char *p = CONST_PTR_OFFSET(signature_r->data, offset);
	const BIGNUM *r, *s;
	ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, signature_r->used - offset);
	bool ret = FALSE;

	/* Replace the DER signature with x9.62 / IEEE P1363 fixed-width
	   r||s, each padded to the curve order octet length. */
	buffer_set_used_size(signature_r, offset);
	if (sig != NULL) {
		ECDSA_SIG_get0(sig, &r, &s);
		/* @UNSAFE */
		unsigned char *rs =
			buffer_append_space_unsafe(signature_r, rs_len * 2);
		ret = BN_bn2binpad(r, rs, rs_len) == (int)rs_len &&
			BN_bn2binpad(s, rs + rs_len, rs_len) == (int)rs_len;
		ECDSA_SIG_free(sig);
	}
	if (!ret)
		buffer_set_used_size(signature_r, offset);
	return ret;
}

static bool dcrypt_x962_add_der(buffer_t *signature_r)
{
	const unsigned char *p = signature_r->data;
	size_t split = signature_r->used / 2;
	BIGNUM *bn_r = BN_bin2bn(p, split, NULL);
	BIGNUM *bn_s = BN_bin2bn(p + split, split, NULL);
	ECDSA_SIG *sig = ECDSA_SIG_new();
	unsigned char *der = NULL;
	bool ret = FALSE;

	/* ECDSA_SIG_set0() takes the ownership of the BIGNUMs on success */
	if (bn_r != NULL && bn_s != NULL && sig != NULL &&
	    ECDSA_SIG_set0(sig, bn_r, bn_s) == 1) {
		bn_r = bn_s = NULL;
		int der_len = i2d_ECDSA_SIG(sig, &der);
		if (der_len > 0) {
			buffer_clear_safe(signature_r);
			buffer_append(signature_r, der, der_len);
			ret = TRUE;
		}
		OPENSSL_free(der);
	}
	BN_free(bn_r);
	BN_free(bn_s);
	ECDSA_SIG_free(sig);
	return ret;
}

static bool
dcrypt_openssl_sign(struct dcrypt_private_key *key, const char *algorithm,
		    enum dcrypt_signature_format format,
		    const void *data, size_t data_len, buffer_t *signature_r,
		    enum dcrypt_padding padding, const char **error_r)
{
	switch (format) {
	case DCRYPT_SIGNATURE_FORMAT_DSS:
		break;
	case DCRYPT_SIGNATURE_FORMAT_X962:
		if (EVP_PKEY_base_id(key->key) != EVP_PKEY_EC) {
			*error_r = "Format requires an EC key";
			return FALSE;
		}
		break;
	default:
		i_unreached();
	}

	bool ret;
	size_t siglen;
	int pad = dcrypt_openssl_padding_mode(padding, TRUE, error_r);

	if (pad == -1)
		return FALSE;

	if (IS_ED_CURVE(EVP_PKEY_base_id(key->key)))
		algorithm = NULL;

	EVP_MD_CTX *dctx = EVP_MD_CTX_create();
	/* do not preallocate - will cause memory leak */
	EVP_PKEY_CTX *pctx = NULL;

	/* NB! Padding is set only on RSA signatures
	   ECDSA signatures use whatever is default. A PSS salt is as long as
	   the digest on every OpenSSL version (RFC 7518 section 3.5). */
	if (EVP_DigestSignInit_ex(dctx, &pctx, algorithm, NULL, NULL, key->key,
				  NULL) != 1 ||
	    (EVP_PKEY_base_id(key->key) == EVP_PKEY_RSA &&
	     EVP_PKEY_CTX_set_rsa_padding(pctx, pad) != 1) ||
	    (EVP_PKEY_base_id(key->key) == EVP_PKEY_RSA &&
	     pad == RSA_PKCS1_PSS_PADDING &&
	     EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,
					      RSA_PSS_SALTLEN_DIGEST) != 1) ||
	    EVP_DigestSign(dctx, NULL, &siglen, data, data_len) != 1) {
		ret = dcrypt_openssl_error(error_r);
	} else {
		i_assert(siglen > 0);
		size_t offset = signature_r->used;
		/* @UNSAFE */
		unsigned char *buf =
			buffer_append_space_unsafe(signature_r, siglen);
		if (EVP_DigestSign(dctx, buf, &siglen, data, data_len) != 1) {
			buffer_set_used_size(signature_r, offset);
			ret = dcrypt_openssl_error(error_r);
		} else {
			buffer_set_used_size(signature_r, offset + siglen);
			ret = TRUE;
			if (format == DCRYPT_SIGNATURE_FORMAT_X962) {
				/* remove der container */
				size_t rs_len =
					dcrypt_openssl_ec_rs_len(key->key);
				if (!dcrypt_x962_remove_der(signature_r,
							    offset, rs_len)) {
					*error_r = "Invalid ECDSA signature";
					ret = FALSE;
				}
			}
		}
	}

	EVP_MD_CTX_free(dctx);

	return ret;
}

static bool
dcrypt_openssl_verify(struct dcrypt_public_key *key, const char *algorithm,
		      enum dcrypt_signature_format format,
		      const void *data, size_t data_len,
		      const unsigned char *signature, size_t signature_len,
		      bool *valid_r, enum dcrypt_padding padding,
		      const char **error_r)
{
	if (signature_len > DCRYPT_MAX_KEY_BUFFER_SIZE * 2) {
		*error_r = "Corrupted data";
		return FALSE;
	}

	switch (format) {
	case DCRYPT_SIGNATURE_FORMAT_DSS:
		break;
	case DCRYPT_SIGNATURE_FORMAT_X962:
		if (EVP_PKEY_base_id(key->key) != EVP_PKEY_EC) {
			*error_r = "Format requires an EC key";
			return FALSE;
		}
		size_t rs_len = dcrypt_openssl_ec_rs_len(key->key);
		if (signature_len != 2 * rs_len) {
			*error_r = "Invalid x9.62 signature";
			return FALSE;
		}
		buffer_t *new_sig = t_buffer_create(signature_len);
		buffer_append(new_sig, signature, signature_len);
		if (dcrypt_x962_add_der(new_sig) == FALSE) {
			*error_r = "Invalid x9.62 signature";
			return FALSE;
		}
		signature_len = new_sig->used;
		signature = buffer_free_without_data(&new_sig);
		break;
	default:
		i_unreached();
	}

	bool ret;
	int rc, pad = dcrypt_openssl_padding_mode(padding, TRUE, error_r);

	if (pad == -1)
		return FALSE;

	if (IS_ED_CURVE(EVP_PKEY_base_id(key->key)))
		algorithm = NULL;

	EVP_MD_CTX *dctx = EVP_MD_CTX_create();
	/* do not preallocate, causes memory leak */
	EVP_PKEY_CTX *pctx = NULL;

	if (IS_ED_CURVE(EVP_PKEY_base_id(key->key)))
		algorithm = NULL;

	/* NB! Padding is set only on RSA signatures
	   ECDSA signatures use whatever is default */
	if (EVP_DigestVerifyInit_ex(dctx, &pctx, algorithm, NULL, NULL,
				    key->key, NULL) != 1 ||
	    (EVP_PKEY_base_id(key->key) == EVP_PKEY_RSA &&
	     EVP_PKEY_CTX_set_rsa_padding(pctx, pad) != 1) ||
	    (rc = EVP_DigestVerify(dctx, signature, signature_len, data,
				   data_len)) < 0) {
		ret = dcrypt_openssl_error(error_r);
	} else {
		/* return code 1 means valid signature, otherwise invalid */
		*valid_r = (rc == 1);
		ret = TRUE;
	}

	EVP_MD_CTX_free(dctx);

	return ret;
}

static bool
dcrypt_openssl_key_store_private_raw(struct dcrypt_private_key *key,
				     pool_t pool,
				     enum dcrypt_key_type *type_r,
				     ARRAY_TYPE(dcrypt_raw_key) *keys_r,
				     const char **error_r)
{
	i_assert(key != NULL && key->key != NULL);
	i_assert(array_is_created(keys_r));
	EVP_PKEY *pkey = key->key;
	ARRAY_TYPE(dcrypt_raw_key) keys;
	t_array_init(&keys, 2);

	if (EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA) {
		*error_r = "Key type unsupported";
		return FALSE;
	} else if (EVP_PKEY_base_id(pkey) == EVP_PKEY_EC) {
		*type_r = DCRYPT_KEY_EC;
	} else {
		*error_r = "Key type unsupported";
		return FALSE;
	}

	struct dcrypt_raw_key *item = array_append_space(&keys);
	unsigned char *ptr = NULL;
	int nid = dcrypt_EVP_PKEY_get_nid(pkey);
	ASN1_OBJECT *obj = OBJ_nid2obj(nid);
	int len = i2d_ASN1_OBJECT(obj, &ptr);
	if (len < 1)
		return dcrypt_openssl_error(error_r);
	item->len = len;
	item->parameter = p_memdup(pool, ptr, len);
	OPENSSL_free(ptr);

	item = array_append_space(&keys);
	BIGNUM *bn = NULL;
	if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &bn) != 1) {
		*error_r = "Private key not available";
		return FALSE;
	}
	len = BN_num_bytes(bn);
	item->len = len;
	item->parameter = p_malloc(pool, len);
	BN_bn2lebinpad(bn, (void*)item->parameter, len);
	BN_free(bn);

	array_append_array(keys_r, &keys);
	return TRUE;
}

static bool
dcrypt_openssl_key_store_public_raw(struct dcrypt_public_key *key,
				    pool_t pool,
				    enum dcrypt_key_type *type_r,
				    ARRAY_TYPE(dcrypt_raw_key) *keys_r,
				    const char **error_r)
{
	i_assert(key != NULL && key->key != NULL);
	EVP_PKEY *pub = key->key;
	ARRAY_TYPE(dcrypt_raw_key) keys;
	t_array_init(&keys, 2);

	if (EVP_PKEY_base_id(pub) == EVP_PKEY_RSA) {
		*error_r = "Key type unsupported";
		return FALSE;
	} else if (EVP_PKEY_base_id(pub) == EVP_PKEY_EC) {
		*type_r = DCRYPT_KEY_EC;
	} else {
		*error_r = "Key type unsupported";
		return FALSE;
	}

	struct dcrypt_raw_key *item = array_append_space(&keys);
	unsigned char *ptr = NULL;
	int nid = dcrypt_EVP_PKEY_get_nid(pub);
	ASN1_OBJECT *obj = OBJ_nid2obj(nid);
	int len = i2d_ASN1_OBJECT(obj, &ptr);
	if (len < 1)
		return dcrypt_openssl_error(error_r);
	item->len = len;
	item->parameter = p_memdup(pool, ptr, len);
	OPENSSL_free(ptr);

	ptr = NULL;
	item = array_append_space(&keys);
	size_t len2;
	if (EVP_PKEY_get_octet_string_param(pub, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &len2) < 0)
		return dcrypt_openssl_error(error_r);
	item->len = len2;
	item->parameter = p_malloc(pool, len2);
	if (EVP_PKEY_get_octet_string_param(pub, OSSL_PKEY_PARAM_PUB_KEY, (void*)item->parameter, len2, &len2) < 0)
		return dcrypt_openssl_error(error_r);
	array_append_array(keys_r, &keys);

	return TRUE;
}

static bool
dcrypt_openssl_key_load_private_raw(struct dcrypt_private_key **key_r,
				    enum dcrypt_key_type type,
				    const ARRAY_TYPE(dcrypt_raw_key) *keys,
				    const char **error_r)
{
	i_assert(keys != NULL && array_is_created(keys) && array_count(keys) > 1);

	if (type == DCRYPT_KEY_RSA) {
		*error_r = "Key type unsupported";
	} else if (type == DCRYPT_KEY_EC) {
		const struct dcrypt_raw_key *item = array_front(keys);
		const unsigned char *ptr = item->parameter;
		/* get nid */
		ASN1_OBJECT *obj = NULL;
		if (d2i_ASN1_OBJECT(&obj, &ptr, item->len) == NULL)
			return dcrypt_openssl_error(error_r);
		int nid = OBJ_obj2nid(obj);
		ASN1_OBJECT_free(obj);

		item = array_idx(keys, 1);
		BIGNUM *point = BN_secure_new();
		if (BN_bin2bn(item->parameter, item->len, point) == NULL) {
			BN_free(point);
			return dcrypt_openssl_error(error_r);
		}

		EVP_PKEY *pkey = NULL;
		if (!dcrypt_evp_pkey_from_bn(nid, point, &pkey, error_r)) {
			BN_free(point);
			return FALSE;
		}
		BN_free(point);
		i_assert(pkey != NULL);
		*key_r = i_new(struct dcrypt_private_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
		return TRUE;
	} else {
		*error_r = "Key type unsupported";
	}

	return FALSE;
}

static bool
dcrypt_openssl_key_load_public_raw(struct dcrypt_public_key **key_r,
				   enum dcrypt_key_type type,
				   const ARRAY_TYPE(dcrypt_raw_key) *keys,
				   const char **error_r)
{
	i_assert(keys != NULL && array_is_created(keys) && array_count(keys) > 1);

	if (type == DCRYPT_KEY_RSA) {
		*error_r = "Key type unsupported";
	} else if (type == DCRYPT_KEY_EC) {
		const struct dcrypt_raw_key *item = array_front(keys);
		const unsigned char *ptr = item->parameter;
		/* get nid */
		ASN1_OBJECT *obj = NULL;
		if (d2i_ASN1_OBJECT(&obj, &ptr, item->len) == NULL)
			return dcrypt_openssl_error(error_r);
		int nid = OBJ_obj2nid(obj);
		const char *g = OBJ_nid2sn(nid);
		ASN1_OBJECT_free(obj);

		item = array_idx(keys, 1);

		/* create OSSL PARAMS */
		OSSL_PARAM params[5];
		params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char*)g, 0);
		params[1] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, "named_curve", 0);
		params[2] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "compressed", 0);
		params[3] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void*)item->parameter, item->len);
		params[4] = OSSL_PARAM_construct_end();

		EVP_PKEY_CTX *ctx =
		    EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
		EVP_PKEY *pkey = EVP_PKEY_new();

		int ec;
		if ((ec = EVP_PKEY_fromdata_init(ctx)) != 1 ||
		    (ec = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params)) != 1) {
			/* pass */
		}

		EVP_PKEY_CTX_free(ctx);

		if (ec != 1) {
			EVP_PKEY_free(pkey);
			return dcrypt_openssl_error(error_r);
		}

		*key_r = i_new(struct dcrypt_public_key, 1);
		(*key_r)->key = pkey;
		(*key_r)->ref++;
		return TRUE;
	} else {
		*error_r = "Key type unsupported";
	}

	return FALSE;
}

static bool
dcrypt_openssl_key_get_curve_public(struct dcrypt_public_key *key,
				    const char **curve_r, const char **error_r)
{
	EVP_PKEY *pkey = key->key;
	char objtxt[OID_TEXT_MAX_LEN];

	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_EC) {
		*error_r = "Unsupported key type";
		return FALSE;
	}

	ASN1_OBJECT *obj = OBJ_nid2obj(dcrypt_EVP_PKEY_get_nid(pkey));

	int len = OBJ_obj2txt(objtxt, sizeof(objtxt), obj, 1);
	ASN1_OBJECT_free(obj);

	if (len < 1) {
		return dcrypt_openssl_error(error_r);
	} else if ((unsigned int)len >= sizeof(objtxt)) {
		*error_r = "Object name too long";
		return FALSE;
	}

	*curve_r = t_strndup(objtxt, len);
	return TRUE;
}

static const char *
dcrypt_openssl_key_get_id_public(struct dcrypt_public_key *key)
{
	i_assert(key != NULL);
	return key->key_id;
}

static const char *
dcrypt_openssl_key_get_id_private(struct dcrypt_private_key *key)
{
	i_assert(key != NULL);
	return key->key_id;
}

static void
dcrypt_openssl_key_set_id_public(struct dcrypt_public_key *key, const char *id)
{
	i_assert(key != NULL);
	i_free(key->key_id);
	key->key_id = i_strdup_empty(id);
}

static void
dcrypt_openssl_key_set_id_private(struct dcrypt_private_key *key, const char *id)
{
	i_assert(key != NULL);
	i_free(key->key_id);
	key->key_id = i_strdup_empty(id);
}

static enum dcrypt_key_usage
dcrypt_openssl_key_get_usage_public(struct dcrypt_public_key *key)
{
	i_assert(key != NULL);
	return key->usage;
}

static enum dcrypt_key_usage
dcrypt_openssl_key_get_usage_private(struct dcrypt_private_key *key)
{
	i_assert(key != NULL);
	return key->usage;
}

static void
dcrypt_openssl_key_set_usage_public(struct dcrypt_public_key *key,
				    enum dcrypt_key_usage usage)
{
	i_assert(key != NULL);
	key->usage = usage;
}

static void
dcrypt_openssl_key_set_usage_private(struct dcrypt_private_key *key,
				     enum dcrypt_key_usage usage)
{
	i_assert(key != NULL);
	key->usage = usage;
}


static struct dcrypt_vfs dcrypt_openssl_vfs = {
	.initialize = dcrypt_openssl_initialize,
	.ctx_sym_create = dcrypt_openssl_ctx_sym_create,
	.ctx_sym_destroy = dcrypt_openssl_ctx_sym_destroy,
	.ctx_sym_set_key = dcrypt_openssl_ctx_sym_set_key,
	.ctx_sym_set_iv = dcrypt_openssl_ctx_sym_set_iv,
	.ctx_sym_set_key_iv_random = dcrypt_openssl_ctx_sym_set_key_iv_random,
	.ctx_sym_set_padding = dcrypt_openssl_ctx_sym_set_padding,
	.ctx_sym_get_key = dcrypt_openssl_ctx_sym_get_key,
	.ctx_sym_get_iv = dcrypt_openssl_ctx_sym_get_iv,
	.ctx_sym_set_aad = dcrypt_openssl_ctx_sym_set_aad,
	.ctx_sym_get_aad = dcrypt_openssl_ctx_sym_get_aad,
	.ctx_sym_set_tag = dcrypt_openssl_ctx_sym_set_tag,
	.ctx_sym_get_tag = dcrypt_openssl_ctx_sym_get_tag,
	.ctx_sym_get_key_length = dcrypt_openssl_ctx_sym_get_key_length,
	.ctx_sym_get_iv_length = dcrypt_openssl_ctx_sym_get_iv_length,
	.ctx_sym_get_block_size = dcrypt_openssl_ctx_sym_get_block_size,
	.ctx_sym_init = dcrypt_openssl_ctx_sym_init,
	.ctx_sym_update = dcrypt_openssl_ctx_sym_update,
	.ctx_sym_final = dcrypt_openssl_ctx_sym_final,
	.ctx_hmac_create = dcrypt_openssl_ctx_hmac_create,
	.ctx_hmac_destroy = dcrypt_openssl_ctx_hmac_destroy,
	.ctx_hmac_set_key = dcrypt_openssl_ctx_hmac_set_key,
	.ctx_hmac_set_key_random = dcrypt_openssl_ctx_hmac_set_key_random,
	.ctx_hmac_get_digest_length = dcrypt_openssl_ctx_hmac_get_digest_length,
	.ctx_hmac_get_key = dcrypt_openssl_ctx_hmac_get_key,
	.ctx_hmac_init = dcrypt_openssl_ctx_hmac_init,
	.ctx_hmac_update = dcrypt_openssl_ctx_hmac_update,
	.ctx_hmac_final = dcrypt_openssl_ctx_hmac_final,
	.derive_secret_local = dcrypt_openssl_derive_secret_local,
	.derive_secret_peer = dcrypt_openssl_derive_secret_peer,
	.pbkdf2 = dcrypt_openssl_pbkdf2,
	.generate_keypair = dcrypt_openssl_generate_keypair,
	.load_private_key = dcrypt_openssl_load_private_key,
	.load_public_key = dcrypt_openssl_load_public_key,
	.store_private_key = dcrypt_openssl_store_private_key,
	.store_public_key = dcrypt_openssl_store_public_key,
	.private_to_public_key = dcrypt_openssl_private_to_public_key,
	.key_string_get_info = dcrypt_openssl_key_string_get_info,
	.unref_keypair = dcrypt_openssl_unref_keypair,
	.unref_public_key = dcrypt_openssl_unref_public_key,
	.unref_private_key = dcrypt_openssl_unref_private_key,
	.ref_public_key = dcrypt_openssl_ref_public_key,
	.ref_private_key = dcrypt_openssl_ref_private_key,
	.rsa_encrypt = dcrypt_openssl_rsa_encrypt,
	.rsa_decrypt = dcrypt_openssl_rsa_decrypt,
	.oid2name = dcrypt_openssl_oid2name,
	.name2oid = dcrypt_openssl_name2oid,
	.private_key_type = dcrypt_openssl_private_key_type,
	.public_key_type = dcrypt_openssl_public_key_type,
	.public_key_id = dcrypt_openssl_public_key_id,
	.public_key_id_old = dcrypt_openssl_public_key_id_old,
	.private_key_id = dcrypt_openssl_private_key_id,
	.private_key_id_old = dcrypt_openssl_private_key_id_old,
	.key_store_private_raw = dcrypt_openssl_key_store_private_raw,
	.key_store_public_raw = dcrypt_openssl_key_store_public_raw,
	.key_load_private_raw = dcrypt_openssl_key_load_private_raw,
	.key_load_public_raw = dcrypt_openssl_key_load_public_raw,
	.key_get_curve_public = dcrypt_openssl_key_get_curve_public,
	.key_get_id_public = dcrypt_openssl_key_get_id_public,
	.key_get_id_private = dcrypt_openssl_key_get_id_private,
	.key_set_id_public = dcrypt_openssl_key_set_id_public,
	.key_set_id_private = dcrypt_openssl_key_set_id_private,
	.key_get_usage_public = dcrypt_openssl_key_get_usage_public,
	.key_get_usage_private = dcrypt_openssl_key_get_usage_private,
	.key_set_usage_public = dcrypt_openssl_key_set_usage_public,
	.key_set_usage_private = dcrypt_openssl_key_set_usage_private,
	.sign = dcrypt_openssl_sign,
	.verify = dcrypt_openssl_verify,
	.derive_secret = dcrypt_openssl_derive_secret,
};

void dcrypt_openssl_init(struct module *module ATTR_UNUSED)
{
	dovecot_openssl_common_global_ref();
	dcrypt_set_vfs(&dcrypt_openssl_vfs);
#ifdef OBJ_CHACHA20_POLY1305_MISSING
	CHACHA20_POLY1305_OBJ = OBJ_txt2obj("1.2.840.113549.1.9.16.3.18", 1);
#endif
}

void dcrypt_openssl_deinit(void)
{
	dovecot_openssl_common_global_unref();
#ifdef OBJ_CHACHA20_POLY1305_MISSING
	ASN1_OBJECT_free(CHACHA20_POLY1305_OBJ);
#endif
}

#endif
