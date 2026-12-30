/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "buffer.h"
#include "str.h"
#include "dcrypt.h"
#include "dcrypt-private.h"
#include "dcrypt-iostream.h"
#include "ostream.h"
#include "ostream-encrypt.h"
#include "istream.h"
#include "istream-decrypt.h"
#include "istream-hash.h"
#include "istream-base64.h"
#include "randgen.h"
#include "hash-method.h"
#include "test-common.h"
#include "hex-binary.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
#include <openssl/evp.h>

#if defined(NID_X25519)
# define HAVE_X25519
#endif

static const char key_v1_priv[] =
	"-----BEGIN PRIVATE KEY-----\n"
	"MIGpAgEAMBAGByqGSM49AgEGBSuBBAAjBIGRMIGOAgEBBEGz2V2VMi/5s+Z+GJh7\n"
	"4WfqZjZUpqqm+NJWojm6BbrZMY+9ZComlTGVcUZ007acFxV93oMmrfmtRUb5ynrb\n"
	"MRFskKFGA0QAAwHrAJc8TvyPzspOoz6UH1C1YRmaUVm8tsLu2d0dYtZeOKJUl52J\n"
	"4o8MKIg+ce4q0mTNFrhj+glKj29ppWti6JGAQA==\n"
	"-----END PRIVATE KEY-----";

static const char key_v1_pub[] =
	"-----BEGIN PUBLIC KEY-----\n"
	"MFgwEAYHKoZIzj0CAQYFK4EEACMDRAADAesAlzxO/I/Oyk6jPpQfULVhGZpRWby2\n"
	"wu7Z3R1i1l44olSXnYnijwwoiD5x7irSZM0WuGP6CUqPb2mla2LokYBA\n"
	"-----END PUBLIC KEY-----";

static const char key_v2_priv[] =
	"-----BEGIN PRIVATE KEY-----\n"
	"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtuQJA+uboZWVwgHc\n"
	"DciyVdrovAPwlMqshDK3s78IDDuhRANCAAQm0VEdzLB9PtD0HA8JK1zifWnj8M00\n"
	"FQzedfp9SQsWyA8dzs5/NFR5MTe6Xbh/ndKEs1zZH3vZ4FlNrilZc0st\n"
	"-----END PRIVATE KEY-----";

static const char key_v2_pub[] =
	"-----BEGIN PUBLIC KEY-----\n"
	"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJtFRHcywfT7Q9BwPCStc4n1p4/DN\n"
	"NBUM3nX6fUkLFsgPHc7OfzRUeTE3ul24f53ShLNc2R972eBZTa4pWXNLLQ==\n"
	"-----END PUBLIC KEY-----";

static const char test_sample_v1_hash[] =
	"1d7cc2cc1f1983f76241cc42389911e88590ad58cf9d54cafeb5b198d3723dd1";
static const char test_sample_v1_short_hash[] =
	"b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c";
static const char test_sample_v2_hash[] =
	"2e31218656dd34db65b321688bf418dee4ee785e99eb9c21e0d29b4af27a863e";

static struct dcrypt_keypair test_v1_kp;
static struct dcrypt_keypair test_v2_kp;

static const char *const test_algos[] = {
	LN_aes_256_gcm"-"LN_sha256,
	LN_aes_256_cbc"-"LN_sha256,
	LN_camellia_192_ofb128"-"LN_sha256,
#ifdef NID_chacha20_poly1305
	LN_chacha20_poly1305"-"LN_sha256,
#endif
};

static void test_static_v1_input(void)
{
	ssize_t siz;
	const struct hash_method *hash = hash_method_lookup("sha256");
	unsigned char hash_ctx[hash->context_size];
	unsigned char hash_digest[hash->digest_size];
	hash->init(hash_ctx);

	test_begin("test_static_v1_input");

	struct istream *is_1 =
		i_stream_create_file(DCRYPT_SRC_DIR"/sample-v1.asc",
				     IO_BLOCK_SIZE);
	struct istream *is_2 = i_stream_create_base64_decoder(is_1);
	i_stream_unref(&is_1);
	struct istream *is_3 = i_stream_create_decrypt(is_2, test_v1_kp.priv);
	i_stream_unref(&is_2);
	struct istream *is_4 = i_stream_create_hash(is_3, hash, hash_ctx);
	i_stream_unref(&is_3);

	while((siz = i_stream_read(is_4))>0) { i_stream_skip(is_4, siz); }

	if (is_4->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_4));

	test_assert(is_4->stream_errno == 0);

	i_stream_unref(&is_4);

	hash->result(hash_ctx, hash_digest);

	test_assert(strcmp(test_sample_v1_hash,
			   binary_to_hex(hash_digest, sizeof(hash_digest))) == 0);

	test_end();
}

static void test_static_v1_input_short(void)
{
	ssize_t siz;
	const struct hash_method *hash = hash_method_lookup("sha256");
	unsigned char hash_ctx[hash->context_size];
	unsigned char hash_digest[hash->digest_size];
	hash->init(hash_ctx);

	test_begin("test_static_v1_input_short");

	struct istream *is_1 =
		i_stream_create_file(DCRYPT_SRC_DIR"/sample-v1_short.asc",
				     IO_BLOCK_SIZE);
	struct istream *is_2 = i_stream_create_base64_decoder(is_1);
	i_stream_unref(&is_1);
	struct istream *is_3 = i_stream_create_decrypt(is_2, test_v1_kp.priv);
	i_stream_unref(&is_2);
	struct istream *is_4 = i_stream_create_hash(is_3, hash, hash_ctx);
	i_stream_unref(&is_3);

	while((siz = i_stream_read(is_4))>0) { i_stream_skip(is_4, siz); }

	if (is_4->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_4));

	test_assert(is_4->stream_errno == 0);

	i_stream_unref(&is_4);

	hash->result(hash_ctx, hash_digest);

	test_assert(strcmp(test_sample_v1_short_hash,
			   binary_to_hex(hash_digest, sizeof(hash_digest))) == 0);

	test_end();
}

static void test_static_v2_input(void)
{
	test_begin("test_static_v2_input");

	ssize_t amt;
	const struct hash_method *hash = hash_method_lookup("sha256");
	unsigned char hash_ctx[hash->context_size];
	unsigned char hash_digest[hash->digest_size];
	hash->init(hash_ctx);

	struct istream *is_1 =
		i_stream_create_file(DCRYPT_SRC_DIR"/sample-v2.asc",
				     IO_BLOCK_SIZE);
	struct istream *is_2 = i_stream_create_base64_decoder(is_1);
	i_stream_unref(&is_1);
	struct istream *is_3 = i_stream_create_decrypt(is_2, test_v2_kp.priv);
	i_stream_unref(&is_2);
	struct istream *is_4 = i_stream_create_hash(is_3, hash, hash_ctx);
	i_stream_unref(&is_3);

	while((amt = i_stream_read(is_4))>0) { i_stream_skip(is_4, amt); }

	if (is_4->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_4));

	test_assert(is_4->stream_errno == 0);

	i_stream_unref(&is_4);

	hash->result(hash_ctx, hash_digest);

	test_assert(strcmp(test_sample_v2_hash,
		    binary_to_hex(hash_digest, sizeof(hash_digest))) == 0);

	test_end();

/** this code is left here to show how the sample file is created
	struct istream *is =
		i_stream_create_file("../lib-language/udhr_fra.txt", 8192);
	struct istream *is_2 = i_stream_create_hash(is, hash, hash_ctx);
	int fd = open("sample-v2.bin", O_CREAT|O_TRUNC|O_WRONLY, S_IRWXU);
	struct ostream *os = o_stream_create_fd_file(fd, 0, TRUE);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		"aes-256-gcm-sha256", test_v2_kp.pub,
		IO_STREAM_ENC_INTEGRITY_AEAD);
	const unsigned char *ptr;
	size_t siz;

	while(i_stream_read_data(is_2, &ptr, &siz, 0)>0) {
		o_stream_nsend(os_2, ptr, siz);
		i_stream_skip(is_2, siz);
	}

	i_assert(o_stream_finish(os_2) > 0);

	o_stream_close(os_2);
	i_stream_close(is_2);

	hash->result(hash_ctx, hash_digest);
	printf("%s\n", binary_to_hex(hash_digest, sizeof(hash_digest)));
*/
}

static void test_write_read_v1(void)
{
	test_begin("test_write_read_v1");
	unsigned char payload[IO_BLOCK_SIZE];
	const unsigned char *ptr;
	size_t pos = 0, siz;
	random_fill(payload, IO_BLOCK_SIZE);

	buffer_t *buf = buffer_create_dynamic(default_pool, sizeof(payload));
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		"<unused>", test_v2_kp.pub, IO_STREAM_ENC_VERSION_1);
	o_stream_nsend(os_2, payload, sizeof(payload));

	if (os_2->stream_errno != 0)
		i_debug("error: %s", o_stream_get_error(os_2));

	test_assert(os_2->stream_errno == 0);
	test_assert(o_stream_finish(os_2) > 0);
	test_assert(os_2->stream_errno == 0);

	o_stream_unref(&os);
	o_stream_unref(&os_2);

	struct istream *is = test_istream_create_data(buf->data, buf->used);
	struct istream *is_2 = i_stream_create_decrypt(is, test_v2_kp.priv);

	size_t offset = 0;
	test_istream_set_allow_eof(is, FALSE);
	test_istream_set_size(is, 0);
	while(i_stream_read_data(is_2, &ptr, &siz, 0)>=0) {
		if (offset == buf->used)
			test_istream_set_allow_eof(is, TRUE);
		else
			test_istream_set_size(is, ++offset);

		test_assert_idx(pos + siz <= sizeof(payload), pos);
		if (pos + siz > sizeof(payload))
			break;
		test_assert_idx(siz == 0 ||
				memcmp(ptr, payload + pos, siz) == 0, pos);
		i_stream_skip(is_2, siz); pos += siz;
	}

	test_assert(is_2->stream_errno == 0);

	i_stream_unref(&is);
	i_stream_unref(&is_2);
	buffer_free(&buf);

	test_end();
}

static void test_write_read_v1_short(void)
{
	test_begin("test_write_read_v1_short");
	unsigned char payload[1];
	const unsigned char *ptr;
	size_t pos = 0, siz;
	random_fill(payload, 1);

	buffer_t *buf = buffer_create_dynamic(default_pool, 64);
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		"<unused>", test_v2_kp.pub, IO_STREAM_ENC_VERSION_1);
	o_stream_nsend(os_2, payload, sizeof(payload));

	if (os_2->stream_errno != 0)
		i_debug("error: %s", o_stream_get_error(os_2));

	test_assert(os_2->stream_errno == 0);
	test_assert(o_stream_finish(os_2) > 0);
	test_assert(os_2->stream_errno == 0);

	o_stream_unref(&os);
	o_stream_unref(&os_2);

	struct istream *is = test_istream_create_data(buf->data, buf->used);
	struct istream *is_2 = i_stream_create_decrypt(is, test_v2_kp.priv);

	size_t offset = 0;
	test_istream_set_allow_eof(is, FALSE);
	test_istream_set_size(is, 0);
	while(i_stream_read_data(is_2, &ptr, &siz, 0)>=0) {
		if (offset == buf->used)
			test_istream_set_allow_eof(is, TRUE);
		else
			test_istream_set_size(is, ++offset);

		test_assert_idx(pos + siz <= sizeof(payload), pos);
		if (siz > sizeof(payload) || pos + siz > sizeof(payload))
			break;
		test_assert_idx(siz == 0 ||
				memcmp(ptr, payload + pos, siz) == 0, pos);
		i_stream_skip(is_2, siz); pos += siz;
	}

	test_assert(is_2->stream_errno == 0);

	i_stream_unref(&is);
	i_stream_unref(&is_2);
	buffer_free(&buf);

	test_end();
}

static void test_write_read_v1_empty(void)
{
	const unsigned char *ptr;
	size_t siz;
	test_begin("test_write_read_v1_empty");
	buffer_t *buf = buffer_create_dynamic(default_pool, 64);
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		"<unused>", test_v1_kp.pub, IO_STREAM_ENC_VERSION_1);
	test_assert(o_stream_finish(os_2) > 0);
	if (os_2->stream_errno != 0)
		i_debug("error: %s", o_stream_get_error(os_2));

	o_stream_unref(&os);
	o_stream_unref(&os_2);
	/* this should've been enough */

	struct istream *is = test_istream_create_data(buf->data, buf->used);
	struct istream *is_2 = i_stream_create_decrypt(is, test_v1_kp.priv);

	/* read should not fail */
	test_istream_set_allow_eof(is, FALSE);
	test_istream_set_size(is, 0);
	size_t offset = 0;
	ssize_t ret;
	while ((ret = i_stream_read_data(is_2, &ptr, &siz, 0)) >= 0) {
		test_assert(ret == 0);
		if (offset == buf->used)
			test_istream_set_allow_eof(is, TRUE);
		else
			test_istream_set_size(is, ++offset);
	};

	test_assert(is_2->stream_errno == 0);
	if (is_2->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_2));
	i_stream_unref(&is);
	i_stream_unref(&is_2);
	buffer_free(&buf);
	test_end();
}

static void test_write_read_v2_real(const struct dcrypt_keypair *pair,
				    const char *kalg, const char *algo)
{
	test_begin(t_strdup_printf("test_write_read_v2(%s, %s)", kalg, algo));
	enum io_stream_encrypt_flags flags = 0;
	unsigned char payload[IO_BLOCK_SIZE*10] = {0};
	const unsigned char *ptr;
	size_t pos = 0, siz;
	random_fill(payload, IO_BLOCK_SIZE*10);
	if (strstr(algo, "-gcm") != NULL ||
	    strstr(algo, "-poly1305") != NULL)
		flags |= IO_STREAM_ENC_INTEGRITY_AEAD;
	else
		flags |= IO_STREAM_ENC_INTEGRITY_HMAC;
	buffer_t *buf = buffer_create_dynamic(default_pool, sizeof(payload));
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		algo, pair->pub,
		flags);
	o_stream_nsend(os_2, payload, sizeof(payload));
	test_assert(o_stream_finish(os_2) > 0);
	if (os_2->stream_errno != 0)
		i_debug("error: %s", o_stream_get_error(os_2));

	o_stream_unref(&os);
	o_stream_unref(&os_2);

	struct istream *is = test_istream_create_data(buf->data, buf->used);
	/* test regression where read fails due to incorrect behaviour
	   when buffer is full before going to decrypt code */
	i_stream_set_max_buffer_size(is, 8192);
	test_assert(i_stream_read(is) > 0);
	struct istream *is_2 = i_stream_create_decrypt(is, pair->priv);

	size_t offset = 0;
	test_istream_set_size(is, 0);
	test_istream_set_allow_eof(is, FALSE);
	while(i_stream_read_data(is_2, &ptr, &siz, 0)>=0) {
		if (offset == buf->used)
			test_istream_set_allow_eof(is, TRUE);
		else
			test_istream_set_size(is, ++offset);

		test_assert_idx(pos + siz <= sizeof(payload), pos);
		if (pos + siz > sizeof(payload)) break;
		test_assert_idx(siz == 0 ||
				memcmp(ptr, payload + pos, siz) == 0, pos);
		i_stream_skip(is_2, siz); pos += siz;
	}

	test_assert(is_2->stream_errno == 0);
	if (is_2->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_2));

	/* test seeking */
	for (size_t i = sizeof(payload)-100; i > 100; i -= 100) {
		i_stream_seek(is_2, i);
		test_assert_idx(i_stream_read_data(is_2, &ptr, &siz, 0) == 1, i);
		test_assert_idx(memcmp(ptr, payload + i, siz) == 0, i);
	}
	i_stream_seek(is_2, 0);
	test_assert(i_stream_read_data(is_2, &ptr, &siz, 0) == 1);
	test_assert(memcmp(ptr, payload, siz) == 0);

	i_stream_unref(&is);
	i_stream_unref(&is_2);
	buffer_free(&buf);
	test_end();
}

static void test_write_read_v2_short(const char *curve, const char *algo,
				     const struct dcrypt_keypair *kp);
static void test_write_read_v2_empty(const char *curve, const char *algo,
				     const struct dcrypt_keypair *kp);

static void test_write_read_v2_algos(const char *kalg, const struct dcrypt_keypair *pair)
{
	for (size_t i = 0; i < N_ELEMENTS(test_algos); i++) {
		test_write_read_v2_real(pair, kalg, test_algos[i]);
		test_write_read_v2_empty(kalg, test_algos[i], pair);
		test_write_read_v2_short(kalg, test_algos[i], pair);
	}

}

static void test_write_read_v2(void)
{
	test_write_read_v2_algos(SN_X9_62_prime256v1, &test_v2_kp);
}

#ifdef HAVE_X25519
static void test_write_read_v2_x25519(void)
{
	struct dcrypt_keypair pair;
	const char *error;
	bool ret = dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0,
					   SN_X25519, &error);
	if (!ret)
		i_fatal("%s", error);

	test_write_read_v2_algos(SN_X25519, &pair);
	dcrypt_keypair_unref(&pair);
}

static void test_write_read_v2_x448(void)
{
	struct dcrypt_keypair pair;
	const char *error;
	bool ret = dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0,
					   SN_X448, &error);
	if (!ret)
		i_fatal("%s", error);

	test_write_read_v2_algos(SN_X448, &pair);
	dcrypt_keypair_unref(&pair);
}
#endif

/* Whether the OpenSSL we're running against supports ML-KEM. This can't be
   decided at build time. */
static bool have_kem = FALSE;

static void test_kem_detect(void)
{
	struct dcrypt_keypair pair;
	const char *error;

	have_kem = dcrypt_keypair_generate(&pair, DCRYPT_KEY_KEM, 0,
					   DCRYPT_ML_KEM_512, &error);
	if (!have_kem) {
		i_info("ML-KEM not supported by OpenSSL, "
		       "skipping ML-KEM tests: %s", error);
		return;
	}
	dcrypt_keypair_unref(&pair);
}

static void test_write_read_v2_kem_curve(const char *curve)
{
	struct dcrypt_keypair pair;
	const char *error;
	bool ret = dcrypt_keypair_generate(&pair, DCRYPT_KEY_KEM, 0,
					   curve, &error);
	if (!ret)
		i_fatal("%s", error);

	test_write_read_v2_algos(curve, &pair);
	dcrypt_keypair_unref(&pair);
}

static void test_write_read_v2_kem(void)
{
	static const char *const curves[] = {
		DCRYPT_ML_KEM_512, DCRYPT_ML_KEM_768, DCRYPT_ML_KEM_1024
	};
	if (!have_kem)
		return;

	for (size_t i = 0; i < N_ELEMENTS(curves); i++) T_BEGIN {
		test_write_read_v2_kem_curve(curves[i]);
	} T_END;
}

static void test_write_read_v2_short(const char *curve, const char *algo,
				     const struct dcrypt_keypair *kp)
{
	test_begin(t_strdup_printf("test_write_read_v2_short(%s, %s)", curve, algo));
	enum io_stream_encrypt_flags flags = 0;
	unsigned char payload[1];
	const unsigned char *ptr;
	size_t pos = 0, siz;
	random_fill(payload, 1);
	if (strstr(algo, "-gcm") != NULL ||
	    strstr(algo, "-poly1305") != NULL)
		flags |= IO_STREAM_ENC_INTEGRITY_AEAD;
	else
		flags |= IO_STREAM_ENC_INTEGRITY_HMAC;
	buffer_t *buf = buffer_create_dynamic(default_pool, 64);
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		algo, kp->pub, flags);
	o_stream_nsend(os_2, payload, sizeof(payload));
	test_assert(o_stream_finish(os_2) > 0);
	if (os_2->stream_errno != 0)
		i_debug("error: %s", o_stream_get_error(os_2));

	o_stream_unref(&os);
	o_stream_unref(&os_2);

	struct istream *is = test_istream_create_data(buf->data, buf->used);
	struct istream *is_2 = i_stream_create_decrypt(is, kp->priv);

	size_t offset = 0;
	test_istream_set_allow_eof(is, FALSE);
	test_istream_set_size(is, 0);
	while(i_stream_read_data(is_2, &ptr, &siz, 0)>=0) {
		if (offset == buf->used)
			test_istream_set_allow_eof(is, TRUE);
		test_istream_set_size(is, ++offset);

		test_assert_idx(pos + siz <= sizeof(payload), pos);
		if (siz > sizeof(payload) || pos + siz > sizeof(payload))
			break;
		test_assert_idx(siz == 0 ||
				memcmp(ptr, payload + pos, siz) == 0, pos);
		i_stream_skip(is_2, siz); pos += siz;
	}

	test_assert(is_2->stream_errno == 0);
	if (is_2->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_2));

	i_stream_unref(&is);
	i_stream_unref(&is_2);
	buffer_free(&buf);

	test_end();
}

static void test_write_read_v2_empty(const char *curve, const char *algo,
				     const struct dcrypt_keypair *kp)
{
	const unsigned char *ptr;
	size_t siz;
	enum io_stream_encrypt_flags flags = 0;
	test_begin(t_strdup_printf("test_write_read_v2_empty(%s, %s)", curve, algo));
	if (strstr(algo, "-gcm") != NULL ||
	    strstr(algo, "-poly1305") != NULL)
		flags |= IO_STREAM_ENC_INTEGRITY_AEAD;
	else
		flags |= IO_STREAM_ENC_INTEGRITY_HMAC;
	buffer_t *buf = buffer_create_dynamic(default_pool, 64);
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_2 = o_stream_create_encrypt(os,
		algo, kp->pub, flags);
	test_assert(o_stream_finish(os_2) > 0);
	if (os_2->stream_errno != 0)
		i_debug("error: %s", o_stream_get_error(os_2));

	o_stream_unref(&os);
	o_stream_unref(&os_2);
	/* this should've been enough */

	struct istream *is = test_istream_create_data(buf->data, buf->used);
	struct istream *is_2 = i_stream_create_decrypt(is, kp->priv);

	/* read should not fail */
	size_t offset = 0;
	test_istream_set_allow_eof(is, FALSE);
	test_istream_set_size(is, 0);
	ssize_t ret;
	while ((ret = i_stream_read_data(is_2, &ptr, &siz, 0)) >= 0) {
		test_assert(ret == 0);
		if (offset == buf->used)
			test_istream_set_allow_eof(is, TRUE);
		test_istream_set_size(is, ++offset);
	};

	test_assert(is_2->stream_errno == 0);
	if (is_2->stream_errno != 0)
		i_debug("error: %s", i_stream_get_error(is_2));
	i_stream_unref(&is);
	i_stream_unref(&is_2);
	buffer_free(&buf);

	test_end();
}

static int
no_op_cb(const char *digest ATTR_UNUSED,
	 struct dcrypt_private_key **priv_key_r ATTR_UNUSED,
	 const char **error_r ATTR_UNUSED,
	 void *context ATTR_UNUSED)
{
	return 0;
}

static void test_read_0_to_400_byte_garbage(void)
{
	test_begin("test_read_0_to_100_byte_garbage");

	char data[512];
	memset(data, 0, sizeof(data));

	for (size_t s = 0; s <= 400; ++s) {
		struct istream *is = test_istream_create_data(data, s);
		struct istream *ds = i_stream_create_decrypt_callback(is,
				no_op_cb, NULL);
		test_istream_set_size(is, 0);
		test_istream_set_allow_eof(is, FALSE);
		ssize_t siz = 0;
		for (size_t offset = 0; offset <= s && siz == 0; offset++) {
			if (offset == s)
				test_istream_set_allow_eof(is, TRUE);
			test_istream_set_size(is, offset);
			siz = i_stream_read(ds);
		}
		test_assert_idx(siz < 0, s);
		i_stream_unref(&ds);
		i_stream_unref(&is);
	}

	test_end();
}

static void test_read_large_header(void)
{
	test_begin("test_read_large_header");

	struct istream *is =
		test_istream_create_data(IOSTREAM_CRYPT_MAGIC,
					 sizeof(IOSTREAM_CRYPT_MAGIC));
	struct istream *ds =
		i_stream_create_decrypt_callback(is, no_op_cb, NULL);
	test_istream_set_allow_eof(is, FALSE);
	test_istream_set_max_buffer_size(is, sizeof(IOSTREAM_CRYPT_MAGIC));

	test_assert(i_stream_read(ds) == -1);
	i_stream_unref(&ds);
	i_stream_unref(&is);

	test_end();
}

static void test_read_increment(void)
{
	test_begin("test_read_increment");

	ssize_t amt, total, i;

	struct istream *is_1 = i_stream_create_file(
		DCRYPT_SRC_DIR"/sample-v2.asc", IO_BLOCK_SIZE);
	struct istream *is_2 = i_stream_create_base64_decoder(is_1);
	i_stream_unref(&is_1);
	struct istream *is_3 = i_stream_create_decrypt(is_2, test_v2_kp.priv);
	i_stream_unref(&is_2);
	total = 0;
	i = 500;

	i_stream_set_max_buffer_size(is_3, i);
	while((amt = i_stream_read(is_3)) > 0) {
		total += amt;
		i_stream_set_max_buffer_size(is_3, ++i);
	}

	/* make sure snapshotting works: */
	i_stream_skip(is_3, 1);
	test_assert(i_stream_read(is_3) == -1);

	test_assert(total == 13534);
	test_assert(is_3->stream_errno == 0);
	test_assert(is_3->eof);

	i_stream_unref(&is_3);

        test_end();
}

static void test_read_garbage(void)
{
	test_begin("test_read_garbage");
	unsigned char buf[512];
	for (int i = 0; i < 5; i++) {
		random_fill(buf, sizeof(buf));
		memcpy(buf, IOSTREAM_CRYPT_MAGIC, sizeof(IOSTREAM_CRYPT_MAGIC));
		buf[sizeof(IOSTREAM_CRYPT_MAGIC)+1] = '\x02';
		struct istream *is = test_istream_create_data(buf, sizeof(buf));
		struct istream *ds = i_stream_create_decrypt_callback(is,
					no_op_cb, NULL);
		i_stream_unref(&is);
		test_assert(i_stream_read(ds) == -1);
		test_assert(ds->stream_errno == EIO ||
			    ds->stream_errno == EPIPE);
		i_stream_unref(&ds);
	}
	test_end();
}

static void test_free_keys()
{
	dcrypt_key_unref_private(&test_v1_kp.priv);
	dcrypt_key_unref_public(&test_v1_kp.pub);
	dcrypt_key_unref_private(&test_v2_kp.priv);
	dcrypt_key_unref_public(&test_v2_kp.pub);
}

static void
test_load_local_v2_kp(struct dcrypt_keypair *kp_r)
{
	const char *error;

	i_zero(kp_r);
	test_assert(dcrypt_key_load_private(&kp_r->priv, key_v2_priv,
					    NULL, NULL, &error));
	test_assert(dcrypt_key_load_public(&kp_r->pub, key_v2_pub, &error));
}

static buffer_t *
test_encrypt_bytes(const struct dcrypt_public_key *pub, const char *algo,
		   enum io_stream_encrypt_flags flags,
		   const unsigned char *payload, size_t payload_len)
{
	buffer_t *buf = buffer_create_dynamic(default_pool, payload_len + 256);
	struct ostream *os = o_stream_create_buffer(buf);
	struct ostream *os_enc = o_stream_create_encrypt(
		os, algo, (struct dcrypt_public_key *)pub, flags);

	o_stream_nsend(os_enc, payload, payload_len);
	test_assert(os_enc->stream_errno == 0);
	test_assert(o_stream_finish(os_enc) > 0);
	test_assert(os_enc->stream_errno == 0);
	o_stream_unref(&os);
	o_stream_unref(&os_enc);
	return buf;
}

static int
test_decrypt_stream_buf(const void *data, size_t size,
			struct dcrypt_private_key *priv_key,
			buffer_t *out, const char **error_r)
{
	struct istream *is = test_istream_create_data(data, size);
	struct istream *ds = priv_key != NULL ?
		i_stream_create_decrypt(is, priv_key) :
		i_stream_create_decrypt_callback(is, no_op_cb, NULL);
	const unsigned char *ptr;
	size_t avail;
	ssize_t ret;
	int stream_errno;

	i_stream_unref(&is);
	while ((ret = i_stream_read_more(ds, &ptr, &avail)) >= 0) {
		if (avail > 0) {
			if (out != NULL)
				buffer_append(out, ptr, avail);
			i_stream_skip(ds, avail);
		}
	}
	test_assert(ret == -1);
	stream_errno = ds->stream_errno;
	if (error_r != NULL)
		*error_r = t_strdup(i_stream_get_error(ds));
	i_stream_unref(&ds);
	return stream_errno;
}

static void
test_append_be32(buffer_t *buf, uint32_t val)
{
	uint32_t be = cpu32_to_be(val);
	buffer_append(buf, &be, sizeof(be));
}

static void test_v2_header_bounds_and_short_integrity_none(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[1] = { 0x42 };
	const char *error;

	test_begin("test_v2_header_bounds_and_short_integrity_none");
	test_load_local_v2_kp(&kp);

	/* Short v2 streams with INTEGRITY_NONE have total length < hdr_len + 17
	   and must decrypt cleanly. */
	static const char *const algos[] = {
		LN_aes_256_cbc"-"LN_sha256,
		LN_camellia_192_ofb128"-"LN_sha256,
	};
	for (size_t i = 0; i < N_ELEMENTS(algos); i++) {
		buffer_t *enc = test_encrypt_bytes(
			kp.pub, algos[i], IO_STREAM_ENC_INTEGRITY_NONE,
			payload, sizeof(payload));
		buffer_t *dec = t_buffer_create(16);

		test_assert_idx(test_decrypt_stream_buf(
			enc->data, enc->used, kp.priv, dec, &error) == 0, i);
		test_assert_idx(dec->used == sizeof(payload) &&
				memcmp(dec->data, payload, sizeof(payload)) == 0, i);
		buffer_free(&enc);
	}

	/* Regression for 1-byte heap over-read when mlen == 18 + hdr_len - 1
	   and header contents reference the last declared byte of hdr_len. */
	static const uint32_t oob_hdr_lens[] = { 20, 38 };
	for (size_t i = 0; i < N_ELEMENTS(oob_hdr_lens); i++) {
		buffer_t *oob = t_buffer_create(64);
		buffer_append(oob, IOSTREAM_CRYPT_MAGIC,
			      sizeof(IOSTREAM_CRYPT_MAGIC));
		buffer_append_c(oob, '\x02');
		test_append_be32(oob, IO_STREAM_ENC_INTEGRITY_NONE);
		test_append_be32(oob, oob_hdr_lens[i]);
		/* 11-byte valid aes-256-gcm OID */
		static const unsigned char aes_gcm_oid[] = {
			0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
			0x01, 0x2e
		};
		buffer_append(oob, aes_gcm_oid, sizeof(aes_gcm_oid));
		/* 8 bytes of a 9-byte OID so total size = 18 + 19 = 37 */
		static const unsigned char partial_oid[] = {
			0x06, 0x07, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03
		};
		buffer_append(oob, partial_oid, sizeof(partial_oid));
		test_assert_idx(oob->used == 37, i);
		test_assert_idx(test_decrypt_stream_buf(
			oob->data, oob->used, NULL, NULL, &error) == EPIPE, i);
	}

	/* Reject hdr_len smaller than the 18-byte fixed v2 prefix. */
	static const uint32_t bad_hdr_lens[] = { 0, 1, 17 };
	for (size_t i = 0; i < N_ELEMENTS(bad_hdr_lens); i++) {
		buffer_t *hdr = t_buffer_create(32);
		buffer_append(hdr, IOSTREAM_CRYPT_MAGIC,
			      sizeof(IOSTREAM_CRYPT_MAGIC));
		buffer_append_c(hdr, '\x02');
		test_append_be32(hdr, IO_STREAM_ENC_INTEGRITY_NONE);
		test_append_be32(hdr, bad_hdr_lens[i]);
		test_assert_idx(test_decrypt_stream_buf(
			hdr->data, hdr->used, NULL, NULL, &error) == EIO, i);
		test_assert_idx(strstr(error, "Invalid header length") != NULL, i);
	}

	dcrypt_keypair_unref(&kp);
	test_end();
}

static void test_v2_truncated_after_header_mac_required(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[32] = "authenticated-stream-payload-123";
	const char *error;

	test_begin("test_v2_truncated_after_header_mac_required");
	test_load_local_v2_kp(&kp);

	static const struct {
		const char *algo;
		enum io_stream_encrypt_flags flags;
	} cases[] = {
		{ LN_camellia_192_ofb128"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_HMAC },
		{ LN_aes_256_cbc"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_HMAC },
		{ LN_aes_256_gcm"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_AEAD },
	};

	for (size_t i = 0; i < N_ELEMENTS(cases); i++) {
		buffer_t *enc = test_encrypt_bytes(kp.pub, cases[i].algo,
						   cases[i].flags,
						   payload, sizeof(payload));
		uint32_t hdr_len = be32_to_cpu_unaligned(
			CONST_PTR_OFFSET(enc->data,
					 sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4));
		test_assert_idx(hdr_len < enc->used, i);

		/* Deliver only the header first (no EOF), then signal EOF
		   with zero body/footer bytes: must fail with EIO, never EOF
		   with stream_errno == 0. */
		struct istream *is = test_istream_create_data(enc->data, hdr_len);
		struct istream *ds = i_stream_create_decrypt(is, kp.priv);
		test_istream_set_allow_eof(is, FALSE);
		test_istream_set_size(is, hdr_len);
		test_assert_idx(i_stream_read(ds) == 0, i);
		test_istream_set_allow_eof(is, TRUE);
		test_assert_idx(i_stream_read(ds) == -1, i);
		test_assert_idx(ds->stream_errno == EIO, i);
		test_assert_idx(strstr(i_stream_get_error(ds),
				       "footer is longer than data") != NULL, i);
		i_stream_unref(&ds);
		i_stream_unref(&is);

		/* Also verify immediate EOF at hdr_len fails with EIO. */
		test_assert_idx(test_decrypt_stream_buf(
			enc->data, hdr_len, kp.priv, NULL, &error) == EIO, i);

		/* Also verify a blocking stream truncated at hdr_len fails with EIO. */
		struct istream *bis = i_stream_create_from_data(enc->data, hdr_len);
		struct istream *bds = i_stream_create_decrypt(bis, kp.priv);
		test_assert_idx(i_stream_read(bds) == -1, i);
		test_assert_idx(bds->stream_errno == EIO, i);
		i_stream_unref(&bds);
		i_stream_unref(&bis);
		buffer_free(&enc);
	}

	/* Verify a parent buffer smaller than or equal to the 32-byte HMAC
	   footer fails cleanly on the first read instead of looping forever. */
	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_cbc"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_HMAC,
					   payload, sizeof(payload));
	uint32_t hdr_len = be32_to_cpu_unaligned(
		CONST_PTR_OFFSET(enc->data,
				 sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4));
	static const size_t tiny_bufs[] = { 16, 32 };
	for (size_t i = 0; i < N_ELEMENTS(tiny_bufs); i++) {
		struct istream *is = test_istream_create_data(enc->data, enc->used);
		struct istream *ds = i_stream_create_decrypt(is, kp.priv);
		test_istream_set_allow_eof(is, FALSE);
		test_istream_set_size(is, hdr_len);
		test_assert_idx(i_stream_read(ds) == 0, i);
		test_istream_set_max_buffer_size(is, tiny_bufs[i]);
		test_istream_set_size(is, enc->used);
		test_assert_idx(i_stream_read(ds) == -1, i);
		test_assert_idx(ds->stream_errno == EIO, i);
		test_assert_idx(strstr(i_stream_get_error(ds),
				       "input buffer too small for footer") != NULL,
				i);
		i_stream_unref(&ds);
		i_stream_unref(&is);
	}

	buffer_free(&enc);
	dcrypt_keypair_unref(&kp);
	test_end();
}

static void test_v2_prefilled_parent_and_incremental_feed(void)
{
	struct dcrypt_keypair kp;
	unsigned char big_payload[1024];

	test_begin("test_v2_prefilled_parent_and_incremental_feed");
	test_load_local_v2_kp(&kp);
	random_fill(big_payload, sizeof(big_payload));

	/* Pre-filled parent stream (like mail_crypt_is_stream_encrypted()):
	   parent already read up to max_buffer_size so the first read inside
	   i_stream_decrypt_read() returns -2. After skipping the header,
	   decryption must reset the stale -2 and decrypt cleanly. */
	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_cbc"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_HMAC,
					   big_payload, sizeof(big_payload));
	uint32_t hdr_len = be32_to_cpu_unaligned(
		CONST_PTR_OFFSET(enc->data,
				 sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4));
	const size_t extra_sizes[] = { 0, 16, 20, 32 };
	for (size_t i = 0; i < N_ELEMENTS(extra_sizes); i++) {
		size_t buf_size = hdr_len + extra_sizes[i];
		struct istream *is = test_istream_create_data(enc->data, enc->used);
		test_istream_set_max_buffer_size(is, buf_size);
		test_assert_idx(i_stream_read(is) == (ssize_t)buf_size, i);

		struct istream *ds = i_stream_create_decrypt(is, kp.priv);
		buffer_t *dec = t_buffer_create(sizeof(big_payload));
		const unsigned char *ptr;
		size_t avail;
		ssize_t ret;

		i_stream_unref(&is);
		while ((ret = i_stream_read_more(ds, &ptr, &avail)) > 0) {
			buffer_append(dec, ptr, avail);
			i_stream_skip(ds, avail);
		}
		test_assert_idx(ret == -1, i);
		test_assert_idx(ds->stream_errno == 0, i);
		test_assert_idx(dec->used == sizeof(big_payload) &&
				memcmp(dec->data, big_payload,
				       sizeof(big_payload)) == 0, i);
		i_stream_unref(&ds);
	}
	buffer_free(&enc);

	/* 1-byte incremental feeding across all integrity modes and edge
	   payload sizes (0, 1, 15, 16, 17, 32 bytes), including OFB stream
	   cipher with INTEGRITY_NONE where 0-byte payload produces 0 bytes
	   of ciphertext after hdr_len. */
	static const struct {
		const char *algo;
		enum io_stream_encrypt_flags flags;
	} modes[] = {
		{ LN_aes_256_gcm"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_AEAD },
		{ LN_aes_256_cbc"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_HMAC },
		{ LN_aes_256_cbc"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_NONE },
		{ LN_camellia_192_ofb128"-"LN_sha256, IO_STREAM_ENC_INTEGRITY_NONE },
	};
	static const size_t lens[] = { 1, 15, 16, 17, 32 };

	for (size_t m = 0; m < N_ELEMENTS(modes); m++) {
		for (size_t l = 0; l < N_ELEMENTS(lens); l++) {
			size_t idx = m * N_ELEMENTS(lens) + l;
			buffer_t *ebuf = test_encrypt_bytes(
				kp.pub, modes[m].algo, modes[m].flags,
				big_payload, lens[l]);
			struct istream *is =
				test_istream_create_data(ebuf->data, ebuf->used);
			struct istream *ds = i_stream_create_decrypt(is, kp.priv);
			buffer_t *dec = t_buffer_create(lens[l]);
			const unsigned char *ptr;
			size_t avail;
			ssize_t ret = 0;

			test_istream_set_allow_eof(is, FALSE);
			for (size_t s = 1; s <= ebuf->used; s++) {
				test_istream_set_size(is, s);
				if (s == ebuf->used)
					test_istream_set_allow_eof(is, TRUE);
				while ((ret = i_stream_read_more(ds, &ptr, &avail)) > 0) {
					buffer_append(dec, ptr, avail);
					i_stream_skip(ds, avail);
				}
				if (s < ebuf->used)
					test_assert_idx(ret == 0, idx);
			}
			test_assert_idx(ret == -1, idx);
			test_assert_idx(ds->stream_errno == 0, idx);
			test_assert_idx(dec->used == lens[l] &&
					memcmp(dec->data, big_payload,
					       lens[l]) == 0, idx);
			i_stream_unref(&ds);
			i_stream_unref(&is);
			buffer_free(&ebuf);
		}
	}

	/* Genuine 0-byte ciphertext immediately after hdr_len (OFB stream
	   cipher with INTEGRITY_NONE): 1-byte incremental feeding must reach
	   clean EOF with 0 decrypted bytes and no 0-byte EVP update call. */
	buffer_t *ofb = test_encrypt_bytes(
		kp.pub, LN_camellia_192_ofb128"-"LN_sha256,
		IO_STREAM_ENC_INTEGRITY_NONE, big_payload, 1);
	uint32_t ofb_hdr_len = be32_to_cpu_unaligned(
		CONST_PTR_OFFSET(ofb->data,
				 sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4));
	test_assert(ofb_hdr_len < ofb->used);
	struct istream *is0 = test_istream_create_data(ofb->data, ofb_hdr_len);
	struct istream *ds0 = i_stream_create_decrypt(is0, kp.priv);
	const unsigned char *ptr0;
	size_t avail0;
	ssize_t ret0 = 0;
	test_istream_set_allow_eof(is0, FALSE);
	for (size_t s = 1; s <= ofb_hdr_len; s++) {
		test_istream_set_size(is0, s);
		if (s == ofb_hdr_len)
			test_istream_set_allow_eof(is0, TRUE);
		ret0 = i_stream_read_more(ds0, &ptr0, &avail0);
		if (s < ofb_hdr_len)
			test_assert(ret0 == 0);
	}
	test_assert(ret0 == -1);
	test_assert(ds0->stream_errno == 0);
	i_stream_unref(&ds0);
	i_stream_unref(&is0);
	buffer_free(&ofb);

	dcrypt_keypair_unref(&kp);
	test_end();
}

static void test_v2_header_invalid_der(void)
{
	const char *error;

	test_begin("test_v2_header_invalid_der");

	static const struct {
		const unsigned char bytes[8];
		size_t len;
		int expected_errno;
	} der_cases[] = {
		/* Wrong tag (NULL instead of OID) */
		{ { 0x05, 0x00 }, 2, EIO },
		/* Indefinite length (forbidden in DER) */
		{ { 0x06, 0x80, 0x00 }, 3, EIO },
		/* Excessive length-of-length (> 4 octets) */
		{ { 0x06, 0x85, 0x01, 0x00, 0x00, 0x00, 0x01 }, 7, EIO },
		/* Non-minimal DER length with leading zero */
		{ { 0x06, 0x81, 0x00, 0x01 }, 4, EIO },
		/* Non-minimal DER length (< 128 in long form) */
		{ { 0x06, 0x81, 0x03, 0x2a, 0x03, 0x04 }, 6, EIO },
		/* Truncated long-form length octets */
		{ { 0x06, 0x82, 0x01 }, 3, EPIPE },
	};

	for (size_t i = 0; i < N_ELEMENTS(der_cases); i++) {
		buffer_t *hdr = t_buffer_create(64);
		uint32_t total = (uint32_t)(sizeof(IOSTREAM_CRYPT_MAGIC) + 1 +
					    4 + 4 + der_cases[i].len);
		buffer_append(hdr, IOSTREAM_CRYPT_MAGIC,
			      sizeof(IOSTREAM_CRYPT_MAGIC));
		buffer_append_c(hdr, '\x02');
		test_append_be32(hdr, IO_STREAM_ENC_INTEGRITY_NONE);
		test_append_be32(hdr, total);
		buffer_append(hdr, der_cases[i].bytes, der_cases[i].len);

		test_assert_idx(test_decrypt_stream_buf(
			hdr->data, hdr->used, NULL, NULL, &error) ==
			der_cases[i].expected_errno, i);
		if (der_cases[i].expected_errno == EIO)
			test_assert_idx(strstr(error, "invalid cipher OID") != NULL, i);
	}

	/* Also verify invalid MAC OID after a valid cipher OID formats cleanly
	   without passing NULL to %s. */
	static const unsigned char aes_gcm_oid[] = {
		0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e
	};
	static const unsigned char bad_mac_oid[] = { 0x06, 0x80, 0x00 };
	buffer_t *hdr = t_buffer_create(64);
	uint32_t total = (uint32_t)(sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4 + 4 +
				    sizeof(aes_gcm_oid) + sizeof(bad_mac_oid));
	buffer_append(hdr, IOSTREAM_CRYPT_MAGIC, sizeof(IOSTREAM_CRYPT_MAGIC));
	buffer_append_c(hdr, '\x02');
	test_append_be32(hdr, IO_STREAM_ENC_INTEGRITY_NONE);
	test_append_be32(hdr, total);
	buffer_append(hdr, aes_gcm_oid, sizeof(aes_gcm_oid));
	buffer_append(hdr, bad_mac_oid, sizeof(bad_mac_oid));
	test_assert(test_decrypt_stream_buf(hdr->data, hdr->used, NULL, NULL,
					    &error) == EIO);
	test_assert(strstr(error, "invalid MAC OID") != NULL);

	test_end();
}

static int
null_key_cb(const char *digest ATTR_UNUSED,
	    struct dcrypt_private_key **priv_key_r,
	    const char **error_r ATTR_UNUSED,
	    void *context ATTR_UNUSED)
{
	*priv_key_r = NULL;
	return 1;
}

static void test_v1_header_bounds_and_key_id(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[32] = "v1-header-bounds-test-payload-01";
	const char *error;

	test_begin("test_v1_header_bounds_and_key_id");
	test_load_local_v2_kp(&kp);

	buffer_t *enc = test_encrypt_bytes(kp.pub, "<unused>",
					   IO_STREAM_ENC_VERSION_1,
					   payload, sizeof(payload));

	/* Shorten keydata_len to 10 bytes: TLV parsing must not read past
	   keydata_len into the remaining header/ciphertext bytes. */
	buffer_t *short_kd = buffer_create_dynamic(default_pool, enc->used);
	buffer_append(short_kd, enc->data, enc->used);
	unsigned char *w = buffer_get_modifiable_data(short_kd, NULL);
	uint16_t tiny_kdlen = cpu16_to_be(10);
	memcpy(w + sizeof(IOSTREAM_CRYPT_MAGIC) + 1, &tiny_kdlen, sizeof(tiny_kdlen));
	int err = test_decrypt_stream_buf(short_kd->data, short_kd->used,
					  kp.priv, NULL, &error);
	test_assert(err == EIO || err == EPIPE);
	buffer_free(&short_kd);

	/* Replace the 32-byte public key digest TLV with a 1-byte prefix of the
	   real digest: must be rejected instead of prefix-matching. */
	const unsigned char *raw = enc->data;
	size_t pos = sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 2;
	uint16_t eph_len = be16_to_cpu_unaligned(raw + pos);
	size_t digest_off = pos + 2 + eph_len;
	uint16_t digest_len = be16_to_cpu_unaligned(raw + digest_off);
	test_assert(digest_len == 32);

	buffer_t *prefix_id = buffer_create_dynamic(default_pool, enc->used);
	uint16_t orig_kdlen = be16_to_cpu_unaligned(
		raw + sizeof(IOSTREAM_CRYPT_MAGIC) + 1);
	uint16_t new_kdlen = cpu16_to_be((uint16_t)(orig_kdlen - (digest_len - 1)));
	uint16_t one = cpu16_to_be(1);

	buffer_append(prefix_id, raw, sizeof(IOSTREAM_CRYPT_MAGIC) + 1);
	buffer_append(prefix_id, &new_kdlen, sizeof(new_kdlen));
	buffer_append(prefix_id, raw + pos, digest_off - pos);
	buffer_append(prefix_id, &one, sizeof(one));
	buffer_append(prefix_id, raw + digest_off + 2, 1);
	buffer_append(prefix_id, raw + digest_off + 2 + digest_len,
		      enc->used - (digest_off + 2 + digest_len));

	test_assert(test_decrypt_stream_buf(prefix_id->data, prefix_id->used,
					    kp.priv, NULL, &error) == EIO);
	test_assert(strstr(error, "Private key not available") != NULL);

	/* Key callback returning > 0 with NULL priv_key must fail cleanly. */
	struct istream *is = test_istream_create_data(enc->data, enc->used);
	struct istream *ds = i_stream_create_decrypt_callback(is, null_key_cb, NULL);
	i_stream_unref(&is);
	test_assert(i_stream_read(ds) == -1);
	test_assert(ds->stream_errno == EIO);
	test_assert(strstr(i_stream_get_error(ds), "Private key not available") != NULL);
	i_stream_unref(&ds);

	buffer_free(&prefix_id);
	buffer_free(&enc);
	dcrypt_keypair_unref(&kp);
	test_end();
}

static void
test_v2_find_header_offsets(const buffer_t *buf, size_t *rounds_off_r,
			    size_t *kdlen_off_r, uint32_t *hdr_len_r)
{
	const unsigned char *p = buf->data;
	size_t off = sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4;

	test_assert(buf->used >= off + 4);
	*hdr_len_r = be32_to_cpu_unaligned(p + off);
	off += 4;
	/* skip cipher OID and MAC OID (both short-form DER) */
	for (unsigned int i = 0; i < 2; i++) {
		test_assert(off + 2 <= buf->used);
		test_assert(p[off] == 0x06 && (p[off + 1] & 0x80) == 0);
		off += 2 + p[off + 1];
	}
	*rounds_off_r = off;
	*kdlen_off_r = off + 4;
	test_assert(*kdlen_off_r + 4 <= buf->used);
}

static void test_v2_header_kdlen_and_flags(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[1] = { 0x42 };
	const char *error;

	test_begin("test_v2_header_kdlen_and_flags");
	test_load_local_v2_kp(&kp);

	/* Reject kdlen larger than remaining header bytes. */
	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_cbc"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_HMAC,
					   payload, sizeof(payload));
	size_t rounds_off, kdlen_off;
	uint32_t hdr_len;
	test_v2_find_header_offsets(enc, &rounds_off, &kdlen_off, &hdr_len);
	unsigned char *w = buffer_get_modifiable_data(enc, NULL);
	uint32_t orig_kdlen = be32_to_cpu_unaligned(w + kdlen_off);
	uint32_t big_kdlen = cpu32_to_be(orig_kdlen + 4);
	memcpy(w + kdlen_off, &big_kdlen, sizeof(big_kdlen));
	test_assert(test_decrypt_stream_buf(enc->data, enc->used, kp.priv,
					    NULL, &error) == EPIPE);
	buffer_free(&enc);

	/* Conflicting integrity flags must be rejected cleanly. */
	static const uint32_t bad_flags[] = {
		IO_STREAM_ENC_INTEGRITY_HMAC | IO_STREAM_ENC_INTEGRITY_AEAD,
		IO_STREAM_ENC_INTEGRITY_NONE | IO_STREAM_ENC_INTEGRITY_HMAC,
		IO_STREAM_ENC_INTEGRITY_NONE | IO_STREAM_ENC_INTEGRITY_AEAD,
	};
	for (size_t i = 0; i < N_ELEMENTS(bad_flags); i++) {
		buffer_t *hdr = t_buffer_create(32);
		buffer_append(hdr, IOSTREAM_CRYPT_MAGIC,
			      sizeof(IOSTREAM_CRYPT_MAGIC));
		buffer_append_c(hdr, '\x02');
		test_append_be32(hdr, bad_flags[i]);
		test_append_be32(hdr, (uint32_t)(sizeof(IOSTREAM_CRYPT_MAGIC) + 10));
		buffer_append_c(hdr, '\0');
		test_assert_idx(test_decrypt_stream_buf(
			hdr->data, hdr->used, NULL, NULL, &error) == EIO, i);
		test_assert_idx(strstr(error, "conflicting integrity flags") != NULL, i);
	}

	dcrypt_keypair_unref(&kp);
	test_end();
}

static void test_v2_header_zero_iv_cipher(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[32] = "0123456789abcdef0123456789abcdef";
	const char *error;

	test_begin("test_v2_header_zero_iv_cipher");
	test_load_local_v2_kp(&kp);

	/* aes-256-ecb has iv_length == 0; decryption must not panic in i_malloc(0). */
	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_ecb"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_HMAC,
					   payload, sizeof(payload));
	buffer_t *dec = t_buffer_create(sizeof(payload));

	test_assert(test_decrypt_stream_buf(enc->data, enc->used, kp.priv,
					    dec, &error) == 0);
	test_assert(dec->used == sizeof(payload) &&
		    memcmp(dec->data, payload, sizeof(payload)) == 0);

	buffer_free(&enc);
	dcrypt_keypair_unref(&kp);
	test_end();
}

struct multi_key_cb_ctx {
	struct dcrypt_private_key *priv_key;
	const char *expected_digest;
	unsigned int calls;
};

static int
multi_key_lookup_cb(const char *digest, struct dcrypt_private_key **priv_key_r,
		    const char **error_r ATTR_UNUSED, void *context)
{
	struct multi_key_cb_ctx *ctx = context;

	ctx->calls++;
	if (strcmp(digest, ctx->expected_digest) == 0) {
		dcrypt_key_ref_private(ctx->priv_key);
		*priv_key_r = ctx->priv_key;
		return 1;
	}
	return 0;
}

static void test_v2_header_multi_key(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[24] = "multi-key-header-payload";
	const char *error;

	test_begin("test_v2_header_multi_key");
	test_load_local_v2_kp(&kp);

	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_gcm"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_AEAD,
					   payload, sizeof(payload));
	size_t rounds_off, kdlen_off;
	uint32_t orig_hdr_len;
	test_v2_find_header_offsets(enc, &rounds_off, &kdlen_off, &orig_hdr_len);

	const unsigned char *raw = enc->data;
	size_t kd_start = kdlen_off + 4;
	uint32_t orig_kdlen = be32_to_cpu_unaligned(raw + kdlen_off);
	test_assert(kd_start + orig_kdlen == orig_hdr_len);
	test_assert(raw[kd_start] == 1);

	/* Locate the boundary between the single key entry and ekhash. */
	size_t p = kd_start + 1 + 1 + 32;
	uint32_t ep_len = be32_to_cpu_unaligned(raw + p);
	p += 4 + ep_len;
	uint32_t ek_len = be32_to_cpu_unaligned(raw + p);
	p += 4 + ek_len;
	size_t real_entry_off = kd_start + 1;
	size_t real_entry_len = p - real_entry_off;
	size_t ekhash_off = p;
	size_t ekhash_total_len = orig_hdr_len - ekhash_off;

	/* Build a synthetic non-matching key entry (ktype=EC, 32-byte dummy
	   digest, 5-byte dummy ephemeral key, 7-byte dummy encrypted key). */
	buffer_t *dummy = t_buffer_create(64);
	buffer_append_c(dummy, (unsigned char)DCRYPT_KEY_EC);
	unsigned char dummy_digest[32];
	memset(dummy_digest, 0xaa, sizeof(dummy_digest));
	buffer_append(dummy, dummy_digest, sizeof(dummy_digest));
	test_append_be32(dummy, 5);
	buffer_append(dummy, "ephem", 5);
	test_append_be32(dummy, 7);
	buffer_append(dummy, "enckey!", 7);

	buffer_t *kp_digest = t_buffer_create(32);
	test_assert(dcrypt_key_id_private(kp.priv, "sha256", kp_digest, &error));
	const char *kp_digest_hex = binary_to_hex(kp_digest->data, kp_digest->used);

	/* Test both orders: [dummy, real] and [real, dummy]. */
	for (unsigned int real_first = 0; real_first < 2; real_first++) {
		buffer_t *multi = buffer_create_dynamic(default_pool, enc->used + dummy->used);
		uint32_t new_kdlen = orig_kdlen + (uint32_t)dummy->used;
		uint32_t new_hdr_len = orig_hdr_len + (uint32_t)dummy->used;

		buffer_append(multi, raw, kdlen_off);
		test_append_be32(multi, new_kdlen);
		buffer_append_c(multi, 2); /* 2 keys */
		if (real_first != 0) {
			buffer_append(multi, raw + real_entry_off, real_entry_len);
			buffer_append(multi, dummy->data, dummy->used);
		} else {
			buffer_append(multi, dummy->data, dummy->used);
			buffer_append(multi, raw + real_entry_off, real_entry_len);
		}
		buffer_append(multi, raw + ekhash_off, ekhash_total_len);
		buffer_append(multi, raw + orig_hdr_len, enc->used - orig_hdr_len);

		unsigned char *mw = buffer_get_modifiable_data(multi, NULL);
		uint32_t be_hdr_len = cpu32_to_be(new_hdr_len);
		memcpy(mw + sizeof(IOSTREAM_CRYPT_MAGIC) + 1 + 4,
		       &be_hdr_len, sizeof(be_hdr_len));

		/* Direct private key */
		buffer_t *dec = t_buffer_create(sizeof(payload));
		test_assert_idx(test_decrypt_stream_buf(
			multi->data, multi->used, kp.priv, dec, &error) == 0,
			real_first);
		test_assert_idx(dec->used == sizeof(payload) &&
				memcmp(dec->data, payload, sizeof(payload)) == 0,
				real_first);

		/* Key lookup callback */
		struct multi_key_cb_ctx cb_ctx = {
			.priv_key = kp.priv,
			.expected_digest = kp_digest_hex,
		};
		struct istream *is = test_istream_create_data(multi->data, multi->used);
		struct istream *ds = i_stream_create_decrypt_callback(
			is, multi_key_lookup_cb, &cb_ctx);
		const unsigned char *ptr;
		size_t avail;
		buffer_set_used_size(dec, 0);
		i_stream_unref(&is);
		while (i_stream_read_more(ds, &ptr, &avail) > 0) {
			buffer_append(dec, ptr, avail);
			i_stream_skip(ds, avail);
		}
		test_assert_idx(ds->stream_errno == 0, real_first);
		test_assert_idx(cb_ctx.calls == (real_first != 0 ? 1 : 2), real_first);
		test_assert_idx(dec->used == sizeof(payload) &&
				memcmp(dec->data, payload, sizeof(payload)) == 0,
				real_first);
		i_stream_unref(&ds);
		buffer_free(&multi);
	}

	/* Key callback returning > 0 with NULL priv_key must fail cleanly. */
	struct istream *is = test_istream_create_data(enc->data, enc->used);
	struct istream *ds = i_stream_create_decrypt_callback(is, null_key_cb, NULL);
	i_stream_unref(&is);
	test_assert(i_stream_read(ds) == -1);
	test_assert(ds->stream_errno == EIO);
	test_assert(strstr(i_stream_get_error(ds), "Private key not available") != NULL);
	i_stream_unref(&ds);

	buffer_free(&enc);
	dcrypt_keypair_unref(&kp);
	test_end();
}

static void test_v2_header_invalid_rounds(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[16] = "test-rounds-data";
	const char *error;

	test_begin("test_v2_header_invalid_rounds");
	test_load_local_v2_kp(&kp);

	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_gcm"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_AEAD,
					   payload, sizeof(payload));
	size_t rounds_off, kdlen_off;
	uint32_t hdr_len;
	test_v2_find_header_offsets(enc, &rounds_off, &kdlen_off, &hdr_len);

	static const uint32_t bad_rounds[] = {
		0,
		DCRYPT_MAX_PBKDF2_ROUNDS + 1,
		UINT32_MAX,
	};
	for (size_t i = 0; i < N_ELEMENTS(bad_rounds); i++) {
		unsigned char *w = buffer_get_modifiable_data(enc, NULL);
		uint32_t be_rounds = cpu32_to_be(bad_rounds[i]);
		memcpy(w + rounds_off, &be_rounds, sizeof(be_rounds));

		test_assert_idx(test_decrypt_stream_buf(
			enc->data, enc->used, kp.priv, NULL, &error) == EIO, i);
		test_assert_idx(strstr(error, "invalid PBKDF2 rounds") != NULL, i);
	}

	/* Verify OWASP-compliant 600,000, 1,000,000, and max-cap rounds pass
	   the header rounds check without triggering PBKDF2 work (no_op_cb
	   fails with "no private key available" after the rounds validation). */
	static const uint32_t ok_rounds[] = {
		600000,
		1000000,
		DCRYPT_MAX_PBKDF2_ROUNDS,
	};
	for (size_t i = 0; i < N_ELEMENTS(ok_rounds); i++) {
		unsigned char *w = buffer_get_modifiable_data(enc, NULL);
		uint32_t be_rounds = cpu32_to_be(ok_rounds[i]);
		memcpy(w + rounds_off, &be_rounds, sizeof(be_rounds));
		test_assert_idx(test_decrypt_stream_buf(
			enc->data, enc->used, NULL, NULL, &error) == EIO, i);
		test_assert_idx(strstr(error, "invalid PBKDF2 rounds") == NULL, i);
		test_assert_idx(strstr(error, "no private key available") != NULL, i);
	}

	buffer_free(&enc);
	dcrypt_keypair_unref(&kp);
	test_end();
}

static void test_sym_encrypt_decrypt_roundtrip(void)
{
	struct dcrypt_context_symmetric *enc_ctx, *dec_ctx;
	unsigned char key[32], iv[16], payload[128];
	const char *error;

	test_begin("test_sym_encrypt_decrypt_roundtrip");
	random_fill(key, sizeof(key));
	random_fill(iv, sizeof(iv));
	random_fill(payload, sizeof(payload));

	test_assert(dcrypt_ctx_sym_create(LN_aes_256_cbc, DCRYPT_MODE_ENCRYPT,
					  &enc_ctx, &error));
	dcrypt_ctx_sym_set_key(enc_ctx, key, sizeof(key));
	dcrypt_ctx_sym_set_iv(enc_ctx, iv, sizeof(iv));

	buffer_t *ct = buffer_create_dynamic(default_pool, 256);
	struct ostream *os = o_stream_create_buffer(ct);
	struct ostream *os_sym = o_stream_create_sym_encrypt(os, enc_ctx);
	o_stream_nsend(os_sym, payload, sizeof(payload));
	test_assert(os_sym->stream_errno == 0);
	test_assert(o_stream_finish(os_sym) > 0);
	test_assert(os_sym->stream_errno == 0);
	o_stream_unref(&os);
	o_stream_unref(&os_sym);

	test_assert(dcrypt_ctx_sym_create(LN_aes_256_cbc, DCRYPT_MODE_DECRYPT,
					  &dec_ctx, &error));
	dcrypt_ctx_sym_set_key(dec_ctx, key, sizeof(key));
	dcrypt_ctx_sym_set_iv(dec_ctx, iv, sizeof(iv));

	struct istream *is = test_istream_create_data(ct->data, ct->used);
	struct istream *ds = i_stream_create_sym_decrypt(is, dec_ctx);
	buffer_t *dec = t_buffer_create(sizeof(payload));
	const unsigned char *ptr;
	size_t avail;

	i_stream_unref(&is);
	while (i_stream_read_more(ds, &ptr, &avail) > 0) {
		buffer_append(dec, ptr, avail);
		i_stream_skip(ds, avail);
	}
	test_assert(ds->stream_errno == 0);
	test_assert(dec->used == sizeof(payload) &&
		    memcmp(dec->data, payload, sizeof(payload)) == 0);

	i_stream_unref(&ds);
	buffer_free(&ct);
	test_end();
}

static void test_v2_non_aead_cipher_with_aead_flag(void)
{
	struct dcrypt_keypair kp;
	const unsigned char payload[16] = "0123456789abcdef";
	const char *error;

	test_begin("test_v2_non_aead_cipher_with_aead_flag");
	test_load_local_v2_kp(&kp);

	/* Non-AEAD cipher combined with AEAD integrity flag must fail cleanly
	   during symmetric init rather than passing NULL output to OpenSSL. */
	buffer_t *enc = test_encrypt_bytes(kp.pub, LN_aes_256_cbc"-"LN_sha256,
					   IO_STREAM_ENC_INTEGRITY_HMAC,
					   payload, sizeof(payload));
	unsigned char *w = buffer_get_modifiable_data(enc, NULL);
	uint32_t aead_flag = cpu32_to_be(IO_STREAM_ENC_INTEGRITY_AEAD);
	memcpy(w + sizeof(IOSTREAM_CRYPT_MAGIC) + 1, &aead_flag, sizeof(aead_flag));
	test_assert(test_decrypt_stream_buf(enc->data, enc->used, kp.priv,
					    NULL, &error) == EIO);
	test_assert(strstr(error, "AEAD") != NULL);

	buffer_free(&enc);
	dcrypt_keypair_unref(&kp);
	test_end();
}

/* test which module dir to use */
static const char *get_module_dir(void)
{
	struct stat st;

	if (stat("libdcrypt_openssl.so", &st) == 0)
		return ".";
	else if (stat(".libs/libdcrypt_openssl.so", &st) == 0)
		return ".libs";
	else
		i_fatal("Cannot find local libdcrypt_openssl.so");
}

int main(void)
{
	struct dcrypt_settings set = {
		.module_dir = get_module_dir(),
	};
	const char *error;

	if (!dcrypt_initialize(NULL, &set, &error)) {
		i_error("No functional dcrypt backend found - "
			"skipping tests: %s", error);
		return 0;
	}

	test_assert(dcrypt_key_load_private(&test_v1_kp.priv, key_v1_priv,
					    NULL, NULL, &error));
	test_assert(dcrypt_key_load_public(&test_v1_kp.pub, key_v1_pub, &error));
	test_assert(dcrypt_key_load_private(&test_v2_kp.priv, key_v2_priv,
					    NULL, NULL, &error));
	test_assert(dcrypt_key_load_public(&test_v2_kp.pub, key_v2_pub, &error));

	static void (*const test_functions[])(void) = {
		test_static_v1_input,
		test_static_v1_input_short,
		test_static_v2_input,
		test_read_increment,
		test_write_read_v1,
		test_write_read_v1_short,
		test_write_read_v1_empty,
		test_write_read_v2,
#ifdef HAVE_X25519
		test_write_read_v2_x448,
		test_write_read_v2_x25519,
#endif
		test_write_read_v2_kem,
		test_free_keys,
		test_read_0_to_400_byte_garbage,
		test_read_large_header,
		test_read_garbage,
		test_v2_header_bounds_and_short_integrity_none,
		test_v2_truncated_after_header_mac_required,
		test_v2_prefilled_parent_and_incremental_feed,
		test_v2_header_invalid_der,
		test_v1_header_bounds_and_key_id,
		test_v2_header_kdlen_and_flags,
		test_v2_header_zero_iv_cipher,
		test_v2_header_multi_key,
		test_v2_header_invalid_rounds,
		test_sym_encrypt_decrypt_roundtrip,
		test_v2_non_aead_cipher_with_aead_flag,
		NULL
	};

	test_kem_detect();

	return test_run(test_functions);
}
