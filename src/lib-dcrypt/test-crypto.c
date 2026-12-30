/* Copyright (c) Dovecot authors, see top-level COPYING file */

#include "lib.h"
#include "array.h"
#include "buffer.h"
#include "str.h"
#include "dcrypt.h"
#include "dcrypt-private.h"
#include "dcrypt-iostream.h"
#include "ostream.h"
#include "ostream-encrypt.h"
#include "istream.h"
#include "iostream-temp.h"
#include "randgen.h"
#include "test-common.h"
#include "hex-binary.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#if defined(NID_X25519)
# define HAVE_X25519
#endif

static void test_cipher_test_vectors(void)
{
	const char *error ATTR_UNUSED;

	static const struct {
		const char *key;
		const char *iv;
		const char *pt;
		const char *ct;
	} vectors[] = {
		{
			"2b7e151628aed2a6abf7158809cf4f3c",
			"000102030405060708090a0b0c0d0e0f",
			"6bc1bee22e409f96e93d7e117393172a",
			"7649abac8119b246cee98e9b12e9197d"
		}, {
			"2b7e151628aed2a6abf7158809cf4f3c",
			"7649ABAC8119B246CEE98E9B12E9197D",
			"ae2d8a571e03ac9c9eb76fac45af8e51",
			"5086cb9b507219ee95db113a917678b2"
		}
	};


	test_begin("test_cipher_test_vectors");

	buffer_t *key,*iv,*pt,*ct,*res_enc,*res_dec;

	key = t_buffer_create(16);
	iv = t_buffer_create(16);
	pt = t_buffer_create(16);
	ct = t_buffer_create(16);

	res_enc = t_buffer_create(32);
	res_dec = t_buffer_create(32);

	for(size_t i = 0; i < N_ELEMENTS(vectors); i++) {
		struct dcrypt_context_symmetric *ctx;

		buffer_set_used_size(key, 0);
		buffer_set_used_size(iv, 0);
		buffer_set_used_size(pt, 0);
		buffer_set_used_size(ct, 0);
		buffer_set_used_size(res_enc, 0);
		buffer_set_used_size(res_dec, 0);

		hex_to_binary(vectors[i].key, key);
		hex_to_binary(vectors[i].iv, iv);
		hex_to_binary(vectors[i].pt, pt);
		hex_to_binary(vectors[i].ct, ct);

		if (!dcrypt_ctx_sym_create(SN_aes_128_cbc, DCRYPT_MODE_ENCRYPT,
					   &ctx, &error)) {
			test_assert_failed("dcrypt_ctx_sym_create",
					   __FILE__, __LINE__-1);
			continue;
		}

		dcrypt_ctx_sym_set_padding(ctx, FALSE);

		dcrypt_ctx_sym_set_key(ctx, key->data, key->used);
		dcrypt_ctx_sym_set_iv(ctx, iv->data, iv->used);

		test_assert_idx(dcrypt_ctx_sym_init(ctx, &error), i);

		test_assert_idx(dcrypt_ctx_sym_update(ctx,
			pt->data, pt->used, res_enc, &error), i);
		test_assert_idx(dcrypt_ctx_sym_final(ctx, res_enc, &error), i);

		test_assert_idx(buffer_cmp(ct, res_enc), i);

		dcrypt_ctx_sym_destroy(&ctx);

		if (!dcrypt_ctx_sym_create(SN_aes_128_cbc, DCRYPT_MODE_DECRYPT,
					   &ctx, NULL)) {
			test_assert_failed("dcrypt_ctx_sym_create",
					   __FILE__, __LINE__-1);
			continue;
		}

		dcrypt_ctx_sym_set_padding(ctx, FALSE);

		dcrypt_ctx_sym_set_key(ctx, key->data, key->used);
		dcrypt_ctx_sym_set_iv(ctx, iv->data, iv->used);

		test_assert_idx(dcrypt_ctx_sym_init(ctx, &error), i);
		test_assert_idx(dcrypt_ctx_sym_update(ctx,
			res_enc->data, res_enc->used, res_dec, &error), i);
		test_assert_idx(dcrypt_ctx_sym_final(ctx, res_dec, &error), i);

		test_assert_idx(buffer_cmp(pt, res_dec), i);

		dcrypt_ctx_sym_destroy(&ctx);
	}

	test_end();
}

static void test_cipher_aead_test_vectors(void)
{
	struct dcrypt_context_symmetric *ctx;
	const char *error = NULL;

	test_begin("test_cipher_aead_test_vectors");

	if (!dcrypt_ctx_sym_create(SN_aes_128_gcm, DCRYPT_MODE_ENCRYPT,
				   &ctx, &error)) {
		test_assert_failed("dcrypt_ctx_sym_create",
				   __FILE__, __LINE__-1);
		test_end();
		return;
	}

	buffer_t *key, *iv, *aad, *pt, *ct, *tag, *tag_res, *res;

	key = t_buffer_create(16);
	iv = t_buffer_create(16);
	aad = t_buffer_create(16);
	pt = t_buffer_create(16);
	ct = t_buffer_create(16);
	tag = t_buffer_create(16);
	res = t_buffer_create(16);
	tag_res = t_buffer_create(16);

	hex_to_binary("feffe9928665731c6d6a8f9467308308", key);
	hex_to_binary("cafebabefacedbaddecaf888", iv);
	hex_to_binary("d9313225f88406e5a55909c5aff5269a"
		      "86a7a9531534f7da2e4c303d8a318a72"
		      "1c3c0c95956809532fcf0e2449a6b525"
		      "b16aedf5aa0de657ba637b391aafd255", pt);
	hex_to_binary("42831ec2217774244b7221b784d0d49c"
		      "e3aa212f2c02a4e035c17e2329aca12e"
		      "21d514b25466931c7d8f6a5aac84aa05"
		      "1ba30b396a0aac973d58e091473f5985", ct);
	hex_to_binary("4d5c2af327cd64a62cf35abd2ba6fab4", tag);

	dcrypt_ctx_sym_set_key(ctx, key->data, key->used);
	dcrypt_ctx_sym_set_iv(ctx, iv->data, iv->used);
	dcrypt_ctx_sym_set_aad(ctx, aad->data, aad->used);
	test_assert(dcrypt_ctx_sym_init(ctx, &error));
	test_assert(dcrypt_ctx_sym_update(ctx, pt->data, pt->used, res, &error));
	test_assert(dcrypt_ctx_sym_final(ctx, res, &error));
	test_assert(dcrypt_ctx_sym_get_tag(ctx, tag_res));

	test_assert(buffer_cmp(ct, res) == TRUE);
	test_assert(buffer_cmp(tag, tag_res) == TRUE);

	dcrypt_ctx_sym_destroy(&ctx);

	if (!dcrypt_ctx_sym_create(SN_aes_128_gcm, DCRYPT_MODE_DECRYPT,
				   &ctx, &error)) {
		test_assert_failed("dcrypt_ctx_sym_create",
				   __FILE__, __LINE__-1);
	} else {

		buffer_set_used_size(res, 0);

		dcrypt_ctx_sym_set_key(ctx, key->data, key->used);
		dcrypt_ctx_sym_set_iv(ctx, iv->data, iv->used);
		dcrypt_ctx_sym_set_aad(ctx, aad->data, aad->used);
		dcrypt_ctx_sym_set_tag(ctx, tag->data, tag->used);
		test_assert(dcrypt_ctx_sym_init(ctx, &error));
		test_assert(dcrypt_ctx_sym_update(ctx,
			ct->data, ct->used, res, &error));
		test_assert(dcrypt_ctx_sym_final(ctx, res, &error));

		test_assert(buffer_cmp(pt, res) == TRUE);

		dcrypt_ctx_sym_destroy(&ctx);
	}

	test_end();
}

static void test_cipher_aead_encrypt_without_aad(void)
{
	struct dcrypt_context_symmetric *ctx;
	const char *error = NULL;

	test_begin("test_cipher_aead_encrypt_without_aad");

	buffer_t *key = t_buffer_create(16);
	buffer_t *iv = t_buffer_create(16);
	buffer_t *pt = t_buffer_create(16);
	buffer_t *res = t_buffer_create(16);
	buffer_t *tag = t_buffer_create(16);

	hex_to_binary("feffe9928665731c6d6a8f9467308308", key);
	hex_to_binary("cafebabefacedbaddecaf888", iv);
	hex_to_binary("d9313225f88406e5a55909c5aff5269a"
		      "86a7a9531534f7da2e4c303d8a318a72"
		      "1c3c0c95956809532fcf0e2449a6b525"
		      "b16aedf5aa0de657ba637b391aafd255", pt);

	if (!dcrypt_ctx_sym_create(SN_aes_128_gcm, DCRYPT_MODE_ENCRYPT,
				  &ctx, &error)) {
		test_assert_failed("dcrypt_ctx_sym_create",
				   __FILE__, __LINE__-1);
		test_end();
		return;
	}

	dcrypt_ctx_sym_set_key(ctx, key->data, key->used);
	dcrypt_ctx_sym_set_iv(ctx, iv->data, iv->used);
	test_assert(dcrypt_ctx_sym_init(ctx, &error));
	test_assert(dcrypt_ctx_sym_update(ctx, pt->data, pt->used, res, &error));
	test_assert(dcrypt_ctx_sym_final(ctx, res, &error));
	bool got_tag = dcrypt_ctx_sym_get_tag(ctx, tag);
	test_assert(got_tag);
	test_assert(!got_tag || tag->used == 16);

	dcrypt_ctx_sym_destroy(&ctx);

	if (!got_tag) {
		test_end();
		return;
	}

	buffer_t *dec = t_buffer_create(16);
	if (!dcrypt_ctx_sym_create(SN_aes_128_gcm, DCRYPT_MODE_DECRYPT,
				  &ctx, &error)) {
		test_assert_failed("dcrypt_ctx_sym_create",
				   __FILE__, __LINE__-1);
		test_end();
		return;
	}

	dcrypt_ctx_sym_set_key(ctx, key->data, key->used);
	dcrypt_ctx_sym_set_iv(ctx, iv->data, iv->used);
	dcrypt_ctx_sym_set_tag(ctx, tag->data, tag->used);
	test_assert(dcrypt_ctx_sym_init(ctx, &error));
	test_assert(dcrypt_ctx_sym_update(ctx,
		res->data, res->used, dec, &error));
	test_assert(dcrypt_ctx_sym_final(ctx, dec, &error));
	test_assert(buffer_cmp(pt, dec) == TRUE);

	dcrypt_ctx_sym_destroy(&ctx);

	test_end();
}

static void test_hmac_test_vectors(void)
{
	test_begin("test_hmac_test_vectors");

	const char *error ATTR_UNUSED;
	buffer_t *pt, *ct, *key, *res;
	pt = t_buffer_create(50);
	key = t_buffer_create(20);
	ct = t_buffer_create(32);
	res = t_buffer_create(32);

	hex_to_binary("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", key);
	hex_to_binary("dddddddddddddddddddddddddddddddddddddddddddddddddd"
		      "dddddddddddddddddddddddddddddddddddddddddddddddddd", pt);
	hex_to_binary("773ea91e36800e46854db8ebd09181a7"
		      "2959098b3ef8c122d9635514ced565fe", res);

	struct dcrypt_context_hmac *hctx;
	if (!dcrypt_ctx_hmac_create(SN_sha256, &hctx, &error)) {
		test_assert_failed("dcrypt_ctx_hmac_create",
				   __FILE__, __LINE__-1);
	} else {
		dcrypt_ctx_hmac_set_key(hctx, key->data, key->used);
		test_assert(dcrypt_ctx_hmac_init(hctx, &error));
		test_assert(dcrypt_ctx_hmac_update(hctx,
			pt->data, pt->used, NULL));
		test_assert(dcrypt_ctx_hmac_final(hctx, ct, &error));
		test_assert(buffer_cmp(ct, res));
		dcrypt_ctx_hmac_destroy(&hctx);
	}

	test_end();
}

static void test_load_v1_keys(void)
{
	test_begin("test_load_v1_keys");

	const char *error = NULL;
	const char *data1 =
		"1\t716\t1\t0567e6bf9579813ae967314423b0fceb14bda24"
		"749303923de9a9bb9370e0026f995901a57e63113eeb2baf0c"
		"940e978d00686cbb52bd5014bc318563375876255\t0300E46"
		"DA2125427BE968EB3B649910CDC4C405E5FFDE18D433A97CAB"
		"FEE28CEEFAE9EE356C792004FFB80981D67E741B8CC036A342"
		"35A8D2E1F98D1658CFC963D07EB\td0cfaca5d335f9edc41c8"
		"4bb47465184cb0e2ec3931bebfcea4dd433615e77a0\t7c9a1"
		"039ea2e4fed73e81dd3ffc3fa22ea4a28352939adde7bf8ea8"
		"58b00fa4f";

	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	enum dcrypt_key_encryption_type encryption_type;
	const char *encryption_key_hash = NULL;
	const char *key_hash = NULL;

	bool ret = dcrypt_key_string_get_info(data1, &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error);

	test_assert(ret == TRUE);
	test_assert(error == NULL);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_1);
	test_assert(kind == DCRYPT_KEY_KIND_PRIVATE);
	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_KEY);
	test_assert(strcmp(encryption_key_hash,
		"d0cfaca5d335f9edc41c84bb47465184"
		"cb0e2ec3931bebfcea4dd433615e77a0") == 0);
	test_assert(strcmp(key_hash,
		"7c9a1039ea2e4fed73e81dd3ffc3fa22"
		"ea4a28352939adde7bf8ea858b00fa4f") == 0);

	const char* data2 =
		"1\t716\t0301EB00973C4EFC8FCECA4EA33E941F50B561199A"
		"5159BCB6C2EED9DD1D62D65E38A254979D89E28F0C28883E71"
		"EE2AD264CD16B863FA094A8F6F69A56B62E8918040\t7c9a10"
		"39ea2e4fed73e81dd3ffc3fa22ea4a28352939adde7bf8ea85"
		"8b00fa4f";

	error = NULL;
	encryption_key_hash = NULL;
	key_hash = NULL;

	ret = dcrypt_key_string_get_info(data2, &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error);

	test_assert(ret == TRUE);
	test_assert(error == NULL);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_1);
	test_assert(kind == DCRYPT_KEY_KIND_PUBLIC);
	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_NONE);
	test_assert(encryption_key_hash == NULL);
	test_assert(strcmp(key_hash,
		"7c9a1039ea2e4fed73e81dd3ffc3fa22"
		"ea4a28352939adde7bf8ea858b00fa4f") == 0);

	/* This is the key that should be able to decrypt key1 */
	const char *data3 =
		"1\t716\t0\t048FD04FD3612B22D32790C592CF21CEF417EFD"
		"2EA34AE5F688FA5B51BED29E05A308B68DA78E16E90B47A11E"
		"133BD9A208A2894FD01B0BEE865CE339EA3FB17AC\td0cfaca"
		"5d335f9edc41c84bb47465184cb0e2ec3931bebfcea4dd4336"
		"15e77a0";

	error = NULL;
	encryption_key_hash = NULL;
	key_hash = NULL;

	ret = dcrypt_key_string_get_info(data3, &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error);
	test_assert(ret == TRUE);
	test_assert(error == NULL);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_1);
	test_assert(kind == DCRYPT_KEY_KIND_PRIVATE);
	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_NONE);
	test_assert(encryption_key_hash == NULL);
	test_assert(strcmp(key_hash,
		"d0cfaca5d335f9edc41c84bb47465184"
		"cb0e2ec3931bebfcea4dd433615e77a0") == 0);

	/* key3's key_hash should and does match key1's encryption_key_hash */
	struct dcrypt_private_key *pkey = NULL;
	struct dcrypt_private_key *pkey2 = NULL;
	pkey = NULL;
	error = NULL;

	ret = dcrypt_key_load_private(&pkey2, data3, NULL, NULL, &error);
	test_assert(ret == TRUE);
	test_assert(error == NULL);

	ret = dcrypt_key_load_private(&pkey, data1, NULL, pkey2, &error);
	test_assert(ret == TRUE);
	test_assert(error == NULL);

	dcrypt_key_unref_private(&pkey2);
	dcrypt_key_unref_private(&pkey);

	test_end();
}

static void test_load_v1_key(void)
{
	test_begin("test_load_v1_key");

	buffer_t *key_1 = t_buffer_create(128);

	struct dcrypt_private_key *pkey = NULL, *pkey2 = NULL;
	const char *error = NULL;

	test_assert(dcrypt_key_load_private(&pkey,
		"1\t716\t0\t048FD04FD3612B22D32790C592CF21CEF417EFD"
		"2EA34AE5F688FA5B51BED29E05A308B68DA78E16E90B47A11E"
		"133BD9A208A2894FD01B0BEE865CE339EA3FB17AC\td0cfaca"
		"5d335f9edc41c84bb47465184cb0e2ec3931bebfcea4dd4336"
		"15e77a0", NULL, NULL, &error));
	if (pkey != NULL) {
		buffer_set_used_size(key_1, 0);
		/* check that key_id matches */
		struct dcrypt_public_key *pubkey = NULL;
		dcrypt_key_convert_private_to_public(pkey, &pubkey);
		test_assert(dcrypt_key_store_public(pubkey,
			    DCRYPT_FORMAT_DOVECOT, key_1, NULL));
		buffer_set_used_size(key_1, 0);
		dcrypt_key_id_public(pubkey, SN_sha256, key_1, &error);
		test_assert(strcmp("792caad4d38c9eb2134a0cbc844eae38"
				   "6116de096a0ccafc98479825fc99b6a1",
				   binary_to_hex(key_1->data, key_1->used))
				== 0);

		dcrypt_key_unref_public(&pubkey);
		pkey2 = NULL;

		test_assert(dcrypt_key_load_private(&pkey2,
			"1\t716\t1\t0567e6bf9579813ae967314423b0fceb14"
			"bda24749303923de9a9bb9370e0026f995901a57e6311"
			"3eeb2baf0c940e978d00686cbb52bd5014bc318563375"
			"876255\t0300E46DA2125427BE968EB3B649910CDC4C4"
			"05E5FFDE18D433A97CABFEE28CEEFAE9EE356C792004F"
			"FB80981D67E741B8CC036A34235A8D2E1F98D1658CFC9"
			"63D07EB\td0cfaca5d335f9edc41c84bb47465184cb0e"
			"2ec3931bebfcea4dd433615e77a0\t7c9a1039ea2e4fe"
			"d73e81dd3ffc3fa22ea4a28352939adde7bf8ea858b00"
			"fa4f", NULL, pkey, &error));
		if (pkey2 != NULL) {
			buffer_set_used_size(key_1, 0);
			/* check that key_id matches */
			struct dcrypt_public_key *pubkey = NULL;
			dcrypt_key_convert_private_to_public(pkey2, &pubkey);
			test_assert(dcrypt_key_store_public(pubkey,
				DCRYPT_FORMAT_DOVECOT, key_1, NULL));
			buffer_set_used_size(key_1, 0);
			test_assert(dcrypt_key_id_public_old(pubkey,
				key_1, &error));
			test_assert(strcmp(
				"7c9a1039ea2e4fed73e81dd3ffc3fa22"
				"ea4a28352939adde7bf8ea858b00fa4f",
				binary_to_hex(key_1->data, key_1->used)) == 0);

			dcrypt_key_unref_public(&pubkey);
			dcrypt_key_unref_private(&pkey2);
		}
		dcrypt_key_unref_private(&pkey);
	}

	test_end();
}

static void test_load_v1_public_key(void)
{
	test_begin("test_load_v1_public_key");

	const char* data1 =
		"1\t716\t030131D8A5FD5167947A0AE9CB112ADED652665463"
		"5AA5887051EE2364414B60FF32EBA8FA0BBE9485DBDE8794BB"
		"BCB44BBFC0D662A4287A848BA570D4E5E45A11FE0F\td0cfac"
		"a5d335f9edc41c84bb47465184cb0e2ec3931bebfcea4dd433"
		"615e77a0";

	const char* error = NULL;
	const char* key_hash = NULL;
	const char* encryption_key_hash = NULL;

	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	enum dcrypt_key_encryption_type encryption_type;

	bool ret = dcrypt_key_string_get_info(data1, &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error);

	test_assert(ret == TRUE);
	test_assert(error == NULL);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_1);
	test_assert(kind == DCRYPT_KEY_KIND_PUBLIC);
	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_NONE);
	test_assert(key_hash != NULL &&
		strcmp(key_hash, "d0cfaca5d335f9edc41c84bb47465184"
				 "cb0e2ec3931bebfcea4dd433615e77a0") == 0);
	test_assert(encryption_key_hash == NULL);

	struct dcrypt_public_key *pub_key = NULL;
	ret = dcrypt_key_load_public(&pub_key, data1, &error);
	test_assert(ret == TRUE);
	test_assert(error == NULL);

	test_assert(dcrypt_key_type_public(pub_key) == DCRYPT_KEY_EC);

	dcrypt_key_unref_public(&pub_key);
	test_assert(pub_key == NULL);

	test_end();
}

static void test_load_v2_key(void)
{
	const char *keys[] = {
		"-----BEGIN PRIVATE KEY-----\n"
		"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtu"
		"QJA+uboZWVwgHc\n"
		"DciyVdrovAPwlMqshDK3s78IDDuhRANCAAQm0VEdzLB9PtD0HA"
		"8JK1zifWnj8M00\n"
		"FQzedfp9SQsWyA8dzs5/NFR5MTe6Xbh/ndKEs1zZH3vZ4FlNri"
		"lZc0st\n"
		"-----END PRIVATE KEY-----\n",
		"2:1.2.840.10045.3.1.7:0:0000002100b6e40903eb9ba195"
		"95c201dc0dc8b255dae8bc03f094caac8432b7b3bf080c3b:a"
		"b13d251976dedab546b67354e7678821740dd534b749c2857f"
		"66bf62bbaddfd",
		"2:1.2.840.10045.3.1.7:2:aes-256-ctr:483bd74fd3d917"
		"63:sha256:2048:d44ae35d3af7a2febcb15cde0c3693e7ed9"
		"8595665ed655a97fa918d346d5c661a6e2339f4:ab13d25197"
		"6dedab546b67354e7678821740dd534b749c2857f66bf62bba"
		"ddfd",
		"2:1.2.840.10045.3.1.7:1:aes-256-ctr:2574c10be28a4c"
		"09:sha256:2048:a750ec9dea91999f108f943485a20f273f4"
		"0f75c37fc9bcccdedda514c8243e550d69ce1bd:02237a199d"
		"7d945aa6492275a02881071eceec5749caf2485da8c64fb601"
		"229098:ab13d251976dedab546b67354e7678821740dd534b7"
		"49c2857f66bf62bbaddfd:ab13d251976dedab546b67354e76"
		"78821740dd534b749c2857f66bf62bbaddfd",
		"2:1.3.132.0.35:2:aes-256-ctr:cf9951243f5e609a5e20d"
		"353e4011f62:sha256:2048:0c056337f221f5fd287eb3ef48"
		"86e596ef3b92e7d33c01a79579b35c8595f8e13cf4bccdb7f5"
		"409b095be5179bd94668ad88050ff828617ef3415b9e167d22"
		"e7fd95a3f80b3b:15286fe2a53773c64efa2b8fa79d4cd5b46"
		"3d422d30bf9103ca97999636e864f",
	};

	test_begin("test_load_v2_key");
	const char *error = NULL;
	buffer_t *tmp = buffer_create_dynamic(default_pool, 256);

	struct dcrypt_private_key *priv,*priv2;

	test_assert_idx(dcrypt_key_load_private(&priv2,
		keys[0], NULL, NULL, &error), 0);
	test_assert_idx(dcrypt_key_store_private(priv2,
		DCRYPT_FORMAT_PEM, NULL, tmp, NULL, NULL, &error), 0);
	test_assert_idx(strcmp(str_c(tmp), keys[0])==0, 0);
	buffer_set_used_size(tmp, 0);

	test_assert_idx(dcrypt_key_load_private(&priv,
		keys[1], NULL, NULL, &error), 1);
	test_assert_idx(dcrypt_key_store_private(priv,
		DCRYPT_FORMAT_DOVECOT, NULL, tmp, NULL, NULL, &error), 1);
	test_assert_idx(strcmp(str_c(tmp), keys[1])==0, 1);
	buffer_set_used_size(tmp, 0);
	dcrypt_key_unref_private(&priv);

	test_assert_idx(dcrypt_key_load_private(&priv,
		keys[2], "This Is Sparta", NULL, &error), 2);
	test_assert_idx(dcrypt_key_store_private(priv,
		DCRYPT_FORMAT_DOVECOT, SN_aes_256_ctr, tmp,
		"This Is Sparta", NULL, &error), 2);
	buffer_set_used_size(tmp, 0);
	dcrypt_key_unref_private(&priv);

	struct dcrypt_public_key *pub = NULL;
	dcrypt_key_convert_private_to_public(priv2, &pub);
	test_assert_idx(dcrypt_key_load_private(&priv,
		keys[3], NULL, priv2, &error), 3);
	test_assert_idx(dcrypt_key_store_private(priv,
		DCRYPT_FORMAT_DOVECOT, "ecdh-"SN_aes_256_ctr, tmp,
		NULL, pub, &error), 3);
	buffer_set_used_size(tmp, 0);
	dcrypt_key_unref_private(&priv2);
	dcrypt_key_unref_private(&priv);
	dcrypt_key_unref_public(&pub);

	/* Matches the encrypted private key in index 4 */
	static const char *static_key_4 =
		"2:1.3.132.0.35:0:0000004201a02e4415a366fe658e1fd0e98ee4cd22e45"
		"1c8a544159d28d51f603db7b36b656fbca6196883dc9361d6126246a073b0a"
		"3e29cfc5ab467b91adc8ae0a3d09f6258:15286fe2a53773c64efa2b8fa79d"
		"4cd5b463d422d30bf9103ca97999636e864f";
	test_assert_idx(dcrypt_key_load_private(&priv,
		keys[4], "password", NULL, &error), 4);
	test_assert_idx(dcrypt_key_store_private(priv,
		DCRYPT_FORMAT_DOVECOT, NULL, tmp,
		NULL, NULL, &error), 4);
	test_assert_strcmp_idx(str_c(tmp), static_key_4, 4);
	buffer_set_used_size(tmp, 0);
	dcrypt_key_unref_private(&priv);

	buffer_free(&tmp);

	if (error != NULL) error = NULL;

	test_end();
}

static void test_load_v2_key_aead(void)
{
	/* decrypts the pk-encrypted vectors below */
	static const char *dec_key_pem =
		"-----BEGIN PRIVATE KEY-----\n"
		"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtYR"
		"n7dpbbiXNwb9m\n"
		"tfzs2chFBJxYPjYC/VIgl/eRmy6hRANCAARW4PGyuZpXiQ17Edz"
		"nW4iFqhJv3xgR\n"
		"MqaNffMDQ8zBA6XwRIVyszGlYcWC9ZDSYpL99NnMmpopr7OxLWN+whmm\n"
		"-----END PRIVATE KEY-----\n";
	/* all vectors below encrypt the same key, so they share an id */
	static const char *expected_id =
		"cb80c7defcb5cda362cc470d311387479c3d6d370bd00f6cc87be34"
		"bd4fc65d7";

	static const struct {
		const char *key;
		const char *password;
		bool by_key;
	} vectors[] = {
		{
			"2:1.2.840.10045.3.1.7:2:aes-256-gcm:151f2806b58495597"
			"82b22d142f5ae82:sha256:2048:0e3589d1745dcd633ea9acf2"
			"a263e6de27f6f44352d1b8ce918f68d5ee02acc33ea134894b44"
			"e158ff4f7f03295c3cac683ff832ef:cb80c7defcb5cda362cc4"
			"70d311387479c3d6d370bd00f6cc87be34bd4fc65d7",
			"password", FALSE
		}, {
			"2:1.2.840.10045.3.1.7:2:chacha20-poly1305:a45be1ebb7"
			"297f7aa175da9b6c3889d6:sha256:2048:fbaa33fd5657fae23"
			"d87f60cfcf9b8edc09d56c43daf7398804de69473e6725a9a6fc"
			"b44336c668c2a1b46d0e24fac16a18cc885ed:cb80c7defcb5cd"
			"a362cc470d311387479c3d6d370bd00f6cc87be34bd4fc65d7",
			"password", FALSE
		}, {
			"2:1.2.840.10045.3.1.7:1:aes-256-gcm:b13f00f885e15b4b"
			"def0258a8dec7ddc:sha256:2048:bf79a4e9622b3625077e18f"
			"2e60e291d4270962ee5305308ec2f3621a9bec05c0c40c7cea56"
			"9448227a6e9b88447353d2a0ea08c3e:04d5e2a536a1b67c8ac4"
			"8b7e9d8b6099775999f93fab93b9afb23f28568b7cc1f7af1c2d"
			"03b112f2ab6460949bdc6a13c4e073761e7c1d5e9de49717c11a"
			"e44c83:11ed3d7a7294f60c601a2f8e8394dc08cc651024de171"
			"3fd9653fd1255a4c401:cb80c7defcb5cda362cc470d31138747"
			"9c3d6d370bd00f6cc87be34bd4fc65d7",
			NULL, TRUE
		}, {
			"2:1.2.840.10045.3.1.7:1:chacha20-poly1305:4a6d55a2d3"
			"deb84686731a29c929ccd4:sha256:2048:3e78c8a0f9971b9d3"
			"a6b0c1594d4adc5cd6fd42aa522870fe4b52c33f9eff6fffdee4"
			"c4abd5e4d4d9ea49dd87a51d67efe3f0bb071:043681f7e7d864"
			"ccf3e9db013c587f91414a2c4f0c3b0c1262cf14949521e632e0"
			"ce8973849626fc3c32fc462abf5cdacb2e7c468bbac56d96e0c6"
			"4e52d132bc21:11ed3d7a7294f60c601a2f8e8394dc08cc65102"
			"4de1713fd9653fd1255a4c401:cb80c7defcb5cda362cc470d31"
			"1387479c3d6d370bd00f6cc87be34bd4fc65d7",
			NULL, TRUE
		}
	};

	test_begin("test_load_v2_key_aead");

	const char *error = NULL;
	struct dcrypt_private_key *dec_key = NULL;

	test_assert(dcrypt_key_load_private(&dec_key, dec_key_pem, NULL,
					    NULL, &error));

	for (unsigned int i = 0; i < N_ELEMENTS(vectors); i++) {
		struct dcrypt_private_key *priv = NULL;
		buffer_t *id = t_buffer_create(32);

		test_assert_idx(dcrypt_key_load_private(&priv, vectors[i].key,
			vectors[i].password,
			vectors[i].by_key ? dec_key : NULL, &error), i);
		if (priv != NULL) {
			test_assert_idx(dcrypt_key_id_private(priv, "sha256",
							      id, &error), i);
			test_assert_strcmp_idx(binary_to_hex(id->data, id->used),
					       expected_id, i);
			dcrypt_key_unref_private(&priv);
		}
	}

	dcrypt_key_unref_private(&dec_key);

	test_end();
}

static void test_load_v2_public_key(void)
{
	struct dcrypt_public_key *pub = NULL;
	const char *error;

	test_begin("test_load_v2_public_key");
	const char *keys[] = {
		"2:3058301006072a8648ce3d020106052b810400230344000"
		"301c50954e734dd8b410a607764a7057065a45510da52f2c6"
		"e28e0cb353b9c389fa8cb786943ae991fce9befed78fb162f"
		"bbc615415f06af06c8cc80c37f4e94ff6c7:185a721254278"
		"2e239111f9c19d126ad55b18ddaf4883d66afe8d9627c3607"
		"d8",
		"2:3058301006072a8648ce3d020106052b810400230344000"
		"301897d80b69ed3eccda4c5a5edc67e9a11ef76c4894710af"
		"b3deb52e5d996f23b6252d93ab349d1931a234eda9ff7cc40"
		"095b2b084b86e066839c7de8a08bf5bf46b:0a955323b7c00"
		"ef44581122c510cbfacfc503aea291b3a3fa2a811356df5be"
		"cd",
	};

	for (size_t i = 0; i < N_ELEMENTS(keys); i++) {
		const char *key = keys[i];
		test_assert_idx(dcrypt_key_load_public(&pub, key, &error), i);
		test_assert_idx(pub != NULL, i);

		buffer_t *tmp = buffer_create_dynamic(default_pool, 256);

		if (pub != NULL) {
			test_assert_idx(dcrypt_key_store_public(pub,
					DCRYPT_FORMAT_DOVECOT, tmp, &error), i);
			test_assert_strcmp_idx(key, str_c(tmp), i);
			buffer_free(&tmp);
			dcrypt_key_unref_public(&pub);
		}
	}

	test_end();
}

static void
test_store_load_v2_key_encrypted_algo(const char *algo, struct dcrypt_keypair *pair)
{
	bool ok;
	const char *error;
	string_t *dest = t_str_new(128);
	/* store it encrypted without aead */
	ok = dcrypt_key_store_private(pair->priv, DCRYPT_FORMAT_DOVECOT,
				      algo, dest, "password", NULL,
				      &error);
	if (!ok) {
		i_error("%s", error);
	} else {
		struct dcrypt_private_key *priv;
		/* ok, and try load it now */
		ok = dcrypt_key_load_private(&priv, str_c(dest), "password",
					     NULL, &error);
		if (!ok)
			i_error("%s", error);
		else {
			dcrypt_key_unref_private(&pair->priv);
			pair->priv = priv;
		}
	}
}

static void test_store_load_v2_key_encrypted(void)
{
	test_begin("test_store_load_v2_encrypted_key");

	/* generate keypair */
	struct dcrypt_keypair pair;
	const char *error;

	bool ok = dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0,
					  SN_X9_62_prime256v1, &error);
	if (!ok)
		i_fatal("%s", error);

	test_store_load_v2_key_encrypted_algo(SN_aes_256_ctr, &pair);
	test_store_load_v2_key_encrypted_algo(SN_aes_256_gcm, &pair);
	test_store_load_v2_key_encrypted_algo(SN_chacha20_poly1305, &pair);

	dcrypt_keypair_unref(&pair);

	test_end();
}

static void test_store_load_v2_rsa_key(void)
{
	test_begin("test_store_load_v2_rsa_key");

	struct dcrypt_keypair rsa;
	struct dcrypt_private_key *loaded = NULL;
	const char *error = NULL;
	string_t *dest = t_str_new(4096);
	buffer_t *id1 = t_buffer_create(32);
	buffer_t *id2 = t_buffer_create(32);

	bool ok = dcrypt_keypair_generate(&rsa, DCRYPT_KEY_RSA, 1024, NULL,
					  &error);
	if (!ok)
		i_fatal("%s", error);

	test_assert(dcrypt_key_store_private(rsa.priv, DCRYPT_FORMAT_DOVECOT,
					     NULL, dest, NULL, NULL, &error));
	test_assert(dcrypt_key_load_private(&loaded, str_c(dest), NULL, NULL,
					    &error));
	if (loaded != NULL) {
		test_assert(dcrypt_key_id_private(rsa.priv, SN_sha256, id1,
						  &error));
		test_assert(dcrypt_key_id_private(loaded, SN_sha256, id2,
						  &error));
		test_assert(id1->used == 32 && id2->used == 32);
		test_assert_strcmp(binary_to_hex(id1->data, id1->used),
				   binary_to_hex(id2->data, id2->used));
		dcrypt_key_unref_private(&loaded);
	}

	dcrypt_keypair_unref(&rsa);
	test_end();
}

static void test_store_load_v2_ec_key_wrapped_rsa(void)
{
	test_begin("test_store_load_v2_ec_key_wrapped_rsa");

	struct dcrypt_keypair rsa, payload;
	struct dcrypt_private_key *loaded = NULL;
	const char *error = NULL;
	string_t *dest = t_str_new(4096);
	buffer_t *id1 = t_buffer_create(32);
	buffer_t *id2 = t_buffer_create(32);
	bool ok;

	ok = dcrypt_keypair_generate(&rsa, DCRYPT_KEY_RSA, 1024, NULL, &error);
	if (!ok)
		i_fatal("%s", error);
	ok = dcrypt_keypair_generate(&payload, DCRYPT_KEY_EC, 0,
				     SN_X9_62_prime256v1, &error);
	if (!ok)
		i_fatal("%s", error);

	test_assert(dcrypt_key_store_private(payload.priv,
					     DCRYPT_FORMAT_DOVECOT,
					     "ecdh-"SN_aes_256_ctr, dest,
					     NULL, rsa.pub, &error));
	test_assert(dcrypt_key_load_private(&loaded, str_c(dest), NULL,
					    rsa.priv, &error));
	if (loaded != NULL) {
		test_assert(dcrypt_key_id_private(payload.priv, SN_sha256,
						  id1, &error));
		test_assert(dcrypt_key_id_private(loaded, SN_sha256, id2,
						  &error));
		test_assert(id1->used == 32 && id2->used == 32);
		test_assert_strcmp(binary_to_hex(id1->data, id1->used),
				   binary_to_hex(id2->data, id2->used));
		dcrypt_key_unref_private(&loaded);
	}

	dcrypt_keypair_unref(&payload);
	dcrypt_keypair_unref(&rsa);
	test_end();
}

static void test_get_info_v2_key(void)
{
	test_begin("test_get_info_v2_key");

	const char *key =
		"2:305e301006072a8648ce3d020106052b81040026034a0002"
		"03fcc90034fa03d6fb79a0fc8b3b43c3398f68e76029307360"
		"cdcb9e27bb7e84b3c19dfb7244763bc4d442d216f09b7b7945"
		"ed9d182f3156550e9ee30b237a0217dbf79d28975f31:86706"
		"b69d1f640011a65d26a42f2ba20a619173644e1cc7475eb1d9"
		"0966e84dc";
	enum dcrypt_key_format format;
	enum dcrypt_key_version version = DCRYPT_KEY_VERSION_NA;
	enum dcrypt_key_kind kind;
	enum dcrypt_key_encryption_type encryption_type;
	const char *encryption_key_hash = NULL;
	const char *key_hash = NULL;
	const char *error = NULL;

	test_assert(dcrypt_key_string_get_info(key, &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error));
	test_assert(error == NULL);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_2);

	test_assert(kind == DCRYPT_KEY_KIND_PUBLIC);
	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_NONE);
	test_assert(encryption_key_hash == NULL);
	test_assert(key_hash != NULL && strcmp(key_hash,
		"86706b69d1f640011a65d26a42f2ba20"
		"a619173644e1cc7475eb1d90966e84dc") == 0);

	test_end();
}

static void test_gen_and_get_info_rsa_pem(void)
{
	test_begin("test_gen_and_get_info_rsa_pem");

	const char *error = NULL;
	bool ret = FALSE;
	struct dcrypt_keypair pair;
	string_t* buf = str_new(default_pool, 4096);

	ret = dcrypt_keypair_generate(&pair, DCRYPT_KEY_RSA, 1024, NULL, &error);
	test_assert(ret == TRUE);

	/* test public key */
	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	enum dcrypt_key_encryption_type encryption_type;
	const char *encryption_key_hash;
	const char *key_hash;

	ret = dcrypt_key_store_public(pair.pub, DCRYPT_FORMAT_PEM, buf,
			&error);
	test_assert(ret == TRUE);

	ret = dcrypt_key_string_get_info(str_c(buf), &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error);
	test_assert(ret == TRUE);
	test_assert(format == DCRYPT_FORMAT_PEM);
	test_assert(version == DCRYPT_KEY_VERSION_NA);

	test_assert(kind == DCRYPT_KEY_KIND_PUBLIC);
	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_NONE);
	test_assert(encryption_key_hash == NULL);
	test_assert(key_hash == NULL);

	/* test private key */
	buffer_set_used_size(buf, 0);
	ret = dcrypt_key_store_private(pair.priv, DCRYPT_FORMAT_PEM, NULL,
			buf, NULL, NULL, &error);

	test_assert(ret == TRUE);

	ret = dcrypt_key_string_get_info(str_c(buf), &format, &version,
			&kind, &encryption_type, &encryption_key_hash,
			&key_hash, &error);

	test_assert(ret == TRUE);
	test_assert(format == DCRYPT_FORMAT_PEM);
	test_assert(version == DCRYPT_KEY_VERSION_NA);

	test_assert(kind == DCRYPT_KEY_KIND_PRIVATE);

	test_assert(encryption_type == DCRYPT_KEY_ENCRYPTION_TYPE_NONE);
	test_assert(encryption_key_hash == NULL);
	test_assert(key_hash == NULL);

	dcrypt_keypair_unref(&pair);
	buffer_free(&buf);

	test_end();
}

static void test_get_info_rsa_private_key(void)
{
	test_begin("test_get_info_rsa_private_key");

	const char *key =
"-----BEGIN RSA PRIVATE KEY-----\n"
"MIICXQIBAAKBgQC89q02I9NezBLQ+otn5XLYE7S+GsKUz59ogr45DA/6MI9jey0W\n"
"56SeWQ1FJD1vDhAx/TRBMfOmhcIPsBjc5sakYOawPdoiqLjOIlO+iHwnbbmLuMsq\n"
"ue09vgvZsKjuTr2F5DOFQY43Bq/Nd+4bjHJItdOM58+xwA2I/8vDbtI8jwIDAQAB\n"
"AoGBAJCUrTMfdjqyKjN7f+6ewKBTc5eBIiB6O53ba3B6qj7jqNKVDIrZ8jq2KFEe\n"
"yWKPgBS/h5vafHKNJU6bjmp2qMUJPB7PTA876eDo0cq9PplUqihiTlXJFwNQYtF+\n"
"o27To5t25+5qdSAj657+lQfFT9Xn9fzYHDmotURxH10FgFkBAkEA+7Ny6lBTeb3W\n"
"LnP0UPfPzQLilEr8u81PLWe69RGtsEaMQHGpHOl4e+bvvVYbG1cgxwxI1m01uR9r\n"
"qpD3qLUdrQJBAMAw6UvN8R+opYTZzwqK7Nliil2QZMPmXM04SV1iFq26NM60w2Fm\n"
"HqOOh0EbpSWsFtIgxJFWoZOtrguxqCJuUqsCQF3EoXf3StHczhDqM8eCOpD2lTCH\n"
"qxXPy8JvlW+9EUbNUWykq0rRE4idJQ0VKe4KjHR6+Buh/dSkhvi5Hvpj1tUCQHRv\n"
"LWeXZLVhXqWVrzEb6VHpuRnmGKX2MdLCfu/sNQEbBlMUgCnJzFYaSybOsMaZ81lq\n"
"MKw8Z7coSYEcKFhzrfECQQD7l+4Bhy8Zuz6VoGGIZwIhxkJrImBFmaUwx8N6jg20\n"
"sgDRYwCoGkGd7B8uIHZLJoWzSSutHiu5i5PYUy5VT1yT\n"
"-----END RSA PRIVATE KEY-----\n";

	const char *error = NULL;

	test_assert(!dcrypt_key_string_get_info(key, NULL, NULL,
			NULL, NULL, NULL, NULL, &error));
	test_assert(error != NULL && strstr(error, "pkey") != NULL);

	test_end();
}

static void test_get_info_invalid_keys(void)
{
	test_begin("test_get_info_invalid_keys");

	static const struct {
		const char *key;
		const char *error;
	} invalid_keys[] = {
		{
			.key = "1:716:030131D8A5FD5167947A0AE9CB112ADED6526654635A"
			       "A5887051EE2364414B60FF32EBA8FA0BBE9485DBDE8794BBBC"
			       "B44BBFC0D662A4287A848BA570D4E5E45A11FE0F:d0cfaca5d"
			       "335f9edc41c84bb47465184cb0e2ec3931bebfcea4dd433615"
			       "e77a0",
			.error = "tab",
		},
		{
			.key = "2\t305e301006072a8648ce3d020106052b81040026034a000"
			       "203fcc90034fa03d6fb79a0fc8b3b43c3398f68e7602930736"
			       "0cdcb9e27bb7e84b3c19dfb7244763bc4d442d216f09b7b794"
			       "5ed9d182f3156550e9ee30b237a0217dbf79d28975f31\t867"
			       "06b69d1f640011a65d26a42f2ba20a619173644e1cc7475eb1"
			       "d90966e84dc",
			.error = "colon",
		},
		{
			.key = "2",
			.error = "Unknown",
		},
		{
			.key = "{"
			       "\"kty\":\"invalid\""
			       "}",
			.error = "Unsupported JWK key type",
		},
		{
			.key = "{"
			       "}",
			.error = "Missing kty parameter",
		},
	};

	for (size_t i = 0; i < N_ELEMENTS(invalid_keys); i++) {
		const char *error = NULL;
		test_assert(dcrypt_key_string_get_info(
				    invalid_keys[i].key, NULL, NULL, NULL, NULL,
				    NULL, NULL, &error) == FALSE);
		test_assert(error != NULL &&
			    strstr(error, invalid_keys[i].error) != NULL);
	}

	test_end();
}

static void test_get_info_key_encrypted(void)
{
	test_begin("test_get_info_key_encrypted");

	struct dcrypt_keypair p1, p2;
	const char *error = NULL;
	bool ret = dcrypt_keypair_generate(&p1,
		DCRYPT_KEY_EC, 0, SN_secp521r1, &error);
	test_assert(ret == TRUE);
	ret = dcrypt_keypair_generate(&p2,
		DCRYPT_KEY_EC, 0, SN_secp521r1, &error);
	test_assert(ret == TRUE);

	string_t* buf = t_str_new(4096);

	buffer_set_used_size(buf, 0);
	ret = dcrypt_key_store_private(p1.priv,
		DCRYPT_FORMAT_DOVECOT, "ecdh-"SN_aes_256_ctr, buf,
		NULL, p2.pub, &error);
	test_assert(ret == TRUE);

	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	enum dcrypt_key_encryption_type enc_type;
	const char *enc_hash;
	const char *key_hash;

	ret = dcrypt_key_string_get_info(str_c(buf), &format, &version,
			&kind, &enc_type, &enc_hash, &key_hash, &error);
	test_assert(ret == TRUE);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_2);
	test_assert(kind == DCRYPT_KEY_KIND_PRIVATE);
	test_assert(enc_type == DCRYPT_KEY_ENCRYPTION_TYPE_KEY);
	test_assert(enc_hash != NULL);
	test_assert(key_hash != NULL);

	dcrypt_keypair_unref(&p1);
	dcrypt_keypair_unref(&p2);

	test_end();
}

static void test_get_info_pw_encrypted(void)
{
	test_begin("test_get_info_pw_encrypted");

	struct dcrypt_keypair p1;
	i_zero(&p1);
	const char *error;
	bool ret = dcrypt_keypair_generate(&p1,
		DCRYPT_KEY_EC, 0, SN_secp521r1, &error);
	test_assert(ret == TRUE);

	string_t* buf = t_str_new(4096);
	ret = dcrypt_key_store_private(p1.priv,
		DCRYPT_FORMAT_DOVECOT, SN_aes_256_ctr, buf, "pw", NULL, &error);
	test_assert(ret == TRUE);

	enum dcrypt_key_format format;
	enum dcrypt_key_version version;
	enum dcrypt_key_kind kind;
	enum dcrypt_key_encryption_type enc_type;
	const char *enc_hash;
	const char *key_hash;

	ret = dcrypt_key_string_get_info(str_c(buf), &format, &version,
			&kind, &enc_type, &enc_hash, &key_hash, &error);
	test_assert(ret == TRUE);
	test_assert(format == DCRYPT_FORMAT_DOVECOT);
	test_assert(version == DCRYPT_KEY_VERSION_2);
	test_assert(kind == DCRYPT_KEY_KIND_PRIVATE);
	test_assert(enc_type == DCRYPT_KEY_ENCRYPTION_TYPE_PASSWORD);
	test_assert(enc_hash == NULL);
	test_assert(key_hash != NULL);

	dcrypt_keypair_unref(&p1);

	test_end();
}

static void test_password_change(void)
{
	test_begin("test_password_change");

	const char *pw1 = "first password";
	struct dcrypt_keypair orig;
	const char *error = NULL;

	bool ret = dcrypt_keypair_generate(&orig,
		DCRYPT_KEY_EC, 0, SN_secp521r1, &error);
	test_assert(ret == TRUE);

	string_t *buf = t_str_new(4096);
	ret = dcrypt_key_store_private(orig.priv,
		DCRYPT_FORMAT_DOVECOT, SN_aes_256_ctr, buf, pw1, NULL, &error);
	test_assert(ret == TRUE);

	/* load the pw-encrypted key */
	struct dcrypt_private_key *k1_priv = NULL;
	ret = dcrypt_key_load_private(&k1_priv, str_c(buf), pw1, NULL, &error);
	test_assert(ret == TRUE);

	/* encrypt a key with the pw-encrypted key k1 */
	struct dcrypt_keypair k2;
	ret = dcrypt_keypair_generate(&k2,
		DCRYPT_KEY_EC, 0, SN_secp521r1, &error);
	test_assert(ret == TRUE);

	string_t *buf2 = t_str_new(4096);
	struct dcrypt_public_key *k1_pub = NULL;
	dcrypt_key_convert_private_to_public(k1_priv, &k1_pub);
	ret = dcrypt_key_store_private(k2.priv,
		DCRYPT_FORMAT_DOVECOT, "ecdh-"SN_aes_256_ctr, buf2,
		NULL, k1_pub, &error);
	test_assert(ret == TRUE);

	/* change the password */
	const char *pw2 = "second password";
	string_t *buf3 = t_str_new(4096);

	/* encrypt k1 with pw2 */
	ret = dcrypt_key_store_private(k1_priv,
		DCRYPT_FORMAT_DOVECOT, SN_aes_256_ctr, buf3, pw2, NULL, &error);
	test_assert(ret == TRUE);

	/* load the pw2 encrypted key */
	struct dcrypt_private_key *k2_priv = NULL;
	ret = dcrypt_key_load_private(&k2_priv, str_c(buf3), pw2, NULL, &error);
	test_assert(ret == TRUE);

	/* load the key that was encrypted with pw1 using the pw2 encrypted key */
	struct dcrypt_private_key *k3_priv = NULL;
	ret = dcrypt_key_load_private(&k3_priv,
		str_c(buf2), NULL, k2_priv, &error);
	test_assert(ret == TRUE);

	dcrypt_key_unref_private(&k1_priv);
	dcrypt_key_unref_public(&k1_pub);
	dcrypt_key_unref_private(&k2_priv);
	dcrypt_key_unref_private(&k3_priv);
	dcrypt_keypair_unref(&orig);
	dcrypt_keypair_unref(&k2);

	test_end();
}

static void test_load_invalid_keys(void)
{
	test_begin("test_load_invalid_keys");

	static const struct {
		const char *key;
		const char *error;
		bool public;
	} invalid_keys[] = {
		{
			.key = "1:716:0301EB00973C4EFC8FCECA4EA33E941F50B561199A51"
			       "59BCB6C2EED9DD1D62D65E38A254979D89E28F0C28883E71EE"
			       "2AD264CD16B863FA094A8F6F69A56B62E8918040:7c9a1039e"
			       "a2e4fed73e81dd3ffc3fa22ea4a28352939adde7bf8ea858b0"
			       "0fa4f",
			.error =
				"Dovecot v1 key format uses tab to separate fields",
			.public = TRUE,
		},
		{
			.key = "2:305e301006072a8648ce3d020106052b81040026034a0002"
			       "03fcc90034fa03d6fb79a0fc8b3b43c3398f68e76029307360"
			       "cdcb9e27bb7e84b3c19dfb7244763bc4d442d216f09b7b7945"
			       "ed9d182f3156550e9ee30b237a0217dbf79d28975f31:86706"
			       "b69d1f640011a65d26a42f2ba20a619173644e1cc7475eb1d9"
			       "0966e84dc",
			.error = "key is not private",
			.public = FALSE,
		},
		/* JWT ECDSA: Missing kty */
		{
			.key = "{"
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "Missing kty parameter",
			.public = FALSE,
		},
		/* JWT ECDSA: Missing curve */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "Missing crv parameter",
			.public = FALSE,
		},
		/* JWT ECDSA: Unsupported curve */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"secp384k5\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "Unsupported curve: secp384k5",
			.public = FALSE,
		},
		/* JWT ECDSA: Wrong curve for key */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-384\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "point is not on curve",
			.public = FALSE,
		},
		/* JWT ECDSA: Missing private key */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "key is not private",
			.public = FALSE,
		},
		/* JWT ECDSA: Missing public key */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "Missing x parameter",
			.public = FALSE,
		},
		/* JWT ECDSA: Missing x */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "Missing x parameter",
			.public = FALSE,
		},
		/* JWT ECDSA: Missing y */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "Missing y parameter",
			.public = FALSE,
		},
		/* JWT ECDSA: d does not match x,y */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"I_HrrKbVygrMsHcF3jDmQzXorfnzWb9ZGgZshvjOo9k\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"V3zIBTnVTKY14HZP9a2lXgReyq6-EeOrCoZf76KUlEc\","
			       "\"alg\":\"ES256\""
			       "}",
#ifdef HAVE_OPENSSL3
			.error = "Private key did not match with public key",
#else
			.error = "invalid private key",
#endif
			.public = FALSE,
		},
		/* JWT ECDSA: x,y does not match d */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"x\":\"YlM4gDHMvdBUG7jD9rle5H2xQrYFdd2CeL_UnF9TyVQ\","
			       "\"y\":\"GNg7QEUgyjyE7DBc8ciuu9JAg9bJlaFvP2gLpexrjsw\","
			       "\"alg\":\"ES256\""
			       "}",
#ifdef HAVE_OPENSSL3
			.error = "Private key did not match with public key",
#else
			.error = "invalid private key",
#endif
			.public = FALSE,
		},
		/* JWT ECDSA: y does not match d, x */
		{
			.key = "{"
			       "\"kty\":\"EC\","
			       "\"d\":\"gSGuVf7wU1eT_QTyIuT57UgKm8gh5NYi6TaGTLOOZ28\","
			       "\"use\":\"sig\","
			       "\"crv\":\"P-256\","
			       "\"x\":\"-TjShNC76Uconyoo25WUmm9BuuDn5gmx2T14d6i5vgQ\","
			       "\"y\":\"GNg7QEUgyjyE7DBc8ciuu9JAg9bJlaFvP2gLpexrjsw\","
			       "\"alg\":\"ES256\""
			       "}",
			.error = "point is not on curve",
			.public = FALSE,
		},
		/* JWT RSA: Missing d */
		{
			.key = "{"
			       "\"p\": \"0Il4JCQvWtDxyVEHd18rqxhXzdzIaJ3Xq5311ppIXs-oNCe2G2eTAE-CRiePOE0aQ0rl0fjkEeL8kRZZa17npQ\","
			       "\"kty\": \"RSA\","
			       "\"q\": \"stp6wLoE3XI3oITZO73DkhpDpuNpZ4uMHCg8GCcj784xhLtlPF_hiPgNMgT7tS4JFHFwn7V5GEG3Rk8ThDVvPQ\","
			       "\"e\": \"AQAB\","
			       "\"use\": \"sig\","
			       "\"n\": \"kbGOl_HS6aYs8Ya2Y-OMlK8YcaGldcLanU6wF8nCI0WnedR_DnzZllDhWr7o8h0J5BKuL7Hop_8rn5zSEva213_Zpy3cE5DdrWtdpGyyz9cTceuhukvFSBfw_D4HOQdigRYwerl8Oq6kqCYDL5ui-TmYDLbL_oVdXshfMsU2vVE\""
			       "}",
			.error = "key is not private",
			.public = FALSE,
		},
		/* JWT RSA: Missing e */
		{
			.key = "{"
			       "\"p\": \"0Il4JCQvWtDxyVEHd18rqxhXzdzIaJ3Xq5311ppIXs-oNCe2G2eTAE-CRiePOE0aQ0rl0fjkEeL8kRZZa17npQ\","
			       "\"kty\": \"RSA\","
			       "\"q\": \"stp6wLoE3XI3oITZO73DkhpDpuNpZ4uMHCg8GCcj784xhLtlPF_hiPgNMgT7tS4JFHFwn7V5GEG3Rk8ThDVvPQ\","
			       "\"d\": \"CqxINudXPRiYWEU3HVAxHz9IeiKOXXcdzsJR8hwsparXnvwrJqOMyQ85ww0TQZFRBS09J29QDOaLipDRbuQ19q0c7k0ek_sIrrzx9iulSCPdrbhdw0LS48HfsJxoD5xFg8E5BtDAjnd0P3eUrtG3R1rZXpvnlMd6-kLW-WAyGnE\","
			       "\"use\": \"sig\","
			       "\"n\": \"kbGOl_HS6aYs8Ya2Y-OMlK8YcaGldcLanU6wF8nCI0WnedR_DnzZllDhWr7o8h0J5BKuL7Hop_8rn5zSEva213_Zpy3cE5DdrWtdpGyyz9cTceuhukvFSBfw_D4HOQdigRYwerl8Oq6kqCYDL5ui-TmYDLbL_oVdXshfMsU2vVE\""
			       "}",
			.error = "Missing e parameter",
			.public = FALSE,
		},
		/* JWT RSA: Missing n */
		{
			.key = "{"
			       "\"p\": \"0Il4JCQvWtDxyVEHd18rqxhXzdzIaJ3Xq5311ppIXs-oNCe2G2eTAE-CRiePOE0aQ0rl0fjkEeL8kRZZa17npQ\","
			       "\"kty\": \"RSA\","
			       "\"q\": \"stp6wLoE3XI3oITZO73DkhpDpuNpZ4uMHCg8GCcj784xhLtlPF_hiPgNMgT7tS4JFHFwn7V5GEG3Rk8ThDVvPQ\","
			       "\"d\": \"CqxINudXPRiYWEU3HVAxHz9IeiKOXXcdzsJR8hwsparXnvwrJqOMyQ85ww0TQZFRBS09J29QDOaLipDRbuQ19q0c7k0ek_sIrrzx9iulSCPdrbhdw0LS48HfsJxoD5xFg8E5BtDAjnd0P3eUrtG3R1rZXpvnlMd6-kLW-WAyGnE\","
			       "\"e\": \"AQAB\","
			       "\"use\": \"sig\""
			       "}",
			.error = "Missing n parameter",
			.public = FALSE,
		},
		/* JWT RSA: Mismatch p,q and d */
		{
			.key = "{"
			       "\"p\": \"7v5Z9uz-SES2yQ1lWTvYIqxW7B6avGJcI6W_t5c5JDzLxmT3OQ-kw9oJV7oYvFVagIVgmTgP1ymvbcfYzDSKKQ\","
			       "\"kty\": \"RSA\","
			       "\"q\": \"sdZWMrIiOa8XJFtRkHKZE5sp6PTvTH1H52Zcr7O14j39zMmR-i9GL1-uI_EQGBA0TK-zxnZ-incUm2cWirwVbw\","
			       "\"d\": \"CqxINudXPRiYWEU3HVAxHz9IeiKOXXcdzsJR8hwsparXnvwrJqOMyQ85ww0TQZFRBS09J29QDOaLipDRbuQ19q0c7k0ek_sIrrzx9iulSCPdrbhdw0LS48HfsJxoD5xFg8E5BtDAjnd0P3eUrtG3R1rZXpvnlMd6-kLW-WAyGnE\","
			       "\"e\": \"AQAB\","
			       "\"use\": \"sig\","
			       "\"n\": \"kbGOl_HS6aYs8Ya2Y-OMlK8YcaGldcLanU6wF8nCI0WnedR_DnzZllDhWr7o8h0J5BKuL7Hop_8rn5zSEva213_Zpy3cE5DdrWtdpGyyz9cTceuhukvFSBfw_D4HOQdigRYwerl8Oq6kqCYDL5ui-TmYDLbL_oVdXshfMsU2vVE\""
			       "}",
			.error = "Cannot derive rsa primes",
			.public = FALSE,
		},
		/* JWT RSA: Mismatch n and p,q,d */
		{
			.key = "{"
			       "\"p\": \"0Il4JCQvWtDxyVEHd18rqxhXzdzIaJ3Xq5311ppIXs-oNCe2G2eTAE-CRiePOE0aQ0rl0fjkEeL8kRZZa17npQ\","
			       "\"kty\": \"RSA\","
			       "\"q\": \"stp6wLoE3XI3oITZO73DkhpDpuNpZ4uMHCg8GCcj784xhLtlPF_hiPgNMgT7tS4JFHFwn7V5GEG3Rk8ThDVvPQ\","
			       "\"d\": \"CqxINudXPRiYWEU3HVAxHz9IeiKOXXcdzsJR8hwsparXnvwrJqOMyQ85ww0TQZFRBS09J29QDOaLipDRbuQ19q0c7k0ek_sIrrzx9iulSCPdrbhdw0LS48HfsJxoD5xFg8E5BtDAjnd0P3eUrtG3R1rZXpvnlMd6-kLW-WAyGnE\","
			       "\"e\": \"AQAB\","
			       "\"use\": \"sig\","
			       "\"n\": \"pgX1S7R5QI9c2Y7X6KXgUyJdOLJP3DZWBR-NR7w96rHOayKeAHKPiyg9vyGzV8rB_uePbmrnhBAZ42IDlXW_AieJGhPLYkH34d4FX8cC7mmWWXXjolajZWoW5pCg2Ilkk47R1osXGkS6Ta97ODtAvzw7PAJq1jFFPjYXVmo5RMc\""
			       "}",
			.error = "Cannot derive rsa primes",
			.public = FALSE,
		},
		/* JWT RSA: Mismatch e */
		{
			.key = "{" \
				"\"p\": \"0Il4JCQvWtDxyVEHd18rqxhXzdzIaJ3Xq5311ppIXs-oNCe2G2eTAE-CRiePOE0aQ0rl0fjkEeL8kRZZa17npQ\"," \
				"\"kty\": \"RSA\"," \
				"\"q\": \"stp6wLoE3XI3oITZO73DkhpDpuNpZ4uMHCg8GCcj784xhLtlPF_hiPgNMgT7tS4JFHFwn7V5GEG3Rk8ThDVvPQ\"," \
				"\"d\": \"CqxINudXPRiYWEU3HVAxHz9IeiKOXXcdzsJR8hwsparXnvwrJqOMyQ85ww0TQZFRBS09J29QDOaLipDRbuQ19q0c7k0ek_sIrrzx9iulSCPdrbhdw0LS48HfsJxoD5xFg8E5BtDAjnd0P3eUrtG3R1rZXpvnlMd6-kLW-WAyGnE\"," \
				"\"e\": \"AQAC\"," \
				"\"use\": \"sig\"," \
				"\"n\": \"kbGOl_HS6aYs8Ya2Y-OMlK8YcaGldcLanU6wF8nCI0WnedR_DnzZllDhWr7o8h0J5BKuL7Hop_8rn5zSEva213_Zpy3cE5DdrWtdpGyyz9cTceuhukvFSBfw_D4HOQdigRYwerl8Oq6kqCYDL5ui-TmYDLbL_oVdXshfMsU2vVE\"" \
			"}",
			.error = "Cannot derive rsa primes",
			.public = FALSE,
		},
#ifdef HAVE_X25519
		/* JWT EdDSA: Missing d */
		{
			.key = "{"
			       "\"kty\": \"OKP\","
			       "\"use\": \"sig\","
			       "\"crv\": \"X25519\","
			       "\"x\": \"JCyCLQ6SqDZbqfzu-HCmet3dQI-iGLChRcYEshx7vns\""
			       "}",
			.error = "key is not private",
			.public = FALSE,
		},
		/* JWT EdDSA: Missing x*/
		{
			.key = "{"
			       "\"kty\": \"OKP\","
			       "\"d\": \"LnPo87ilJKiaF1u6Q59QRUvxJlMs_CJshtLiB29hhlA\","
			       "\"use\": \"sig\","
			       "\"crv\": \"X25519\""
			       "}",
			.error = "Missing x parameter",
			.public = FALSE,
		},
		/* JWT EdDSA: Curve mismatch */
		{
			.key = "{"
			       "\"kty\": \"OKP\","
			       "\"d\": \"LnPo87ilJKiaF1u6Q59QRUvxJlMs_CJshtLiB29hhlA\","
			       "\"use\": \"sig\","
			       "\"crv\": \"X448\","
			       "\"x\": \"JCyCLQ6SqDZbqfzu-HCmet3dQI-iGLChRcYEshx7vns\""
			       "}",
#ifdef HAVE_OPENSSL3
			.error = "Unknown error",
#else
			.error = "key setup failed",
#endif
			.public = FALSE,
		},
#endif
	};

	for (size_t i = 0; i < N_ELEMENTS(invalid_keys); i++) {
		struct dcrypt_keypair pair;
		i_zero(&pair);
		bool ret;
		const char *error = NULL;
		if (invalid_keys[i].public) {
			ret = dcrypt_key_load_public(
				&pair.pub, invalid_keys[i].key, &error);
		} else {
			ret = dcrypt_key_load_private(&pair.priv,
						      invalid_keys[i].key, NULL,
						      NULL, &error);
		}
		test_assert_idx(ret == FALSE, i);
		test_assert_idx(error != NULL, i);
		test_assert_idx(error != NULL && strstr(error, invalid_keys[i].error) != NULL,
				i);
		if (ret)
			dcrypt_keypair_unref(&pair);
	}

	test_end();
}

static void test_raw_keys(void)
{

	test_begin("test_raw_keys");

	const char *error;
	ARRAY_TYPE(dcrypt_raw_key) priv_key;
	ARRAY_TYPE(dcrypt_raw_key) pub_key;
	pool_t pool = pool_datastack_create();

	enum dcrypt_key_type t;

	p_array_init(&priv_key, pool, 2);
	p_array_init(&pub_key, pool, 2);

	/* generate ECC key */
	struct dcrypt_keypair pair;
	i_assert(dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0, SN_X9_62_prime256v1, &error));

	/* store it */
	test_assert(dcrypt_key_store_private_raw(pair.priv, pool, &t, &priv_key,
		    NULL));
	test_assert(dcrypt_key_store_public_raw(pair.pub, pool, &t, &pub_key,
		    NULL));
	dcrypt_keypair_unref(&pair);

	/* load it */
	test_assert(dcrypt_key_load_private_raw(&pair.priv, t, &priv_key,
		    NULL));
	test_assert(dcrypt_key_load_public_raw(&pair.pub, t, &pub_key,
		    NULL));

	dcrypt_keypair_unref(&pair);

	/* test load known raw private key */
	const char *curve = SN_X9_62_prime256v1;
	const unsigned char priv_key_data[] = {
		0x16, 0x9e, 0x62, 0x36, 0xaf, 0x9c, 0xae, 0x0e, 0x71, 0xda,
		0xf2, 0x63, 0xe2, 0xe0, 0x5d, 0xf1, 0xd5, 0x35, 0x8c, 0x2b,
		0x68, 0xf0, 0x2a, 0x69, 0xc4, 0x5d, 0x3d, 0x1c, 0xde, 0xa1,
		0x9b, 0xd3
	};

	/* create buffers */
	struct dcrypt_raw_key *item;
	ARRAY_TYPE(dcrypt_raw_key) static_key;
	t_array_init(&static_key, 2);

	/* Add OID */
	buffer_t *buf = t_buffer_create(32);
	test_assert(dcrypt_name2oid(curve, buf, &error));
	item = array_append_space(&static_key);
	item->parameter = buf->data;
	item->len = buf->used;

	/* Add key data */
	item = array_append_space(&static_key);
	item->parameter = priv_key_data;
	item->len = sizeof(priv_key_data);

	/* Try load it */
	test_assert(dcrypt_key_load_private_raw(&pair.priv, t,
						&static_key, NULL));

	/* See what we got */
	buf = t_buffer_create(128);
	test_assert(dcrypt_key_store_private(pair.priv, DCRYPT_FORMAT_DOVECOT,
					     NULL, buf, NULL, NULL, NULL));
	test_assert_strcmp(str_c(buf),
			   "2:1.2.840.10045.3.1.7:0:00000020169e6236af9cae0e71d"
			   "af263e2e05df1d5358c2b68f02a69c45d3d1cdea19bd3:21d11"
			   "6b7b3e5c52e81f0437a10b0116cfafc467fb1b96e48926d0216"
			   "68fc1bea");

	/* try to load public key, too */
	const unsigned char pub_key_data[] = {
		0x04, 0xe8, 0x7c, 0x6d, 0xa0, 0x29, 0xfe, 0x5d, 0x16, 0x1a,
		0xd6, 0x6a, 0xc6, 0x1c, 0x78, 0x8a, 0x36, 0x0f, 0xfb, 0x64,
		0xe7, 0x7f, 0x58, 0x13, 0xb3, 0x80, 0x1f, 0x99, 0x45, 0xee,
		0xa9, 0x4a, 0xe2, 0xde, 0xf3, 0x88, 0xc6, 0x37, 0x72, 0x7f,
		0xbe, 0x97, 0x02, 0x94, 0xb2, 0x21, 0x60, 0xa4, 0x98, 0x4e,
		0xfb, 0x46, 0x19, 0x61, 0x4c, 0xc5, 0xe1, 0x9f, 0xe9, 0xb2,
		0xd2, 0x4d, 0xae, 0x83, 0x4b
	};

	array_clear(&static_key);

	/* Add OID */
	buf = t_buffer_create(32);
	test_assert(dcrypt_name2oid(curve, buf, &error));
	item = array_append_space(&static_key);
	item->parameter = buf->data;
	item->len = buf->used;

	/* Add key data */
	item = array_append_space(&static_key);
	item->parameter = pub_key_data;
	item->len = sizeof(pub_key_data);

	/* See what we got */
	test_assert(dcrypt_key_load_public_raw(&pair.pub, t,
					       &static_key, NULL));
	buf = t_buffer_create(128);
	test_assert(dcrypt_key_store_public(pair.pub, DCRYPT_FORMAT_DOVECOT,
					    buf, NULL));
	test_assert_strcmp(str_c(buf),
		"2:3039301306072a8648ce3d020106082a8648ce3d03010703220003e87c6d"
		"a029fe5d161ad66ac61c788a360ffb64e77f5813b3801f9945eea94ae2:21d"
		"116b7b3e5c52e81f0437a10b0116cfafc467fb1b96e48926d021668fc1bea");
	dcrypt_keypair_unref(&pair);

	test_end();
}

static void test_sign_verify_rsa(void)
{
	const char *error = NULL;
	bool valid;
	struct dcrypt_private_key *priv_key = NULL;
	struct dcrypt_public_key *pub_key = NULL;

	buffer_t *signature =
		buffer_create_dynamic(pool_datastack_create(), 128);
	const char *data = "signed data";

	test_begin("sign and verify (rsa)");
	const char *key =
"-----BEGIN PRIVATE KEY-----\n"
"MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBALz2rTYj017MEtD6\n"
"i2flctgTtL4awpTPn2iCvjkMD/owj2N7LRbnpJ5ZDUUkPW8OEDH9NEEx86aFwg+w\n"
"GNzmxqRg5rA92iKouM4iU76IfCdtuYu4yyq57T2+C9mwqO5OvYXkM4VBjjcGr813\n"
"7huMcki104znz7HADYj/y8Nu0jyPAgMBAAECgYEAkJStMx92OrIqM3t/7p7AoFNz\n"
"l4EiIHo7ndtrcHqqPuOo0pUMitnyOrYoUR7JYo+AFL+Hm9p8co0lTpuOanaoxQk8\n"
"Hs9MDzvp4OjRyr0+mVSqKGJOVckXA1Bi0X6jbtOjm3bn7mp1ICPrnv6VB8VP1ef1\n"
"/NgcOai1RHEfXQWAWQECQQD7s3LqUFN5vdYuc/RQ98/NAuKUSvy7zU8tZ7r1Ea2w\n"
"RoxAcakc6Xh75u+9VhsbVyDHDEjWbTW5H2uqkPeotR2tAkEAwDDpS83xH6ilhNnP\n"
"Cors2WKKXZBkw+ZczThJXWIWrbo0zrTDYWYeo46HQRulJawW0iDEkVahk62uC7Go\n"
"Im5SqwJAXcShd/dK0dzOEOozx4I6kPaVMIerFc/Lwm+Vb70RRs1RbKSrStETiJ0l\n"
"DRUp7gqMdHr4G6H91KSG+Lke+mPW1QJAdG8tZ5dktWFepZWvMRvpUem5GeYYpfYx\n"
"0sJ+7+w1ARsGUxSAKcnMVhpLJs6wxpnzWWowrDxntyhJgRwoWHOt8QJBAPuX7gGH\n"
"Lxm7PpWgYYhnAiHGQmsiYEWZpTDHw3qODbSyANFjAKgaQZ3sHy4gdksmhbNJK60e\n"
"K7mLk9hTLlVPXJM=\n"
"-----END PRIVATE KEY-----";

	test_assert(dcrypt_key_load_private(&priv_key,
		key, NULL, NULL, &error));
	if (priv_key == NULL)
		i_fatal("%s", error);
	dcrypt_key_convert_private_to_public(priv_key, &pub_key);
	test_assert(dcrypt_sign(priv_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data), signature, 0, &error));
	/* verify signature */
	test_assert(dcrypt_verify(pub_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data),
		 signature->data, signature->used, &valid, 0, &error) && valid);

	dcrypt_key_unref_public(&pub_key);
	dcrypt_key_unref_private(&priv_key);

	test_end();
}

/* JWS PS* (RFC 7518 section 3.5) needs a salt as long as the digest.
   OpenSSL before 3.5 defaults to the longest salt that fits. */
static void test_sign_rsa_pss_salt_length(void)
{
	const char *data = "signed data";
	struct dcrypt_keypair pair;
	buffer_t *signature = t_buffer_create(128);
	string_t *pem = t_str_new(512);
	EVP_PKEY_CTX *pctx = NULL;
	const char *error;
	bool valid;

	test_begin("sign (rsa-pss) uses a digest-length salt");
	if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_RSA, 1024, NULL, &error))
		i_fatal("%s", error);
	test_assert(dcrypt_sign(pair.priv, SN_sha256,
				DCRYPT_SIGNATURE_FORMAT_DSS,
				data, strlen(data), signature,
				DCRYPT_PADDING_RSA_PKCS1_PSS, &error));
	test_assert(dcrypt_verify(pair.pub, SN_sha256,
				  DCRYPT_SIGNATURE_FORMAT_DSS,
				  data, strlen(data),
				  signature->data, signature->used, &valid,
				  DCRYPT_PADDING_RSA_PKCS1_PSS, &error) && valid);

	/* dcrypt cannot report the salt length, so verify with OpenSSL
	   requiring a digest-length salt: a longer one fails. */
	if (!dcrypt_key_store_public(pair.pub, DCRYPT_FORMAT_PEM, pem, &error))
		i_fatal("%s", error);
	BIO *bio = BIO_new_mem_buf(str_data(pem), (int)str_len(pem));
	EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
	i_assert(pkey != NULL);
	EVP_MD_CTX *dctx = EVP_MD_CTX_new();
	test_assert(EVP_DigestVerifyInit(dctx, &pctx, EVP_sha256(), NULL,
					 pkey) == 1 &&
		    EVP_PKEY_CTX_set_rsa_padding(pctx,
						 RSA_PKCS1_PSS_PADDING) == 1 &&
		    EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,
						     RSA_PSS_SALTLEN_DIGEST) == 1 &&
		    EVP_DigestVerify(dctx, signature->data, signature->used,
				     (const unsigned char *)data,
				     strlen(data)) == 1);
	EVP_MD_CTX_free(dctx);
	EVP_PKEY_free(pkey);
	BIO_free(bio);
	/* a failed check leaves errors later dcrypt calls would report */
	ERR_clear_error();

	dcrypt_keypair_unref(&pair);
	test_end();
}

static void test_sign_verify_ecdsa(void)
{
	const char *error = NULL;
	bool valid;
	struct dcrypt_private_key *priv_key = NULL;
	struct dcrypt_public_key *pub_key = NULL;

	buffer_t *signature =
		buffer_create_dynamic(pool_datastack_create(), 128);
	const char *data = "signed data";

	test_begin("sign and verify (ecdsa)");
	const char *key =
"-----BEGIN PRIVATE KEY-----\n"
"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZ4AMMyJ9XDl5lKM2\n"
"vusbT1OQ6VzBWBkB3/4syovaKtyhRANCAAQHTR+6L2qMh5fdcMZF+Y1rctBsq8Oy\n"
"7jZ4uV+MiuaoGNQ5sTxlcv6ETX/XrEDq4S/DUhFKzQ6u9VXYZImvRCT1\n"
"-----END PRIVATE KEY-----";

	test_assert(dcrypt_key_load_private(&priv_key,
		key, NULL, NULL, &error));
	if (priv_key == NULL)
		i_fatal("%s", error);
	dcrypt_key_convert_private_to_public(priv_key, &pub_key);
	test_assert(dcrypt_sign(priv_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		data, strlen(data), signature, 0, &error));
	/* verify signature */
	test_assert(dcrypt_verify(pub_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		data, strlen(data), signature->data,
		signature->used, &valid, 0, &error) && valid);

	dcrypt_key_unref_public(&pub_key);
	dcrypt_key_unref_private(&priv_key);

	test_end();
}

static void test_sign_verify_x962(void)
{
	const char *error = NULL;
	bool valid;
	struct dcrypt_private_key *priv_key = NULL;
	struct dcrypt_public_key *pub_key = NULL;

	buffer_t *signature =
		buffer_create_dynamic(pool_datastack_create(), 128);
	const char *data = "signed data";

	test_begin("sign and verify (x9.62)");
	const char *key =
"-----BEGIN PRIVATE KEY-----\n"
"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZ4AMMyJ9XDl5lKM2\n"
"vusbT1OQ6VzBWBkB3/4syovaKtyhRANCAAQHTR+6L2qMh5fdcMZF+Y1rctBsq8Oy\n"
"7jZ4uV+MiuaoGNQ5sTxlcv6ETX/XrEDq4S/DUhFKzQ6u9VXYZImvRCT1\n"
"-----END PRIVATE KEY-----";

	test_assert(dcrypt_key_load_private(&priv_key,
		key, NULL, NULL, &error));
	if (priv_key == NULL)
		i_fatal("%s", error);
	dcrypt_key_convert_private_to_public(priv_key, &pub_key);
	test_assert(dcrypt_sign(priv_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_X962,
		data, strlen(data), signature, 0, &error));
	/* verify signature */
	test_assert(dcrypt_verify(pub_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_X962,
		data, strlen(data), signature->data,
		signature->used, &valid, 0, &error) && valid);

	dcrypt_key_unref_public(&pub_key);
	dcrypt_key_unref_private(&priv_key);

	test_end();
}

static void test_sign_verify_x962_fixed_width(void)
{
	const char *error = NULL;
	bool valid;
	struct dcrypt_private_key *priv_key = NULL;
	struct dcrypt_public_key *pub_key = NULL;
	const char *data = "signed data";
	/* P-256 order is 256 bits, so the x9.62 signature is 2*32 bytes */
	const size_t expected_len = 2 * 32;

	test_begin("sign and verify (x9.62) fixed width");
	const char *key =
"-----BEGIN PRIVATE KEY-----\n"
"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZ4AMMyJ9XDl5lKM2\n"
"vusbT1OQ6VzBWBkB3/4syovaKtyhRANCAAQHTR+6L2qMh5fdcMZF+Y1rctBsq8Oy\n"
"7jZ4uV+MiuaoGNQ5sTxlcv6ETX/XrEDq4S/DUhFKzQ6u9VXYZImvRCT1\n"
"-----END PRIVATE KEY-----";

	test_assert(dcrypt_key_load_private(&priv_key, key, NULL, NULL, &error));
	if (priv_key == NULL)
		i_fatal("%s", error);
	dcrypt_key_convert_private_to_public(priv_key, &pub_key);

	/* ECDSA signing uses a random nonce, so r and s vary in length each
	   time. The x9.62 format must always be a fixed width regardless, and
	   the signature must round-trip back through verification. Loop enough
	   times to hit the cases where r or s has leading zero bytes. */
	for (unsigned int i = 0; i < 1000; i++) T_BEGIN {
		buffer_t *signature =
			buffer_create_dynamic(pool_datastack_create(), 128);
		bool ok = dcrypt_sign(priv_key, "sha256",
				      DCRYPT_SIGNATURE_FORMAT_X962,
				      data, strlen(data), signature, 0, &error);
		test_assert_idx(ok, i);
		test_assert_idx(signature->used == expected_len, i);
		test_assert_idx(dcrypt_verify(pub_key, "sha256",
					      DCRYPT_SIGNATURE_FORMAT_X962,
					      data, strlen(data),
					      signature->data, signature->used,
					      &valid, 0, &error) && valid, i);
	} T_END;

	dcrypt_key_unref_public(&pub_key);
	dcrypt_key_unref_private(&priv_key);

	test_end();
}

static void test_sign_verify_x962_curves(void)
{
	static const struct {
		const char *curve;
		const char *digest;
		size_t rs_len;
	} tests[] = {
		{ SN_secp384r1, "sha384", 48 },
		/* the DER signature is over 127 bytes long */
		{ SN_secp521r1, "sha512", 66 },
	};
	const char *data = "signed data";
	const char *error;
	bool valid;

	test_begin("sign and verify (x9.62) P-384 and P-521");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		struct dcrypt_keypair pair;
		buffer_t *signature = t_buffer_create(256);

		/* the signature is appended after existing data */
		buffer_append(signature, "prefix", 6);

		if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0,
					     tests[i].curve, &error))
			i_fatal("%s", error);
		test_assert_idx(dcrypt_sign(pair.priv, tests[i].digest,
					    DCRYPT_SIGNATURE_FORMAT_X962,
					    data, strlen(data), signature, 0,
					    &error), i);
		test_assert_idx(signature->used == 6 + 2 * tests[i].rs_len, i);
		test_assert_idx(memcmp(signature->data, "prefix", 6) == 0, i);
		const unsigned char *sig = CONST_PTR_OFFSET(signature->data, 6);
		test_assert_idx(dcrypt_verify(pair.pub, tests[i].digest,
					      DCRYPT_SIGNATURE_FORMAT_X962,
					      data, strlen(data),
					      sig, signature->used - 6,
					      &valid, 0, &error) && valid, i);
		dcrypt_keypair_unref(&pair);
	} T_END;
	test_end();
}

static void test_verify_x962_wrong_length(void)
{
	static const struct {
		const char *curve;
		const char *digest;
		size_t rs_len;
	} tests[] = {
		{ SN_X9_62_prime256v1, "sha256", 32 },
		{ SN_secp384r1, "sha384", 48 },
		{ SN_secp521r1, "sha512", 66 },
	};
	const char *data = "signed data";
	const char *error;
	bool valid;

	test_begin("verify (x9.62) wrong signature length");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		const size_t rs_len = tests[i].rs_len;
		struct dcrypt_keypair pair;
		buffer_t *signature = t_buffer_create(256);
		buffer_t *bad = t_buffer_create(256);

		if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0,
					     tests[i].curve, &error))
			i_fatal("%s", error);
		test_assert_idx(dcrypt_sign(pair.priv, tests[i].digest,
					    DCRYPT_SIGNATURE_FORMAT_X962,
					    data, strlen(data), signature, 0,
					    &error), i);
		test_assert_ucmp_idx(signature->used, ==, 2 * rs_len, i);
		const unsigned char *sig = signature->data;

		valid = FALSE;
		test_assert_idx(dcrypt_verify(pair.pub, tests[i].digest,
					      DCRYPT_SIGNATURE_FORMAT_X962,
					      data, strlen(data), sig,
					      2 * rs_len, &valid, 0, &error), i);
		test_assert_idx(valid, i);

		/* a zero byte in front of both halves is the same r and s */
		buffer_append_c(bad, '\0');
		buffer_append(bad, sig, rs_len);
		buffer_append_c(bad, '\0');
		buffer_append(bad, sig + rs_len, rs_len);
		test_assert_idx(!dcrypt_verify(pair.pub, tests[i].digest,
					       DCRYPT_SIGNATURE_FORMAT_X962,
					       data, strlen(data), bad->data,
					       bad->used, &valid, 0, &error), i);
		test_assert_strcmp_idx(error, "Invalid x9.62 signature", i);

		/* one byte missing from each half */
		buffer_set_used_size(bad, 0);
		buffer_append(bad, sig + 1, rs_len - 1);
		buffer_append(bad, sig + rs_len + 1, rs_len - 1);
		test_assert_idx(!dcrypt_verify(pair.pub, tests[i].digest,
					       DCRYPT_SIGNATURE_FORMAT_X962,
					       data, strlen(data), bad->data,
					       bad->used, &valid, 0, &error), i);
		test_assert_strcmp_idx(error, "Invalid x9.62 signature", i);

		/* odd length */
		test_assert_idx(!dcrypt_verify(pair.pub, tests[i].digest,
					       DCRYPT_SIGNATURE_FORMAT_X962,
					       data, strlen(data), sig,
					       2 * rs_len - 1, &valid, 0,
					       &error), i);
		test_assert_strcmp_idx(error, "Invalid x9.62 signature", i);

		/* empty */
		test_assert_idx(!dcrypt_verify(pair.pub, tests[i].digest,
					       DCRYPT_SIGNATURE_FORMAT_X962,
					       data, strlen(data), sig, 0,
					       &valid, 0, &error), i);
		test_assert_strcmp_idx(error, "Invalid x9.62 signature", i);
		dcrypt_keypair_unref(&pair);
	} T_END;
	test_end();
}

/* Signatures of "signed data" made with the openssl command line:
   openssl dgst -<digest> -sign <key> (DER). The x9.62 form is r and s
   padded to the curve order length. The P-256 and P-384 values have the top
   bit set in r and s, so their DER integers have a leading zero byte. P-521
   uses all 521 bits of r and s, and its DER is longer than 127 bytes. */
static void test_static_verify_x962_curves(void)
{
	static const struct {
		const char *digest;
		const char *pub_key;
		const char *x962_hex;
		const char *der_hex;
	} tests[] = {
		{
			"sha256",
"-----BEGIN PUBLIC KEY-----\n"
"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZorxe39DhRDed92iPMEy24py8BZk\n"
"Tzj6WbT/7Zgs4PgiaaU7/fXLhD53rA0sAe8WzMYiijcEQEopG8d3RtkE8w==\n"
"-----END PUBLIC KEY-----",
			"f951faeb67ac9585e382937f19e8bb886ab28bdeb532bbea154f6fdd2f29b6c7"
			"e66ddbe274e5df122eda9b7ae66c78c2dee5b2a1816a954c5a8b3dfe0fb296e4",
			"3046022100f951faeb67ac9585e382937f19e8bb886ab28bdeb532bbea154f6f"
			"dd2f29b6c7022100e66ddbe274e5df122eda9b7ae66c78c2dee5b2a1816a954c"
			"5a8b3dfe0fb296e4"
		}, {
			"sha384",
"-----BEGIN PUBLIC KEY-----\n"
"MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE5BhPtXGt6FzEJ9nex6sxgzvEQdzH5K0M\n"
"/y+FqtM7XPwMf/TcDqw+fVrcrLFWQDWdr/aKjZ2vaq1F2i1x/9sWJX3IzZmJViX1\n"
"+J0wJQKPaPOarJfg2Z91gCT1mjR3LgNK\n"
"-----END PUBLIC KEY-----",
			"f24978cb30982affc700fd50c2c670b39d989447018e6c2f1f148fc0cf3c3661"
			"981f6f70c4f62b3016b00019fed39819"
			"cdb98b801545e37269ccf51ef9307a06330a246c172abb4a8064dc788a49e601"
			"5237c597afd08f7d074e6852b57242f3",
			"3066023100f24978cb30982affc700fd50c2c670b39d989447018e6c2f1f148f"
			"c0cf3c3661981f6f70c4f62b3016b00019fed39819023100cdb98b801545e372"
			"69ccf51ef9307a06330a246c172abb4a8064dc788a49e6015237c597afd08f7d"
			"074e6852b57242f3"
		}, {
			"sha512",
"-----BEGIN PUBLIC KEY-----\n"
"MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQA4YhRLCq+gZWIvP3r3udST/ZTJXzh\n"
"Fuj4s/o+2gCjSMl2WGNoQrpQGfaYTnh/SgXc4khzvxty4g9y2QsmUy2vflsASHvb\n"
"YgR+C5eg/hsUV5NbeE0aahyFcq9kqUG9hyiHnYpVsUtdv9x8PXuBZBvsJ1vz+s0h\n"
"bIlljsF8gdY2Hhlbgfk=\n"
"-----END PUBLIC KEY-----",
			"0132696d1984677e52c7fb7ad302348932cf61b9a290002b63fe153cf2c9cc92"
			"f586cd5faacb8cb069a7a343752a9d67cd379450ae2682377367e5910c52c2c1"
			"9158"
			"0198b061d9b5a5723e4ade36164d462067e6a4e262b6a4a0b628d65aea4cb4b2"
			"88c6e6cdb77b1c8316bd9c171700c09ce86a53c767e5c48cce93eacbe627a041"
			"417f",
			"30818802420132696d1984677e52c7fb7ad302348932cf61b9a290002b63fe15"
			"3cf2c9cc92f586cd5faacb8cb069a7a343752a9d67cd379450ae2682377367e5"
			"910c52c2c1915802420198b061d9b5a5723e4ade36164d462067e6a4e262b6a4"
			"a0b628d65aea4cb4b288c6e6cdb77b1c8316bd9c171700c09ce86a53c767e5c4"
			"8cce93eacbe627a041417f"
		}
	};
	const char *data = "signed data";
	const char *error;
	bool valid;

	test_begin("static verify (ecdsa x9.62 and dss, P-256 P-384 P-521)");
	for (unsigned int i = 0; i < N_ELEMENTS(tests); i++) T_BEGIN {
		struct dcrypt_public_key *pub_key = NULL;
		buffer_t *x962 = t_buffer_create(160);
		buffer_t *der = t_buffer_create(160);

		test_assert_idx(dcrypt_key_load_public(&pub_key,
				tests[i].pub_key, &error), i);
		test_assert_cmp_idx(hex_to_binary(tests[i].x962_hex, x962),
				    ==, 0, i);
		test_assert_cmp_idx(hex_to_binary(tests[i].der_hex, der),
				    ==, 0, i);

		valid = FALSE;
		test_assert_idx(dcrypt_verify(pub_key, tests[i].digest,
					      DCRYPT_SIGNATURE_FORMAT_X962,
					      data, strlen(data), x962->data,
					      x962->used, &valid, 0, &error), i);
		test_assert_idx(valid, i);
		valid = FALSE;
		test_assert_idx(dcrypt_verify(pub_key, tests[i].digest,
					      DCRYPT_SIGNATURE_FORMAT_DSS,
					      data, strlen(data), der->data,
					      der->used, &valid, 0, &error), i);
		test_assert_idx(valid, i);

		/* a modified s is a valid length, but an invalid signature */
		unsigned char *sig = buffer_get_modifiable_data(x962, NULL);
		sig[x962->used - 1] ^= 1;
		valid = TRUE;
		test_assert_idx(dcrypt_verify(pub_key, tests[i].digest,
					      DCRYPT_SIGNATURE_FORMAT_X962,
					      data, strlen(data), x962->data,
					      x962->used, &valid, 0, &error), i);
		test_assert_idx(!valid, i);

		/* zero r and s */
		memset(sig, 0, x962->used);
		valid = TRUE;
		test_assert_idx(dcrypt_verify(pub_key, tests[i].digest,
					      DCRYPT_SIGNATURE_FORMAT_X962,
					      data, strlen(data), x962->data,
					      x962->used, &valid, 0, &error), i);
		test_assert_idx(!valid, i);
		dcrypt_key_unref_public(&pub_key);
	} T_END;
	test_end();
}

static void test_sign_dss_append(void)
{
	const char *data = "signed data";
	struct dcrypt_keypair pair;
	buffer_t *signature = t_buffer_create(256);
	const char *error;
	bool valid;

	test_begin("sign (dss) appends to the signature buffer");
	if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0,
				     SN_X9_62_prime256v1, &error))
		i_fatal("%s", error);
	buffer_append(signature, "prefix", 6);
	test_assert(dcrypt_sign(pair.priv, SN_sha256,
				DCRYPT_SIGNATURE_FORMAT_DSS,
				data, strlen(data), signature, 0, &error));
	test_assert(signature->used > 6);
	test_assert(memcmp(signature->data, "prefix", 6) == 0);
	test_assert(dcrypt_verify(pair.pub, SN_sha256,
				  DCRYPT_SIGNATURE_FORMAT_DSS,
				  data, strlen(data),
				  CONST_PTR_OFFSET(signature->data, 6),
				  signature->used - 6, &valid, 0, &error) &&
		    valid);
	dcrypt_keypair_unref(&pair);
	test_end();
}

static void test_static_verify_ecdsa(void)
{
	test_begin("static verify (ecdsa)");
	const char *input = "hello, world";
	const char *priv_key_pem =
"-----BEGIN PRIVATE KEY-----\n"
"MGcCAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcETTBLAgEBBCC25AkD65uhlZXCAdwN\n"
"yLJV2ui8A/CUyqyEMrezvwgMO6EkAyIAAybRUR3MsH0+0PQcDwkrXOJ9aePwzTQV\n"
"DN51+n1JCxbI\n"
"-----END PRIVATE KEY-----";
	const char *pub_key_pem =
"-----BEGIN PUBLIC KEY-----\n"
"MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADJtFRHcywfT7Q9BwPCStc4n1p4/DN\n"
"NBUM3nX6fUkLFsg=\n"
"-----END PUBLIC KEY-----";

	const unsigned char sig[] = {
		0x30,0x45,0x02,0x20,0x2c,0x76,0x20,0x5e,0xfc,0xa6,0x9e,0x16,
		0x44,0xb3,0xbc,0xbf,0xcc,0x43,0xc1,0x08,0x76,0x4a,0xe8,0x60,
		0xc5,0x9b,0x99,0x20,0x5b,0x44,0x33,0x5c,0x38,0x84,0x63,0xcb,
		0x02,0x21,0x00,0xa3,0x67,0xed,0x57,0xbf,0x59,0x46,0xb7,0x0c,
		0x7b,0xec,0x4f,0x78,0x14,0xec,0xfa,0x8d,0xa2,0x85,0x48,0xea,
		0xe1,0xaf,0x9e,0xbf,0x04,0xac,0x0e,0x41,0xfe,0x84,0x0e
	};

	struct dcrypt_keypair pair;
	bool valid;
	const char *error;

	i_zero(&pair);
	/* static key test */
	test_assert(dcrypt_key_load_public(&pair.pub, pub_key_pem, &error));
	test_assert(dcrypt_key_load_private(&pair.priv, priv_key_pem, NULL, NULL, &error));
	/* validate signature */
	test_assert(dcrypt_verify(pair.pub, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
				  input, strlen(input),
				  sig, sizeof(sig), &valid, 0, &error) &&
		    valid == TRUE);

	dcrypt_keypair_unref(&pair);

	test_end();
}

static void test_jwk_key(const char *jwk_key_json_in, const char *jwk_key_json_out,
			 const char *pem_key)
{
	const char *error ATTR_UNUSED;
	struct dcrypt_keypair pair;
	buffer_t *pem = t_buffer_create(256);
	i_zero(&pair);

	test_assert(dcrypt_key_load_public(&pair.pub, jwk_key_json_in, &error));
	test_assert(dcrypt_key_load_private(&pair.priv, jwk_key_json_in, NULL, NULL, &error));

	/* test accessors */
	test_assert_strcmp(dcrypt_key_get_id_public(pair.pub), "123");
	test_assert(dcrypt_key_get_usage_public(pair.pub) == DCRYPT_KEY_USAGE_SIGN);

	/* make sure we got the right key */
	test_assert(dcrypt_key_store_public(pair.pub, DCRYPT_FORMAT_PEM, pem, &error));
	const char *pem_result = str_c(pem);
	if (pem_result[strlen(pem_result)-1] != '\n')
		str_append_c(pem, '\n');
	test_assert_strcmp(str_c(pem), pem_key);

	i_assert(pair.priv != NULL);

	str_truncate(pem, 0);
	test_assert(dcrypt_key_store_private(pair.priv, DCRYPT_FORMAT_JWK, NULL, pem, NULL, NULL, &error));
	test_assert_strcmp(str_c(pem), jwk_key_json_out);

	dcrypt_keypair_unref(&pair);
}

static void test_jwk_keys(void)
{
	/* Make sure to get PEM output using something else */
	struct {
		const char *json_in;
		const char *json_out;
		const char *pem;
	} cases[] = {
		{
			.json_in = "{\"kty\":\"EC\","
				"\"crv\":\"P-256\","
				"\"x\":\"Kp0Y4-Wpt-D9t_2XenFIj0LmvaZByLG69yOisek4aMI\","
				"\"y\":\"wjEPB5BhH5SRPw1cCN5grWrLCphrW19fCFR8p7c9O5o\","
				"\"use\":\"sig\","
				"\"kid\":\"123\","
				"\"d\":\"Po2z9rs86J2Qb_xWprr4idsWNPlgKf3G8-mftnE2ync\"}",
			.json_out = "{\"kty\":\"EC\","
				"\"crv\":\"P-256\","
				"\"x\":\"Kp0Y4-Wpt-D9t_2XenFIj0LmvaZByLG69yOisek4aMI\","
				"\"y\":\"wjEPB5BhH5SRPw1cCN5grWrLCphrW19fCFR8p7c9O5o\","
				"\"use\":\"sig\","
				"\"kid\":\"123\","
				"\"d\":\"Po2z9rs86J2Qb_xWprr4idsWNPlgKf3G8-mftnE2ync\"}",
			.pem = "-----BEGIN PUBLIC KEY-----\n"
			       "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKp0Y4+Wpt+D9t/2XenFIj0LmvaZB\n"
			       "yLG69yOisek4aMLCMQ8HkGEflJE/DVwI3mCtassKmGtbX18IVHyntz07mg==\n"
			       "-----END PUBLIC KEY-----\n",
		},
		{ .json_in = "{\"kty\":\"RSA\","
			  "\"n\":\"vvznTCNpPXQW_HND7U3gGEzSiu_kgRrv2fUCD1HqycgLlz2bToo"
			  "OQjPLnx-2I1d6kw4PjSCGnLxVRMkFF7IK0SoJ1pN5vYbTX3R3Ns"
			  "D2WnQQubjLiQKlj7S18n-jyL7T4-hDGRG4tqEa_5LwAptooOD64"
			  "3JeJJYF8scVeKNYtR8\","
			  "\"e\":\"AQAB\","
			  "\"use\":\"sig\","
			  "\"kid\":\"123\","
			  "\"d\":\"igf0DpYFKHHvbvLLZAWFcWqMO_fW2Owj7w1hOLtGiiD3J45R4Xhr"
			  "h7MxdcaQd4hwwTlHSgL45uxCYB08ffyiTXq9RQyiA9bZC8Xz9gP"
			  "MzjzztG7uCY8us24wu_B0vdi-UPcV8Qe3P7zu2nlpvJFMmnW5C9"
			  "0sWZO--MwshVWtjlk\"}",
		  .json_out = "{\"kty\":\"RSA\","
			  "\"n\":\"vvznTCNpPXQW_HND7U3gGEzSiu_kgRrv2fUCD1HqycgLlz2bTooOQjPLnx"
			  "-2I1d6kw4PjSCGnLxVRMkFF7IK0SoJ1pN5vYbTX3R3NsD2WnQQubjLiQKlj7S18n-j"
			  "yL7T4-hDGRG4tqEa_5LwAptooOD643JeJJYF8scVeKNYtR8\","
			  "\"e\":\"AQAB\",\"use\":\"sig\",\"kid\":\"123\","
			  "\"d\":\"igf0DpYFKHHvbvLLZAWFcWqMO_fW2Owj7w1hOLtGiiD3J45R4Xhrh7Mxdca"
			  "Qd4hwwTlHSgL45uxCYB08ffyiTXq9RQyiA9bZC8Xz9gPMzjzztG7uCY8us24wu_B0vd"
			  "i-UPcV8Qe3P7zu2nlpvJFMmnW5C90sWZO--MwshVWtjlk\",\"p\":\"7WD6fHlqSGf"
			  "ukEULSrEwD77Roxlhzmb-FuCq-wNUUvphOlxIzWzT3p0et1PkgSWhmax2QAzLRaS1ee"
			  "XhjJYWOw\",\"q\":\"zfhOeQ-TN1hrAsyxtWTrNe45HxThb_He8xJm5cOiGa85gEZF"
			  "6mmawWsZiXMmJ9UTMC0j8ZJ09Y3U8bUU2lnabQ\",\"dp\":\"mB2WRt_TYPThJqhoF"
			  "QQ4xU5FrtvcFlVfrC9qwhIfHlF-rtRmfuWnW7eZ8GcdPjlsNjsTR_Yq6MUk2imbAOlI"
			  "8w\",\"dq\":\"Xe9t0paA3I_tlgRG0-SnxRvVX1CFlClqNc9hsE4toqsgfVkPT95D3"
			  "wx6RA6JC0eJDcK4jtbtkoPR5z5fuUmbbQ\",\"qi\":\"YAowniOLomk52oiRbA3o0B"
			  "QwRKAPbXtRBYJbxsLL4XuISWcvQ6II54D6uziqyjKc4VifvngRC3mEmEyGaEudFA\"}",
		  .pem = "-----BEGIN PUBLIC KEY-----\n"
			 "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC+/OdMI2k9dBb8c0PtTeAYTNKK\n"
			 "7+SBGu/Z9QIPUerJyAuXPZtOig5CM8ufH7YjV3qTDg+NIIacvFVEyQUXsgrRKgnW\n"
			 "k3m9htNfdHc2wPZadBC5uMuJAqWPtLXyf6PIvtPj6EMZEbi2oRr/kvACm2ig4Prj\n"
			 "cl4klgXyxxV4o1i1HwIDAQAB\n"
			 "-----END PUBLIC KEY-----\n" },
		{.json_in = "{" \
			"\"p\": \"3sx9h7zkPBGs0cnvEFLABeEZ8ew4Jdh1y2r-coJRmPy2rX"
			"0fh4kw2trqYZirGUqOj4Gz6yf6-_nB3W4QHZamLdl1zADHuV-OM6Tk2"
			"DTVctgbwasXnFjvIgOh6FZZyWXhgSnoLdwUTRjDyDzQqOZ0ttb8mnPD"
			"ZmXFyM2GnAu4CSk\","
			"\"kty\": \"RSA\","
			"\"q\": \"lMrUzcLmjz_yUbFx7c4rdO0KYQ6GU7hZ5K2LjEOM4l3OLw"
			"EBMxm_CeS5_qZhiOgbKklovlu6hGuxzn0asPax9EhpDt8W3PYZoQjYc"
			"2SwtOuB7wudtZMFHX_L19Tv6Q3EN8fkqQFGoiiRDrPi4MePy-MNBbBD"
			"3otbWIg65fmqbkk\","
			"\"d\": \"O5jrumGNlc3BOfyTUxYGlZPvgYA-qII64dsDwXtTwbqmwi"
			"63km_ij7yVZiMX8oSOkR5UVwK0VsdX4Zq6LPCjeg80Xjd-noYwQ9A5h"
			"AW1YNKDN5IMYqIPXSF0rPpbwaGzLUPToZORblqKkrOfCuvkUB9RY7A1"
			"fyYxad7b9I178R3RiT9pyfC_8axEBnkXjfo_HehBkGKK-8I9cetxzDA"
			"8xEJekja1V5nnzWq7_fO2VtEu5L_W-JxAtPWT-Hh484OzZrOmZo93HW"
			"vml5D7ezJMslTx90hHkxqf66c0x7gmmLsU8GmI5yBsZitz5lQrYR6jY"
			"nfsm3Ye87VcfwMMUa1qgQ\","
			"\"e\": \"AQAB\","
			"\"use\": \"sig\","
			"\"kid\": \"123\","
			"\"qi\": \"JWvEuWge1CB6lrFsBHtco3pfC-xUOBtQArH7H3bGH5I_b"
			"Ewxqvtnau3WH89DOXDoZsKBIuuoIl_rW9640pRpp9UOoLrE7jGqevDj"
			"mcq2ZwKMIGp9XeAs2zMm08-sQmFp6NAfhjFhBhvH2ITqrLs49cHNvtL"
			"g8WVpiDJRnHEgKSQ\","
			"\"dp\": \"ICgdmiDOREk8y068_XskEfUqXHt-ox-56LE5pmdexZj7-"
			"NBNY6-OaJgeKhXx5AWZy-aphDBSDlo---mt08dxlr6DPP2D1iKPkK6l"
			"BPujLx836lz6XGuNoDgr_y-vZ90Xjh_xTeUs3O_NGjKE30vb3qPq85P"
			"vyPC5ekEHw7ABUPk\","
			"\"alg\": \"RS256\","
			"\"dq\": \"RipUKefkA9967O1JtYPI2G3DvDs2OxqvQXhZWz6rnD_yM"
			"BZAM5HLleXHk_9v9TjHPqy5eTMWhMWoZqB2Ssc66eCPslSfmnlvYpIi"
			"SGBOODLq5ghLScnX2q5eORyQOg2k300jVlNktKl-pjlMHwXcmKAsjuc"
			"tSi_bVqd_Zt3Scgk\","
			"\"n\": \"gX6_IfGjjHZozSzXlGPTwoEE6v_zTyDGB_Xc1P6aAZUHFe"
			"1gV8pD_6c6-i6HeWR79zbtL6QGH6OCQdnn_pkVh7zmxS4yMfsz6NmqL"
			"S5NftG-Uw1tRhxMG-nypPRyPd6IO4ozeujAt25_htnfOdMlQp-uAJc5"
			"Lu7pM_8qr-g9O-Q1ih-FBhGp8xbyEvDw4VRtr1OyZsHDPV9f35QXyny"
			"PqO-oeCEqqDoWEnwSgbDRek93m3gnsYjvti_3VsaH1YtjfU6K-ZXhbC"
			"xNxhhOo8Zr-ZxEVIs_Ck6dXttuCPA5enf0fREsw4fP_gY2RR5b6Lv7E"
			"mdR2MjOB9Pg87RUYaQ6sQ\""
			"}",
		.json_out = "{\"kty\":\"RSA\",\"n\":\"gX6_IfGjjHZozSzXlGPTwoEE6v_zTyDGB_Xc1P6aA"
			"ZUHFe1gV8pD_6c6-i6HeWR79zbtL6QGH6OCQdnn_pkVh7zmxS4yMfsz6NmqLS5NftG-Uw1"
			"tRhxMG-nypPRyPd6IO4ozeujAt25_htnfOdMlQp-uAJc5Lu7pM_8qr-g9O-Q1ih-FBhGp8"
			"xbyEvDw4VRtr1OyZsHDPV9f35QXynyPqO-oeCEqqDoWEnwSgbDRek93m3gnsYjvti_3Vsa"
			"H1YtjfU6K-ZXhbCxNxhhOo8Zr-ZxEVIs_Ck6dXttuCPA5enf0fREsw4fP_gY2RR5b6Lv7E"
			"mdR2MjOB9Pg87RUYaQ6sQ\","
			"\"e\":\"AQAB\",\"use\":\"sig\",\"kid\":\"123\","
			"\"d\":\"O5jrumGNlc3BOfyTUxYGlZPvgYA-qII64dsDwXtTwbqmwi63km_ij7yVZiMX8o"
			"SOkR5UVwK0VsdX4Zq6LPCjeg80Xjd-noYwQ9A5hAW1YNKDN5IMYqIPXSF0rPpbwaGzLUPT"
			"oZORblqKkrOfCuvkUB9RY7A1fyYxad7b9I178R3RiT9pyfC_8axEBnkXjfo_HehBkGKK-8"
			"I9cetxzDA8xEJekja1V5nnzWq7_fO2VtEu5L_W-JxAtPWT-Hh484OzZrOmZo93HWvml5D7"
			"ezJMslTx90hHkxqf66c0x7gmmLsU8GmI5yBsZitz5lQrYR6jYnfsm3Ye87VcfwMMUa1qgQ\","
			"\"p\":\"3sx9h7zkPBGs0cnvEFLABeEZ8ew4Jdh1y2r-coJRmPy2rX0fh4kw2trqYZirGU"
			"qOj4Gz6yf6-_nB3W4QHZamLdl1zADHuV-OM6Tk2DTVctgbwasXnFjvIgOh6FZZyWXhgSno"
			"LdwUTRjDyDzQqOZ0ttb8mnPDZmXFyM2GnAu4CSk\",\"q\":\"lMrUzcLmjz_yUbFx7c4r"
			"dO0KYQ6GU7hZ5K2LjEOM4l3OLwEBMxm_CeS5_qZhiOgbKklovlu6hGuxzn0asPax9EhpDt"
			"8W3PYZoQjYc2SwtOuB7wudtZMFHX_L19Tv6Q3EN8fkqQFGoiiRDrPi4MePy-MNBbBD3otb"
			"WIg65fmqbkk\",\"dp\":\"ICgdmiDOREk8y068_XskEfUqXHt-ox-56LE5pmdexZj7-NB"
			"NY6-OaJgeKhXx5AWZy-aphDBSDlo---mt08dxlr6DPP2D1iKPkK6lBPujLx836lz6XGuNo"
			"Dgr_y-vZ90Xjh_xTeUs3O_NGjKE30vb3qPq85PvyPC5ekEHw7ABUPk\",\"dq\":\"RipU"
			"KefkA9967O1JtYPI2G3DvDs2OxqvQXhZWz6rnD_yMBZAM5HLleXHk_9v9TjHPqy5eTMWhM"
			"WoZqB2Ssc66eCPslSfmnlvYpIiSGBOODLq5ghLScnX2q5eORyQOg2k300jVlNktKl-pjlM"
			"HwXcmKAsjuctSi_bVqd_Zt3Scgk\",\"qi\":\"JWvEuWge1CB6lrFsBHtco3pfC-xUOBt"
			"QArH7H3bGH5I_bEwxqvtnau3WH89DOXDoZsKBIuuoIl_rW9640pRpp9UOoLrE7jGqevDjm"
			"cq2ZwKMIGp9XeAs2zMm08-sQmFp6NAfhjFhBhvH2ITqrLs49cHNvtLg8WVpiDJRnHEgKSQ\"}",
		.pem = "-----BEGIN PUBLIC KEY-----\n" \
			"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAgX6/IfGjjHZozSzXlGPT\n" \
			"woEE6v/zTyDGB/Xc1P6aAZUHFe1gV8pD/6c6+i6HeWR79zbtL6QGH6OCQdnn/pkV\n" \
			"h7zmxS4yMfsz6NmqLS5NftG+Uw1tRhxMG+nypPRyPd6IO4ozeujAt25/htnfOdMl\n" \
			"Qp+uAJc5Lu7pM/8qr+g9O+Q1ih+FBhGp8xbyEvDw4VRtr1OyZsHDPV9f35QXynyP\n" \
			"qO+oeCEqqDoWEnwSgbDRek93m3gnsYjvti/3VsaH1YtjfU6K+ZXhbCxNxhhOo8Zr\n" \
			"+ZxEVIs/Ck6dXttuCPA5enf0fREsw4fP/gY2RR5b6Lv7EmdR2MjOB9Pg87RUYaQ6\n" \
			"sQIDAQAB\n" \
			"-----END PUBLIC KEY-----\n", },
#ifdef HAVE_X25519
		{ .json_in = "{\"kty\":\"OKP\","
			  "\"crv\":\"Ed25519\","
			  "\"x\":\"xq1Sh-6NVxbYbfZFKMkMUnH10oNzTml2urMMm7vTOpQ\","
			  "\"use\":\"sig\","
			  "\"kid\":\"123\","
			  "\"d\":\"8oIOduAeYeMtuM1Vd0Iu4Hd9ymFyTfOqpRtsFDWmlOU\"}",
		.json_out = "{\"kty\":\"OKP\","
			  "\"crv\":\"Ed25519\","
			  "\"x\":\"xq1Sh-6NVxbYbfZFKMkMUnH10oNzTml2urMMm7vTOpQ\","
			  "\"use\":\"sig\","
			  "\"kid\":\"123\","
			  "\"d\":\"8oIOduAeYeMtuM1Vd0Iu4Hd9ymFyTfOqpRtsFDWmlOU\"}",
		  .pem = "-----BEGIN PUBLIC KEY-----\n"
			 "MCowBQYDK2VwAyEAxq1Sh+6NVxbYbfZFKMkMUnH10oNzTml2urMMm7vTOpQ=\n"
			 "-----END PUBLIC KEY-----\n" },
#endif
	};

	test_begin("test_jwk_keys");

	for (size_t i = 0; i < N_ELEMENTS(cases); i++)
		test_jwk_key(cases[i].json_in, cases[i].json_out, cases[i].pem);

	test_end();
}

#define JWK_EC_PREFIX "{\"kty\":\"EC\","
#define JWK_EC_X "\"x\":\"Kp0Y4-Wpt-D9t_2XenFIj0LmvaZByLG69yOisek4aMI\","
#define JWK_EC_Y "\"y\":\"wjEPB5BhH5SRPw1cCN5grWrLCphrW19fCFR8p7c9O5o\","
#define JWK_EC_D "\"d\":\"Po2z9rs86J2Qb_xWprr4idsWNPlgKf3G8-mftnE2ync\""
#define JWK_RSA_N "\"n\":\"vvznTCNpPXQW_HND7U3gGEzSiu_kgRrv\","
#define JWK_RSA_E "\"e\":\"AQAB\","
#define JWK_RSA_D "\"d\":\"igf0DpYFKHHvbvLLZAWFcWqMO_fW2Owj\""

static void test_jwk_keys_non_string_members(void)
{
	/* A member that is JSON object or array has no string value. null,
	   true and number read as strings, so they fail later as an unknown
	   curve. All of these must be errors, never a crash. The private and
	   public loaders prefix the error differently, so only the common
	   part is matched. kty is rejected while probing the key type, before
	   the per-type loaders run. */
	static const struct {
		const char *key;
		const char *error;
		/* What the public key load does. By default it fails with the
		   same error. */
		enum {
			PUBLIC_LOAD_FAILS,
			/* the bad member is only read when loading a private
			   key, so the public key loads fine */
			PUBLIC_LOAD_OK,
			/* the toy RSA modulus makes the public load fail for an
			   unrelated reason, differently per OpenSSL version */
			PUBLIC_LOAD_SKIP,
		} public_load;
	} keys[] = {
		{
			.key = JWK_EC_PREFIX "\"crv\":{},"
			       JWK_EC_X JWK_EC_Y JWK_EC_D "}",
			.error = "Missing crv parameter",
		},
		{
			.key = JWK_EC_PREFIX "\"crv\":[],"
			       JWK_EC_X JWK_EC_Y JWK_EC_D "}",
			.error = "Missing crv parameter",
		},
		{
			.key = JWK_EC_PREFIX "\"crv\":null,"
			       JWK_EC_X JWK_EC_Y JWK_EC_D "}",
			.error = "Unsupported curve: null",
		},
		{
			.key = JWK_EC_PREFIX "\"crv\":true,"
			       JWK_EC_X JWK_EC_Y JWK_EC_D "}",
			.error = "Unsupported curve: true",
		},
		{
			.key = JWK_EC_PREFIX "\"crv\":1,"
			       JWK_EC_X JWK_EC_Y JWK_EC_D "}",
			.error = "Unsupported curve: 1",
		},
		{
			.key = JWK_EC_PREFIX "\"crv\":\"P-256\",\"x\":{},"
			       JWK_EC_Y JWK_EC_D "}",
			.error = "Missing x parameter",
		},
		/* a non-string y reads as no y, which EC rejects */
		{
			.key = JWK_EC_PREFIX "\"crv\":\"P-256\"," JWK_EC_X
			       "\"y\":{}," JWK_EC_D "}",
			.error = "Missing y parameter",
		},
		{
			.key = JWK_EC_PREFIX "\"crv\":\"P-256\"," JWK_EC_X JWK_EC_Y
			       "\"d\":{}}",
			.error = "Missing d parameter",
			.public_load = PUBLIC_LOAD_OK,
		},
		{
			.key = "{\"kty\":{},\"crv\":\"P-256\"," JWK_EC_X JWK_EC_Y
			       JWK_EC_D "}",
			.error = "Invalid JWK key: Missing kty parameter",
		},
		{
			.key = "{\"kty\":[],\"crv\":\"P-256\"," JWK_EC_X JWK_EC_Y
			       JWK_EC_D "}",
			.error = "Invalid JWK key: Missing kty parameter",
		},
		{
			.key = "{\"kty\":\"RSA\",\"n\":{}," JWK_RSA_E JWK_RSA_D "}",
			.error = "Missing n parameter",
		},
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N "\"e\":[],"
			       JWK_RSA_D "}",
			.error = "Missing e parameter",
		},
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N JWK_RSA_E "\"d\":{}}",
			.error = "Missing d parameter",
			.public_load = PUBLIC_LOAD_SKIP,
		},
		/* a non-string optional RSA member reads as absent, which
		   the cross-member checks reject */
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N JWK_RSA_E JWK_RSA_D
			       ",\"p\":{},\"q\":\"AQAB\"}",
			.error = "p and q have to be both present",
			.public_load = PUBLIC_LOAD_SKIP,
		},
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N JWK_RSA_E JWK_RSA_D
			       ",\"p\":\"AQAB\",\"q\":[]}",
			.error = "p and q have to be both present",
			.public_load = PUBLIC_LOAD_SKIP,
		},
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N JWK_RSA_E JWK_RSA_D
			       ",\"dp\":[],\"dq\":\"AQAB\",\"qi\":\"AQAB\"}",
			.error = "dp, dq, and qi must be present together",
			.public_load = PUBLIC_LOAD_SKIP,
		},
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N JWK_RSA_E JWK_RSA_D
			       ",\"dp\":\"AQAB\",\"dq\":{},\"qi\":\"AQAB\"}",
			.error = "dp, dq, and qi must be present together",
			.public_load = PUBLIC_LOAD_SKIP,
		},
		{
			.key = "{\"kty\":\"RSA\"," JWK_RSA_N JWK_RSA_E JWK_RSA_D
			       ",\"dp\":\"AQAB\",\"dq\":\"AQAB\",\"qi\":{}}",
			.error = "dp, dq, and qi must be present together",
			.public_load = PUBLIC_LOAD_SKIP,
		},
		{
			.key = "{\"kty\":{}," JWK_RSA_N JWK_RSA_E JWK_RSA_D "}",
			.error = "Invalid JWK key: Missing kty parameter",
		},
		{
			.key = "{\"kty\":[]," JWK_RSA_N JWK_RSA_E JWK_RSA_D "}",
			.error = "Invalid JWK key: Missing kty parameter",
		},
	};

	test_begin("test_jwk_keys_non_string_members");

	for (unsigned int i = 0; i < N_ELEMENTS(keys); i++) {
		struct dcrypt_private_key *priv = NULL;
		struct dcrypt_public_key *pub = NULL;
		const char *error = NULL;

		test_assert_idx(!dcrypt_key_load_private(&priv, keys[i].key,
							 NULL, NULL, &error), i);
		test_assert_idx(priv == NULL, i);
		test_assert_idx(error != NULL &&
				strstr(error, keys[i].error) != NULL, i);
		if (priv != NULL)
			dcrypt_key_unref_private(&priv);
		if (keys[i].public_load == PUBLIC_LOAD_SKIP)
			continue;

		error = NULL;
		bool ret = dcrypt_key_load_public(&pub, keys[i].key, &error);
		if (keys[i].public_load == PUBLIC_LOAD_OK) {
			test_assert_idx(ret, i);
			test_assert_idx(pub != NULL, i);
		} else {
			test_assert_idx(!ret, i);
			test_assert_idx(pub == NULL, i);
			test_assert_idx(error != NULL &&
					strstr(error, keys[i].error) != NULL,
					i);
		}
		if (pub != NULL)
			dcrypt_key_unref_public(&pub);
	}

	test_end();
}

static void test_jwk_keys_non_string_kid_use(void)
{
	/* A non-string kid or use is treated as absent, like an empty kid
	   or an unknown use. The key still loads. */
	static const struct {
		const char *members;
		const char *key_id;
		enum dcrypt_key_usage usage;
	} keys[] = {
		{ "\"kid\":\"abc\",\"use\":\"sig\"",
		  "abc", DCRYPT_KEY_USAGE_SIGN },
		{ "\"kid\":{}", NULL, DCRYPT_KEY_USAGE_NONE },
		{ "\"kid\":[]", NULL, DCRYPT_KEY_USAGE_NONE },
		{ "\"use\":{}", NULL, DCRYPT_KEY_USAGE_NONE },
		{ "\"use\":[]", NULL, DCRYPT_KEY_USAGE_NONE },
		{ "\"kid\":{},\"use\":\"sig\"", NULL, DCRYPT_KEY_USAGE_SIGN },
		{ "\"kid\":\"abc\",\"use\":{}", "abc", DCRYPT_KEY_USAGE_NONE },
	};

	test_begin("test_jwk_keys_non_string_kid_use");

	for (unsigned int i = 0; i < N_ELEMENTS(keys); i++) T_BEGIN {
		struct dcrypt_private_key *priv = NULL;
		struct dcrypt_public_key *pub = NULL;
		const char *error = NULL;
		const char *key = t_strdup_printf(
			"{\"kty\":\"EC\",\"crv\":\"P-256\"," JWK_EC_X JWK_EC_Y
			"%s," JWK_EC_D "}", keys[i].members);

		test_assert_idx(dcrypt_key_load_private(&priv, key, NULL, NULL,
							&error), i);
		test_assert_strcmp_idx(error, NULL, i);
		if (priv != NULL) {
			test_assert_strcmp_idx(dcrypt_key_get_id_private(priv),
					       keys[i].key_id, i);
			test_assert_idx(dcrypt_key_get_usage_private(priv) ==
					keys[i].usage, i);
			dcrypt_key_unref_private(&priv);
		}

		test_assert_idx(dcrypt_key_load_public(&pub, key, &error), i);
		test_assert_strcmp_idx(error, NULL, i);
		if (pub != NULL) {
			test_assert_strcmp_idx(dcrypt_key_get_id_public(pub),
					       keys[i].key_id, i);
			test_assert_idx(dcrypt_key_get_usage_public(pub) ==
					keys[i].usage, i);
			dcrypt_key_unref_public(&pub);
		}
	} T_END;

	test_end();
}

static void test_static_verify_rsa(void)
{
	const char *error = NULL;
	bool valid;
	struct dcrypt_public_key *pub_key = NULL;

	test_begin("static verify (rsa)");
	const char *data = "test signature input\n";
	const unsigned char sig[] = {
		0x6f,0x1b,0xfb,0xdd,0xdb,0xb1,0xcd,0x6f,0xf1,0x1b,
		0xb8,0xad,0x71,0x75,0x6c,0x87,0x22,0x11,0xe4,0xc3,
		0xe7,0xca,0x15,0x04,0xda,0x98,0xab,0x07,0x27,0xcc,
		0x5a,0x4d,0xab,0xac,0x37,0x7a,0xff,0xd2,0xdf,0x37,
		0x58,0x37,0x53,0x46,0xd5,0x6d,0x9d,0x73,0x83,0x90,
		0xea,0x5e,0x2c,0xc7,0x51,0x9e,0xc4,0xda,0xc5,0x7d,
		0xa5,0xcd,0xb7,0xd7,0x41,0x23,0x6d,0xb9,0x6d,0xe0,
		0x99,0xa1,0x63,0x6b,0x60,0x5f,0x15,0x5b,0xda,0x21,
		0x17,0x4c,0x37,0x68,0x67,0x7f,0x8e,0x02,0x93,0xd2,
		0x86,0xdd,0xe5,0xa7,0xc3,0xd9,0x93,0x8b,0x0c,0x56,
		0x1d,0x5c,0x60,0x63,0x3e,0x8b,0xbe,0x1f,0xb2,0xe7,
		0x7f,0xe5,0x66,0x6f,0xcd,0x2b,0x0c,0x02,0x2a,0x12,
		0x96,0x86,0x66,0x00,0xff,0x12,0x8a,0x79
	};
	const char *key =
"-----BEGIN PUBLIC KEY-----\n"
"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC89q02I9NezBLQ+otn5XLYE7S+\n"
"GsKUz59ogr45DA/6MI9jey0W56SeWQ1FJD1vDhAx/TRBMfOmhcIPsBjc5sakYOaw\n"
"PdoiqLjOIlO+iHwnbbmLuMsque09vgvZsKjuTr2F5DOFQY43Bq/Nd+4bjHJItdOM\n"
"58+xwA2I/8vDbtI8jwIDAQAB\n"
"-----END PUBLIC KEY-----";

	test_assert(dcrypt_key_load_public(&pub_key, key, &error));
	if (pub_key == NULL)
		i_fatal("%s", error);
	test_assert(dcrypt_verify(pub_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		data, strlen(data),
		sig, sizeof(sig), &valid, DCRYPT_PADDING_RSA_PKCS1, &error) &&
		valid);
	dcrypt_key_unref_public(&pub_key);

	test_end();
}

/* Sample values from RFC8292 */
static void test_static_verify_ecdsa_x962(void)
{
	const char *error = NULL;
	bool valid;
	struct dcrypt_public_key *pub_key = NULL;

	test_begin("static verify (ecdsa x9.62)");
	const char *data =
		"eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c"
		"2guZXhhbXBsZS5uZXQiLCJleHAiOjE0NTM1MjM3NjgsInN1YiI6Im1haWx0bzp"
		"wdXNoQGV4YW1wbGUuY29tIn0";
	const unsigned char sig[] = {
		0x8b,0x70,0x98,0x6f,0xbb,0x78,0xc5,0xfc,0x42,0x0e,0xab,
		0xa9,0xb4,0x53,0x9e,0xa4,0x2f,0x46,0x02,0xef,0xc7,0x2c,
		0x69,0x0c,0x94,0xcb,0x82,0x19,0x22,0xb6,0xae,0x98,0x94,
		0x7e,0x72,0xbd,0xa2,0x31,0x70,0x0d,0x76,0xf5,0x26,0xb1,
		0x2b,0xb6,0x6c,0xac,0x6b,0x33,0x63,0x8e,0xf5,0xb6,0x2f,
		0xd3,0xa4,0x49,0x21,0xf3,0xbe,0x80,0xf5,0xa0
	};
	const char *key =
"-----BEGIN PUBLIC KEY-----\n"
"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDUfHPKLVFQzVvnCPGyfucbECzPDa\n"
"7rWbXriLcysAjEcXpgrmHhINiJz51G5T9EI8J8Dlqr2iNLCTljYSYKUE+w==\n"
"-----END PUBLIC KEY-----";

	test_assert(dcrypt_key_load_public(&pub_key, key, &error));
	if (pub_key == NULL)
		i_fatal("%s", error);
	test_assert(dcrypt_verify(pub_key, SN_sha256, DCRYPT_SIGNATURE_FORMAT_X962,
		data, strlen(data),
		sig, sizeof(sig), &valid, DCRYPT_PADDING_RSA_PKCS1, &error) &&
		valid);
	dcrypt_key_unref_public(&pub_key);

	test_end();
}

#ifdef HAVE_X25519
static void test_sign_verify_ed25519(void)
{
	const char *error = NULL;
	bool valid, ret;
	struct dcrypt_keypair pair;
	buffer_t *signature =
		buffer_create_dynamic(pool_datastack_create(), 128);
	const char *data = "signed data";

	test_begin("sign and verify (ed25519)");

	ret = dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0, SN_ED25519, &error);
	if (!ret)
		i_fatal("%s", error);

	test_assert(dcrypt_sign(pair.priv, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data), signature, 0, &error));
	/* verify signature */
	test_assert(dcrypt_verify(pair.pub, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data),
		 signature->data, signature->used, &valid, 0, &error) && valid);

	dcrypt_keypair_unref(&pair);

	test_end();
}

static void test_sign_verify_x962_ed25519(void)
{
	const char *data = "signed data";
	struct dcrypt_keypair pair;
	buffer_t *signature = t_buffer_create(128);
	unsigned char sig[64] = { 0 };
	const char *error;
	bool valid;

	test_begin("sign and verify (x9.62) reject ed25519");
	if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0, SN_ED25519,
				     &error))
		i_fatal("%s", error);
	test_assert(!dcrypt_sign(pair.priv, SN_sha256,
				 DCRYPT_SIGNATURE_FORMAT_X962,
				 data, strlen(data), signature, 0, &error));
	test_assert_strcmp(error, "Format requires an EC key");
	test_assert(signature->used == 0);
	test_assert(!dcrypt_verify(pair.pub, SN_sha256,
				   DCRYPT_SIGNATURE_FORMAT_X962,
				   data, strlen(data), sig, sizeof(sig),
				   &valid, 0, &error));
	test_assert_strcmp(error, "Format requires an EC key");
	dcrypt_keypair_unref(&pair);
	test_end();
}

static void test_static_verify_ed25519(void)
{
	const char *error = NULL;
	bool valid, ret;
	struct dcrypt_public_key *pub;
	const char *data = "signed data";
	const unsigned char sig[] = {
		0xf6,0xc5,0xf9,0x6e,0x6c,0x42,0x6d,0xa8,0xbc,0x9f,0xc8,0xbe,
		0x87,0x17,0x38,0x40,0xd9,0x5b,0x4b,0xee,0xba,0x64,0x1a,0xba,
		0xb2,0xac,0x94,0x8c,0x25,0xd5,0x2b,0x1f,0x98,0x73,0x98,0x40,
		0x85,0x33,0xfa,0xb9,0x40,0xd6,0x75,0x61,0x29,0xaa,0xcb,0xf7,
		0x69,0xa4,0x93,0x21,0xa2,0x64,0x9b,0xc2,0xcd,0x62,0x95,0x42,
		0xea,0x93,0x6f,0x07,
	};
	const char *key =
"-----BEGIN PUBLIC KEY-----\n"
"MCowBQYDK2VwAyEAPfeu6ItbVmVPUV/nYYHvV/aVheD7iVUWO9/POgcCyYM=\n"
"-----END PUBLIC KEY-----";
	test_begin("static verify (ed25519)");

	ret = dcrypt_key_load_public(&pub, key, &error);
	if (!ret)
		i_fatal("%s", error);

	/* verify signature */
	test_assert(dcrypt_verify(pub, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data),
		 sig, sizeof(sig), &valid, 0, &error) && valid);
	dcrypt_key_unref_public(&pub);

	test_end();
}

#ifdef SN_ED448
static void test_static_verify_ed448(void)
{
	const char *error = NULL;
	bool valid, ret;
	struct dcrypt_public_key *pub;
	const char *data = "signed data";
	const unsigned char sig[] = {
		0x9d,0x90,0x9b,0xe9,0x40,0xf5,0xee,0x4e,0x42,0x34,0xa5,0x90,
		0x85,0x0d,0x6a,0xea,0x60,0xae,0xd2,0x49,0x39,0x5f,0x61,0x64,
		0x16,0x22,0x36,0xa4,0x14,0x8b,0x61,0x4e,0x4e,0xfa,0x74,0x45,
		0xcb,0xf8,0x8b,0x15,0xc1,0x59,0x99,0xaa,0x26,0x20,0x45,0x32,
		0x8a,0xa0,0xed,0x21,0xce,0x39,0xa4,0x06,0x00,0x75,0xb1,0x70,
		0x6e,0xe6,0xb6,0x89,0x94,0x72,0xcb,0x3a,0xe8,0x1d,0xaf,0x18,
		0x01,0xde,0x58,0xbe,0x1f,0x72,0x5b,0x0c,0xc4,0x98,0xfb,0xba,
		0x51,0x26,0x89,0x01,0xc3,0xea,0xa7,0xe6,0xb2,0xf6,0xe5,0xee,
		0xa2,0x5a,0x72,0x84,0xc4,0xfc,0x81,0x1f,0x48,0x45,0x9f,0xd1,
		0x44,0x1f,0x77,0x5c,0x3b,0x00,
	};
	const char *key =
"-----BEGIN PUBLIC KEY-----\n"
"MEMwBQYDK2VxAzoAnWMyXj/1VTCDWIyx0IKbezYsUI0dl80fAkQ3IK+U5+SqR2gw\n"
"zhHZ7ewPFgiEiP/KY3qKLWJHSDcA\n"
"-----END PUBLIC KEY-----";
	test_begin("static verify (ed448)");

	ret = dcrypt_key_load_public(&pub, key, &error);
	if (!ret)
		i_fatal("%s", error);

	/* verify signature */
	test_assert(dcrypt_verify(pub, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data),
		 sig, sizeof(sig), &valid, 0, &error) && valid);
	dcrypt_key_unref_public(&pub);

	test_end();
}

static void test_sign_verify_ed448(void)
{
	const char *error = NULL;
	bool valid, ret;
	struct dcrypt_keypair pair;
	buffer_t *signature =
		buffer_create_dynamic(pool_datastack_create(), 128);
	const char *data = "signed data";

	test_begin("sign and verify (ed448)");

	ret = dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0, SN_ED448, &error);
	if (!ret)
		i_fatal("%s", error);

	test_assert(dcrypt_sign(pair.priv, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data), signature, 0, &error));
	/* verify signature */
	test_assert(dcrypt_verify(pair.pub, SN_sha256, DCRYPT_SIGNATURE_FORMAT_DSS,
		 data, strlen(data),
		 signature->data, signature->used, &valid, 0, &error) && valid);

	dcrypt_keypair_unref(&pair);

	test_end();
}
#endif

static void test_xd_keypair(struct dcrypt_keypair *pair)
{
	const char *error = NULL;
	bool ret;

	/* perform ecdh */
	buffer_t *R = t_buffer_create(64), *S = t_buffer_create(64);
	buffer_t *S2 = t_buffer_create(64);
	test_assert(dcrypt_derive_secret_peer(pair->pub, R, S, &error));
	test_assert(dcrypt_derive_secret_local(pair->priv, R, S2, &error));
	test_assert(S->used > 0);
	test_assert(R->used > 0);
	test_assert(buffer_cmp(S, S2));

	/* try to store it as dovecot key */
	string_t *pub = t_str_new(64);
	string_t *priv = t_str_new(64);

	ret = dcrypt_key_store_public(pair->pub, DCRYPT_FORMAT_DOVECOT, pub, &error);
	test_assert(ret == TRUE);
	ret = dcrypt_key_store_private(pair->priv, DCRYPT_FORMAT_DOVECOT, NULL, priv, NULL, NULL, &error);
	test_assert(ret == TRUE);

	struct dcrypt_keypair pair2;

	ret = dcrypt_key_load_public(&pair2.pub, str_c(pub), &error);
	test_assert(ret == TRUE);

	ret = dcrypt_key_load_private(&pair2.priv, str_c(priv), NULL, NULL, &error);
	test_assert(ret == TRUE);

	struct dcrypt_public_key *pub2;
	dcrypt_key_convert_private_to_public(pair2.priv, &pub2);

	str_truncate(pub, 0);
	ret = dcrypt_key_store_public(pub2, DCRYPT_FORMAT_DOVECOT, pub, &error);
	test_assert(ret == TRUE);

	dcrypt_key_unref_public(&pub2);

	test_store_load_v2_key_encrypted_algo(SN_aes_256_gcm, pair);

	dcrypt_keypair_unref(pair);
	dcrypt_keypair_unref(&pair2);
}

static void test_xd25519_keypair(void)
{
	test_begin("X25519 key exchange");
	struct dcrypt_keypair pair;
	const char *error = NULL;

	if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0, SN_X25519, &error))
		i_fatal("%s", error);

	test_xd_keypair(&pair);

	test_end();
}

static void test_xd448_keypair(void)
{
	test_begin("X448 key exchange");
	struct dcrypt_keypair pair;
	const char *error = NULL;

	if (!dcrypt_keypair_generate(&pair, DCRYPT_KEY_EC, 0, SN_X448, &error))
		i_fatal("%s", error);

	test_xd_keypair(&pair);

	test_end();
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

static const char *static_dovecot_kem_key_private =
"2:2.16.840.1.101.3.4.4.1:2:aes-256-ctr:af989fcbc4978b476211f5ecbe5b4b29:sha256"
":2048:d305523dd57270fcf583f55fdc3d6f72d65c34078a6ec4fd210a67fcf2a7ea519c2d1e51"
"2aa755ab6d149b0016e930bbca3d49a9734155f4cd95ad40c5682f8d12971d41054e17a0a0be89"
"6c0856817e636a3146ac690b0c39f5ec6a8741d59b505916c40e5dc25a7abf31af893236dc11af"
"665fc5e94fb5ce5b3beaa164fadb32a02ff7fe45cf17ace52c2f281c2347caac4e3e8fc5681818"
"a05807e75e23c4ee64dbb349f75f3bc55a4adca026a945b448cf707da0c293b958fe37ac54295c"
"3405f092e9e78d1a2080eac6c5da184b1335644f9874ad135f496bb844eb5faeacf944c834d064"
"899df5ae51d8d2589d4f4401fe22b12c4cb3bce9b739a81a665c9a24eb93d83f8e85ab6c9fc7ad"
"469b5bc59bac2cbc5275fe82364048cec9d719ef748a99af4c6da66e7d0e98b598b75506cc3edc"
"3f4b0dd24a22561d1c09692485e972b685016495975090dc3d7eba801e25488680fe9d6e861866"
"45be6c655766fa47a9efd0380f2c9cb9c0fa33e052b6c901aa370b8cb57278058c81c42236f954"
"5dd8706ce7c32668bb4fad141e673be43665dc203683b579130832e19c2a7534f3cbefd29a0491"
"011c11cc2abe0dca82d0c4dbd3a0cc7eedb3c45910e0851eb26fd416d71ca2ecea155e515d4719"
"56abbf781d2a6ea66a2b79ad4f9ade3b9152daccfed92870a85341e241388ff92eb75669fe1cd7"
"02850797023e3b96a6f44edb64951a5afb882ad7f069bb15af2ce14876eef522bc26287dee4a53"
"653e493faa27ac1d65eb8831be05fe3faab26cec5f757a4fae3fc52c89048ccd654ea1e9aed927"
"89b459c98c332fcfe57987f3c503044cfe0849d7cf90f6200daad4283be6a182bfa1a1ef9434c1"
"16077bfa347ea975ba4c2c81b2001cd2fc1001c8145629c828ca78ed6a06922a43d7532b55908d"
"33440f8d7906cd5cbdcb6befccd6590355041331cb9ec0d3f7eba912cad9e300593cd05abf314a"
"3cb0e04efc956be92f7ac33a2b7783ac6d000636e5be14548fd33d71efcb403c37ce31ac127ced"
"f9fe6e859e21faa4c0d5e3f5dd2a281275bb383f3497511ddedbc5c3184ad48e9eca8df1a9481e"
"024875b8bbdce04276d0f9e95804745f900a7976b59aacb56dc50f162cf2965cacea43a31b426e"
"6c7f2f911573d765cb81f9317a0d5398cc4a9d68a6383d7b12ad6596fdb1b3a7c9ebf7149e565e"
"42f6e7a9484f2fb176af15281dcafbb6cc3bcbdccfc198f6390d6310806749c00831cc1253d72e"
"185584d310e44338a50c6d35ce845bb04466cedef5c3fb6eb603bf24fada62c5a0cd485a2ba3a9"
"2b6c6d4e2c9fb7d9fb182006698f887f5eb5a840858d866beee6167952573cba48ff243121de98"
"91d721582d2c1092bb1f146e8f0d1c0772b53960ef57f865dd882303681af89d49d1f9651ec39d"
"d1b78c857e4f4cc90b1453a420c2e8f83b7d13e5bac4654c2813916c19c1839819e3e3f4163158"
"336d9f46285355367fb0a7bc129ece486e518d128f702cfe4d7bdd199f05cbaa3becae5ab53855"
"3b91c70e5186c1b6518fa51b47359558fa7decaef36b6db0358fe32c6a0f8ebbf6253bd93ea241"
"895dfc49800d28f94302f4956903c73d949688d6002a37c5091204e3219962169bf2922dd68388"
"522a441ab67b23e734f56ec3992a8ae2897902b58c31473adbb03cf5364fb0ffde21dc51c1a2a1"
"c11b4894fe752671cd83aa09fdeb2e143d57f418752b4b133f417fc1793f516de670e6547166a0"
"ceb05b48968537b84f797da11cf49e0b35e05869cb6f2652131f8ca57affc480dba62835780a95"
"31d54d5d12debacffaf8a788b9b67141a90fee6fb4b11fe57bbfce5027ff4ebe978203cbda1f52"
"6e37d14f96de3d3f87ecd7b82f05f9ffe5294fc67af1b5813eebf792e4c1664b263bdd7f53124b"
"cc31486fedce0e4ed3e396965affa6b8edd4a42f887ab134269fc53bce4d9505452e9b077cc567"
"54dff6521a6e5e5dca26f298de1a4a0696ebbae05ba4242f6c082f2e35c7b6a58b45bb86968dd9"
"f6ef9f6f20b743a2a9d7fa053320e6eb07860012f96f742a76390f8f43e7f340a2b3f7753ef9a1"
"31edf6a568a8e71ee16a08e2aaea0475ae5fbad743b90d635e939e7b92eb3ad4faae6a8cde86a6"
"934a8a0422ba83cece397873d10c6256fee714b8884a58402975c9a00e69decf6ce8701c6bfdb4"
"1ff05f3629d8c501a53378ddbe4ed70fe58334bf1417aa551817970294a4f0d9d3f98edaf4f7b2"
"defca7850a6fb45f65cae00a5773b251c9b6937837fcb0f145efa40c9d30f2bf0dc54d7a:168c6"
"bd87f4619a9906d8e95737109d474659c703a00613529590c04706998a0";

static const char *static_dovecot_kem_key_public =
"2:30820332300b060960864801650304040103820321008584b0e6315a0fdbc54c595633853d67"
"3cad5832236be2c14a5b077ed882e2a5881201cd4f72c7e2f68486bc89b2b6192736358b6383b6"
"f89b117333b8761234332c45247ab7823df583c99ba6030df4ca60a0ccfb012410e2655f941d7e"
"10340ed7754440b03029662921a38720a25728cec5b6ce117195d87445949a7c13939627677795"
"da87efe27ec6d56b3eba83f9e51f53212c14b75065605978b47f978c57f66497e575198994560b"
"331753981d2e403b2384abdab3bd3f182c0aac84c89139cd98678dd5abecd086439a36c595b43a"
"0122051400e0dc256a18c6a3b112d82878fdfcaeb90c6bd12049695596feaa91df4a6bcbb0bfe3"
"77a719c9c5ee90bd7a57820e5b3d7268835bc7433445c67345ca37c577a7411eaa860f418893d8"
"601552d670758c15a2e342a9368424b7ad70e675b5a6cee494590000c67f585f7fdcc9341c6747"
"e6bc19b4af3ebaa2dee88f0f1a2529693c3dac9b7b4514f9019811daa7cb1c25695611886009ca"
"03419ae6767cf609b2b9c54238aab5e4c32bf3bc4cb2bc7cca00064ccc78164c81f52d6fdaca0e"
"e4704bc00b15429bba9c48f5504d54b6143638c304443ccf070d326b5632722e6ef20fe6671246"
"b0030f8402eb5a271f8040fc14008a100ffc221e322b8847e97703a03b412b39feb261491b6de0"
"3cb312077fd6d0c0d657cd1bc1289d0b48b8ca26ff984c670013718634e5771c59c4238964bc6b"
"364bda4b6264696c88244e68401483c875a4fb0bc18112bae362ed466b141233549b95ebf06dc6"
"1a3949767bdc92ccb9330c7a4a589b1626f08165beaba50626457d0b7ad3c56edb477b1c8178ec"
"e73c2eeb1e71eb5da6b4adceb87df32c4f20ca3ca8692df7e45dc0c19ab0e88f71237b71c21426"
"393d59c268836b82485428e10694392a0128fc38f76a5c88bc07dcd8519df84be90a7247fb4cb0"
"964760173aa690b620b9a890f64a561a494b1cb42e5bc076d7c8513b1694f16f42a35af0d284d1"
"804272438030729016d19b97468439785895170330e065c8dcc4ef35672b74439b767bf91177fe"
"06bf0df0a7454c06c4b8291f0e5639c948eaec7df621d9ca3a9c1ed6120349593b30ce4575c97a"
"db30fc34:168c6bd87f4619a9906d8e95737109d474659c703a00613529590c04706998a0";

static void test_kem_key_load(void)
{
	if (!have_kem)
		return;

	test_begin("KEM key static load");
	struct dcrypt_keypair pair;
	const char *error;
	bool ok;

	ok = dcrypt_key_load_private(&pair.priv, static_dovecot_kem_key_private,
				     "password", NULL, &error);
	if (!ok)
		i_error("%s", error);

	ok = dcrypt_key_load_public(&pair.pub, static_dovecot_kem_key_public, &error);
	if (!ok)
		i_error("%s", error);

	/* ensure it works with gcm */
	test_store_load_v2_key_encrypted_algo(SN_aes_256_gcm, &pair);

	dcrypt_keypair_unref(&pair);

	test_end();
}

static void test_kem_keypair_curve(const char *curve)
{
	const char *error = NULL;

	test_begin(t_strdup_printf("KEM keypair (%s)", curve));

	struct dcrypt_keypair pair;
	bool ok = dcrypt_keypair_generate(&pair, DCRYPT_KEY_KEM, 0,
					  curve, &error);
	if (!ok)
		i_fatal("%s", error);

	test_assert(dcrypt_key_type_private(pair.priv) == DCRYPT_KEY_KEM);
	test_assert(dcrypt_key_type_public(pair.pub) == DCRYPT_KEY_KEM);

	/* encapsulate (peer side) */
	buffer_t *R = t_buffer_create(1600);
	buffer_t *S_peer = t_buffer_create(64);
	test_assert(dcrypt_derive_secret_peer(pair.pub, R, S_peer, &error));
	test_assert(R->used > 0);
	test_assert(S_peer->used > 0);

	/* decapsulate (local side) */
	buffer_t *S_local = t_buffer_create(64);
	test_assert(dcrypt_derive_secret_local(pair.priv, R, S_local,
						   &error));
	test_assert(buffer_cmp(S_peer, S_local));

	/* round-trip: store and reload */
	string_t *priv_str = t_str_new(256);
	string_t *pub_str = t_str_new(256);
	test_assert(dcrypt_key_store_private(pair.priv, DCRYPT_FORMAT_DOVECOT,
					     NULL, priv_str, NULL, NULL,
					     &error));
	test_assert(dcrypt_key_store_public(pair.pub, DCRYPT_FORMAT_DOVECOT,
					    pub_str, &error));

	struct dcrypt_keypair pair2;
	i_zero(&pair2);
	test_assert(dcrypt_key_load_private(&pair2.priv, str_c(priv_str),
					    NULL, NULL, &error));
	test_assert(dcrypt_key_load_public(&pair2.pub, str_c(pub_str), &error));

	if (pair2.priv != NULL && pair2.pub != NULL) {
		test_assert(dcrypt_key_type_private(pair2.priv) == DCRYPT_KEY_KEM);
		test_assert(dcrypt_key_type_public(pair2.pub) == DCRYPT_KEY_KEM);

		buffer_t *S_reload = t_buffer_create(64);
		test_assert(dcrypt_derive_secret_local(pair2.priv, R,
							   S_reload, &error));
		test_assert(buffer_cmp(S_peer, S_reload));
	}

	dcrypt_keypair_unref(&pair);
	dcrypt_keypair_unref(&pair2);

	test_end();
}

static void test_kem_keypair(void)
{
	static const char *const curves[] = {
		DCRYPT_ML_KEM_512, DCRYPT_ML_KEM_768, DCRYPT_ML_KEM_1024
	};
	if (!have_kem)
		return;

	for (size_t i = 0; i < N_ELEMENTS(curves); i++) T_BEGIN {
		test_kem_keypair_curve(curves[i]);
	} T_END;
}

static const char *
test_replace_v2_key_rounds(const char *key_str, const char *new_rounds)
{
	const char **fields = t_strsplit(key_str, ":");

	test_assert(str_array_length(fields) >= 9);
	fields[6] = new_rounds;
	return t_strarray_join(fields, ":");
}

static void test_pbkdf2_hardening(void)
{
	struct dcrypt_keypair kp, wrap_kp;
	struct dcrypt_private_key *loaded = NULL;
	const char *error = NULL;
	buffer_t *res = t_buffer_create(64);

	test_begin("test_pbkdf2_hardening");

	/* dcrypt_pbkdf2 must reject rounds == 0 and rounds > INT_MAX cleanly. */
	test_assert(!dcrypt_pbkdf2((const unsigned char *)"pw", 2,
				   (const unsigned char *)"salt", 4,
				   "sha256", 0, res, 32, &error));
	test_assert(error != NULL);
	error = NULL;
	test_assert(!dcrypt_pbkdf2((const unsigned char *)"pw", 2,
				   (const unsigned char *)"salt", 4,
				   "sha256", (unsigned int)INT_MAX + 1U,
				   res, 32, &error));
	test_assert(error != NULL);

	/* v2 encrypted private keys with rounds == 0 or rounds > cap must be
	   rejected cleanly rather than asserting or running excessive work. */
	test_assert(dcrypt_keypair_generate(&kp, DCRYPT_KEY_EC, 0,
					    SN_X9_62_prime256v1, &error));
	test_assert(dcrypt_keypair_generate(&wrap_kp, DCRYPT_KEY_EC, 0,
					    SN_X9_62_prime256v1, &error));

	string_t *pw_key = t_str_new(256);
	test_assert(dcrypt_key_store_private(kp.priv, DCRYPT_FORMAT_DOVECOT,
					     "aes-256-gcm", pw_key,
					     "secret", NULL, &error));
	const char *over_cap = t_strdup_printf("%u", DCRYPT_MAX_PBKDF2_ROUNDS + 1U);
	const char *const bad_rounds[] = { "0", over_cap, "4294967295" };
	for (size_t i = 0; i < N_ELEMENTS(bad_rounds); i++) {
		const char *bad_key =
			test_replace_v2_key_rounds(str_c(pw_key), bad_rounds[i]);
		error = NULL;
		test_assert_idx(!dcrypt_key_load_private(&loaded, bad_key,
							 "secret", NULL, &error), i);
		test_assert_idx(loaded == NULL && error != NULL, i);
	}

	string_t *pk_key = t_str_new(256);
	test_assert(dcrypt_key_store_private(kp.priv, DCRYPT_FORMAT_DOVECOT,
					     "ecdh-aes-256-gcm", pk_key,
					     NULL, wrap_kp.pub, &error));
	for (size_t i = 0; i < N_ELEMENTS(bad_rounds); i++) {
		const char *bad_key =
			test_replace_v2_key_rounds(str_c(pk_key), bad_rounds[i]);
		error = NULL;
		test_assert_idx(!dcrypt_key_load_private(&loaded, bad_key,
							 NULL, wrap_kp.priv,
							 &error), i);
		test_assert_idx(loaded == NULL && error != NULL, i);
	}

	/* Verify OWASP-recommended 600,000 and DCRYPT_MAX_PBKDF2_ROUNDS pass
	   the rounds cap on both PK and PASSWORD key formats without burning
	   seconds in PBKDF2 under CI/Valgrind. */
	const char *max_cap = t_strdup_printf("%u", DCRYPT_MAX_PBKDF2_ROUNDS);
	const char *const ok_rounds[] = { "600000", max_cap };
	for (size_t i = 0; i < N_ELEMENTS(ok_rounds); i++) {
		/* PK path: wrong unwrap key fails with "No private key
		   available" strictly after the rounds check passes. */
		const char *ok_pk =
			test_replace_v2_key_rounds(str_c(pk_key), ok_rounds[i]);
		error = NULL;
		test_assert_idx(!dcrypt_key_load_private(&loaded, ok_pk,
							 NULL, kp.priv,
							 &error), i);
		test_assert_idx(loaded == NULL && error != NULL &&
				strstr(error, "No private key available") != NULL, i);

		/* PASSWORD path: invalid cipher fails strictly after the
		   rounds check passes. */
		const char *ok_pw =
			test_replace_v2_key_rounds(str_c(pw_key), ok_rounds[i]);
		const char **pw_fields = t_strsplit(ok_pw, ":");
		test_assert_idx(str_array_length(pw_fields) == 9, i);
		pw_fields[3] = "invalid-cipher";
		const char *ok_pw_bad_cipher = t_strarray_join(pw_fields, ":");
		error = NULL;
		test_assert_idx(!dcrypt_key_load_private(&loaded,
							 ok_pw_bad_cipher,
							 "secret", NULL,
							 &error), i);
		test_assert_idx(loaded == NULL && error != NULL &&
				strstr(error, "Corrupted data") == NULL, i);
	}

	/* End-to-end non-default PBKDF2 iteration count decrypt roundtrip
	   (10,000 rounds keeps CI/Valgrind execution fast). */
	string_t *plain_key = t_str_new(256);
	test_assert(dcrypt_key_store_private(kp.priv, DCRYPT_FORMAT_DOVECOT,
					     NULL, plain_key, NULL, NULL,
					     &error));
	const char **pfields = t_strsplit(str_c(plain_key), ":");
	test_assert(str_array_length(pfields) == 5);
	buffer_t *raw_key = t_buffer_create(128);
	test_assert(hex_to_binary(pfields[3], raw_key) == 0);

	const unsigned char salt[16] = "0123456789abcdef";
	struct dcrypt_context_symmetric *ectx;
	test_assert(dcrypt_ctx_sym_create("aes-256-gcm", DCRYPT_MODE_ENCRYPT,
					  &ectx, &error));
	size_t klen = dcrypt_ctx_sym_get_key_length(ectx);
	size_t ivlen = dcrypt_ctx_sym_get_iv_length(ectx);
	buffer_set_used_size(res, 0);
	test_assert(dcrypt_pbkdf2((const unsigned char *)"secret", 6,
				  salt, sizeof(salt), "sha256", 10000,
				  res, (unsigned int)(klen + ivlen), &error));
	test_assert(res->used == klen + ivlen);
	dcrypt_ctx_sym_set_key(ectx, res->data, klen);
	dcrypt_ctx_sym_set_iv(ectx, CONST_PTR_OFFSET(res->data, klen), ivlen);
	buffer_t *ct = t_buffer_create(128);
	test_assert(dcrypt_ctx_sym_init(ectx, &error));
	test_assert(dcrypt_ctx_sym_update(ectx, raw_key->data, raw_key->used,
					  ct, &error));
	test_assert(dcrypt_ctx_sym_final(ectx, ct, &error));
	test_assert(dcrypt_ctx_sym_get_tag(ectx, ct));
	dcrypt_ctx_sym_destroy(&ectx);

	const char *custom_rounds_key = t_strdup_printf(
		"2:%s:2:aes-256-gcm:%s:sha256:10000:%s:%s",
		pfields[1],
		binary_to_hex(salt, sizeof(salt)),
		binary_to_hex(ct->data, ct->used),
		pfields[4]);
	error = NULL;
	test_assert(dcrypt_key_load_private(&loaded, custom_rounds_key,
					    "secret", NULL, &error));
	test_assert(loaded != NULL);
	if (loaded != NULL)
		dcrypt_key_unref_private(&loaded);

	dcrypt_keypair_unref(&kp);
	dcrypt_keypair_unref(&wrap_kp);
	test_end();
}

static void test_sym_aad_and_error_rollback(void)
{
	struct dcrypt_context_symmetric *ctx;
	struct dcrypt_keypair kp;
	struct dcrypt_private_key *loaded = NULL;
	const char *error = NULL;
	buffer_t *res = t_buffer_create(64);
	unsigned char key[16] = { 0 }, iv[16] = { 0 }, aad[16] = { 1 };

	test_begin("test_sym_aad_and_error_rollback");

	/* Setting AAD on a non-AEAD cipher must fail cleanly in sym_init(). */
	test_assert(dcrypt_ctx_sym_create(SN_aes_128_cbc, DCRYPT_MODE_DECRYPT,
					  &ctx, &error));
	dcrypt_ctx_sym_set_key(ctx, key, sizeof(key));
	dcrypt_ctx_sym_set_iv(ctx, iv, sizeof(iv));
	dcrypt_ctx_sym_set_aad(ctx, aad, sizeof(aad));
	error = NULL;
	test_assert(!dcrypt_ctx_sym_init(ctx, &error));
	test_assert(error != NULL && strstr(error, "AEAD") != NULL);
	dcrypt_ctx_sym_destroy(&ctx);

	/* Failed sym_final() must not leave uninitialized bytes in result. */
	unsigned char bad_tag[16] = { 0x55 };
	test_assert(dcrypt_ctx_sym_create(SN_aes_128_gcm, DCRYPT_MODE_DECRYPT,
					  &ctx, &error));
	dcrypt_ctx_sym_set_key(ctx, key, sizeof(key));
	dcrypt_ctx_sym_set_iv(ctx, iv, 12);
	dcrypt_ctx_sym_set_tag(ctx, bad_tag, sizeof(bad_tag));
	test_assert(dcrypt_ctx_sym_init(ctx, &error));
	buffer_append(res, "prefix", 6);
	test_assert(!dcrypt_ctx_sym_final(ctx, res, &error));
	test_assert(res->used == 6);
	dcrypt_ctx_sym_destroy(&ctx);

	/* Truncated v2 AEAD key payload (< 16-byte tag) must fail cleanly
	   without calling set_tag() on an uninitialized stack buffer. */
	test_assert(dcrypt_keypair_generate(&kp, DCRYPT_KEY_EC, 0,
					    SN_X9_62_prime256v1, &error));
	string_t *pw_key = t_str_new(256);
	test_assert(dcrypt_key_store_private(kp.priv, DCRYPT_FORMAT_DOVECOT,
					     "aes-256-gcm", pw_key,
					     "secret", NULL, &error));
	const char **fields = t_strsplit(str_c(pw_key), ":");
	test_assert(str_array_length(fields) == 9);
	fields[7] = "deadbeef";
	const char *short_key = t_strarray_join(fields, ":");
	error = NULL;
	test_assert(!dcrypt_key_load_private(&loaded, short_key,
					     "secret", NULL, &error));
	test_assert(loaded == NULL && error != NULL);
	dcrypt_keypair_unref(&kp);

	/* Invalid DER OID and valid-but-unknown DER OID (1.2.3.4) must both
	   return NULL and populate error_r. */
	static const unsigned char invalid_oid[] = { 0x05, 0x00 };
	error = NULL;
	test_assert(dcrypt_oid2name(invalid_oid, sizeof(invalid_oid),
				    &error) == NULL);
	test_assert(error != NULL);

	static const unsigned char unknown_oid[] = {
		0x06, 0x03, 0x2a, 0x03, 0x04
	};
	error = NULL;
	test_assert(dcrypt_oid2name(unknown_oid, sizeof(unknown_oid),
				    &error) == NULL);
	test_assert(error != NULL && strstr(error, "Unknown OID") != NULL);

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

	static void (*const test_functions[])(void) = {
		test_cipher_test_vectors,
		test_cipher_aead_test_vectors,
		test_cipher_aead_encrypt_without_aad,
		test_hmac_test_vectors,
		test_load_v1_keys,
		test_load_v1_key,
		test_load_v1_public_key,
		test_load_v2_key,
		test_load_v2_key_aead,
		test_load_v2_public_key,
		test_store_load_v2_key_encrypted,
		test_store_load_v2_rsa_key,
		test_store_load_v2_ec_key_wrapped_rsa,
		test_get_info_v2_key,
		test_gen_and_get_info_rsa_pem,
		test_get_info_rsa_private_key,
		test_get_info_invalid_keys,
		test_get_info_key_encrypted,
		test_get_info_pw_encrypted,
		test_password_change,
		test_load_invalid_keys,
		test_raw_keys,
		test_jwk_keys,
		test_jwk_keys_non_string_members,
		test_jwk_keys_non_string_kid_use,
		test_sign_verify_rsa,
		test_sign_rsa_pss_salt_length,
		test_sign_verify_ecdsa,
		test_sign_verify_x962,
		test_sign_verify_x962_fixed_width,
		test_sign_verify_x962_curves,
		test_verify_x962_wrong_length,
		test_static_verify_x962_curves,
		test_sign_dss_append,
		test_static_verify_ecdsa,
		test_static_verify_rsa,
		test_static_verify_ecdsa_x962,
#ifdef HAVE_X25519
		test_sign_verify_ed25519,
		test_sign_verify_x962_ed25519,
#ifdef SN_ED448
		test_sign_verify_ed448,
#endif
		test_static_verify_ed25519,
#ifdef SN_ED448
		test_static_verify_ed448,
#endif
		test_xd25519_keypair,
		test_xd448_keypair,
#endif
		test_kem_key_load,
		test_kem_keypair,
		test_pbkdf2_hardening,
		test_sym_aad_and_error_rollback,
		NULL
	};

	test_kem_detect();

	int ret = test_run(test_functions);

	dcrypt_deinitialize();

	return ret;
}
