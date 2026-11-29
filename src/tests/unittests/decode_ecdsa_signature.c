/*
 * decode_ecdsa_signature.c: Unit tests for decode ASN.1 ECDSA signature
 *
 * Copyright (C) 2022 Red Hat, Inc.
 *
 * Author: Veronika Hanulikova <vhanulik@redhat.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "torture.h"
#include "libopensc/log.c"
#include "libopensc/asn1.c"
#include <cmocka.h>
#ifdef ENABLE_OPENSSL
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#endif

static int setup(void **state)
{
	struct sc_context *ctx = NULL;

	sc_establish_context(&ctx, "test");
	*state = ctx;
	return 0;
}

static int teardown(void **state)
{
	struct sc_context *ctx = *state;

	sc_release_context(ctx);

	return 0;
}

static void torture_empty_rs(void **state)
{
	int r = 0;
	size_t fieldsize = 24;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	char data[] = { 0x30, 0x04, 0x02, 0x00, 0x02, 0x00};

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 6, fieldsize, (u8 ** ) &out, 2);
	free(out);
	assert_int_equal(r, SC_ERROR_BUFFER_TOO_SMALL);
}

static void torture_valid_format(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	u8 result[2] = { 0x03, 0x04};
	char data[] = { 0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 8, fieldsize, (u8 **) &out, 2);

	assert_int_equal(r, 2 * fieldsize);
	assert_memory_equal(result, out, 2);
	free(out);
}

static void torture_valid_format_leading00(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	u8 result[2] = { 0x83, 0x04};
	char data[] = { 0x30, 0x07, 0x02, 0x02, 0x00, 0x83, 0x02, 0x01, 0x04};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 9, fieldsize, (u8 **) &out, 2);

	assert_int_equal(r, 2 * fieldsize);
	assert_memory_equal(result, out, 2);
	free(out);
}

static void torture_valid_format_long_fieldsize(void **state)
{
	int r = 0;
	size_t fieldsize = 3;
	struct sc_context *ctx = *state;
	u8 *out = malloc(6);
	u8 result[6] = { 0x00, 0x00, 0x03, 0x00, 0x00, 0x04};
	char data[] = { 0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, sizeof(data), fieldsize, (u8 **) &out, 6);

	assert_int_equal(r, 2 * fieldsize);
	assert_memory_equal(result, out, 6);
	free(out);
}

static void torture_wrong_tag_len(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	char data[] = { 0x30, 0x05, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 8, fieldsize, (u8 **) &out, 2);

	assert_int_equal(r, SC_ERROR_INVALID_DATA);
	free(out);
}

static void torture_wrong_integer_tag_len(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	char data[] = { 0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x02, 0x04};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 8, fieldsize, (u8 **) &out, 2);

	assert_int_equal(r, SC_ERROR_INVALID_DATA);
	free(out);
}

static void torture_small_fieldsize(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(3);
	char data[] = { 0x30, 0x07, 0x02, 0x01, 0x03, 0x02, 0x02, 0x04, 0x05};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 9, fieldsize, (u8 **) &out, 3);

	assert_int_equal(r, SC_ERROR_INVALID_DATA);
	free(out);
}

static void torture_long_leading00(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(3);
	char data[] = { 0x30, 0x07, 0x02, 0x03, 0x00, 0x00, 0x03, 0x02, 0x01, 0x04};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 10, fieldsize, (u8 **) &out, 3);

	assert_int_equal(r, SC_ERROR_INVALID_DATA);
	free(out);
}

static void torture_missing_tag(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	char data[] = { 0x20, 0x07, 0x02, 0x01, 0x03, 0x02, 0x02, 0x04, 0x05};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 9, fieldsize, (u8 **) &out, 2);

	assert_int_equal(r, SC_ERROR_INVALID_DATA);
	free(out);
}


static void torture_missing_integer_tag(void **state)
{
	int r = 0;
	size_t fieldsize = 1;
	struct sc_context *ctx = *state;
	u8 *out = malloc(2);
	char data[] = { 0x30, 0x07, 0x01, 0x01, 0x03, 0x02, 0x02, 0x04, 0x05};

	if (!out)
		return;

	r = sc_asn1_decode_ecdsa_signature(ctx, (u8 *) data, 9, fieldsize, (u8 **) &out, 2);

	assert_int_equal(r, SC_ERROR_INVALID_DATA);
	free(out);
}

static void torture_secp384r1_bounds_and_padding(void **state)
{
	struct sc_context *ctx = *state;
	/* r=1 and s=0x80 require left padding and a DER sign octet respectively. */
	const u8 der[] = { 0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80 };
	u8 guarded[98];
	u8 expected[96] = { 0 };
	u8 *out = guarded + 1;
	int rv;

	memset(guarded, 0xA5, sizeof(guarded));
	expected[47] = 0x01;
	expected[95] = 0x80;
	rv = sc_asn1_decode_ecdsa_signature(ctx, der, sizeof(der), 48, &out, 96);
	assert_int_equal(rv, 96);
	assert_memory_equal(out, expected, sizeof(expected));
	assert_int_equal(guarded[0], 0xA5);
	assert_int_equal(guarded[97], 0xA5);

	memset(guarded, 0xA5, sizeof(guarded));
	rv = sc_asn1_decode_ecdsa_signature(ctx, der, sizeof(der), 48, &out, 95);
	assert_int_equal(rv, SC_ERROR_BUFFER_TOO_SMALL);
	assert_int_equal(guarded[0], 0xA5);
	assert_int_equal(guarded[97], 0xA5);
}

static void torture_reject_noncanonical_der(void **state)
{
	struct sc_context *ctx = *state;
	u8 out_buf[4];
	u8 *out = out_buf;
	const u8 trailing[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00 };
	const u8 long_length[] = { 0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
	const u8 negative[] = { 0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01 };
	const u8 redundant_zero[] = { 0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01 };
	const u8 truncated[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01 };
	const u8 extra_integer[] = { 0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };

	assert_int_equal(sc_asn1_decode_ecdsa_signature(ctx, trailing, sizeof(trailing), 2, &out, sizeof(out_buf)), SC_ERROR_INVALID_DATA);
	assert_int_equal(sc_asn1_decode_ecdsa_signature(ctx, long_length, sizeof(long_length), 2, &out, sizeof(out_buf)), SC_ERROR_INVALID_DATA);
	assert_int_equal(sc_asn1_decode_ecdsa_signature(ctx, negative, sizeof(negative), 2, &out, sizeof(out_buf)), SC_ERROR_INVALID_DATA);
	assert_int_equal(sc_asn1_decode_ecdsa_signature(ctx, redundant_zero, sizeof(redundant_zero), 2, &out, sizeof(out_buf)), SC_ERROR_INVALID_DATA);
	assert_int_equal(sc_asn1_decode_ecdsa_signature(ctx, truncated, sizeof(truncated), 2, &out, sizeof(out_buf)), SC_ERROR_INVALID_DATA);
	assert_int_equal(sc_asn1_decode_ecdsa_signature(ctx, extra_integer, sizeof(extra_integer), 2, &out, sizeof(out_buf)), SC_ERROR_INVALID_DATA);
}

static void torture_rs_encoder_rejects_invalid_lengths(void **state)
{
	struct sc_context *ctx = *state;
	u8 raw[3] = { 1, 2, 3 };
	u8 *der = NULL;
	size_t der_len = 0;

	assert_int_equal(sc_asn1_sig_value_rs_to_sequence(ctx, raw, sizeof(raw), &der, &der_len), SC_ERROR_INVALID_ARGUMENTS);
	assert_null(der);
	assert_int_equal(der_len, 0);
	assert_int_equal(sc_asn1_sig_value_sequence_to_rs(ctx, (const u8 *)"\x30\x06\x02\x01\x01\x02\x01\x01", 8, raw, 3), SC_ERROR_INVALID_ARGUMENTS);
}

#ifdef ENABLE_OPENSSL
static void torture_secp384r1_synthetic_sign_verify(void **state)
{
	struct sc_context *sc_ctx = *state;
	EVP_PKEY_CTX *keygen_ctx = NULL;
	EVP_PKEY *key = NULL;
	EVP_MD_CTX *sign_ctx = NULL, *verify_ctx = NULL;
	const u8 message[] = "OpenSC ECDSA verification test fixture";
	u8 *sig_der = NULL, *sig_rs = NULL, *roundtrip_der = NULL;
	size_t sig_der_len = 0, roundtrip_der_len = 0;
	int rv;

	keygen_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	assert_non_null(keygen_ctx);
	assert_int_equal(EVP_PKEY_keygen_init(keygen_ctx), 1);
	assert_int_equal(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(keygen_ctx, NID_secp384r1), 1);
	assert_int_equal(EVP_PKEY_keygen(keygen_ctx, &key), 1);
	EVP_PKEY_CTX_free(keygen_ctx);

	sign_ctx = EVP_MD_CTX_new();
	assert_non_null(sign_ctx);
	assert_int_equal(EVP_DigestSignInit(sign_ctx, NULL, EVP_sha384(), NULL, key), 1);
	assert_int_equal(EVP_DigestSignUpdate(sign_ctx, message, sizeof(message) - 1), 1);
	assert_int_equal(EVP_DigestSignFinal(sign_ctx, NULL, &sig_der_len), 1);
	sig_der = malloc(sig_der_len);
	assert_non_null(sig_der);
	assert_int_equal(EVP_DigestSignFinal(sign_ctx, sig_der, &sig_der_len), 1);
	EVP_MD_CTX_free(sign_ctx);

	sig_rs = calloc(1, 96);
	assert_non_null(sig_rs);
	rv = sc_asn1_decode_ecdsa_signature(sc_ctx, sig_der, sig_der_len, 48, &sig_rs, 96);
	assert_int_equal(rv, 96);
	rv = sc_asn1_sig_value_rs_to_sequence(sc_ctx, sig_rs, 96, &roundtrip_der, &roundtrip_der_len);
	assert_int_equal(rv, SC_SUCCESS);
	assert_true(roundtrip_der_len > 0);

	verify_ctx = EVP_MD_CTX_new();
	assert_non_null(verify_ctx);
	assert_int_equal(EVP_DigestVerifyInit(verify_ctx, NULL, EVP_sha384(), NULL, key), 1);
	assert_int_equal(EVP_DigestVerifyUpdate(verify_ctx, message, sizeof(message) - 1), 1);
	assert_int_equal(EVP_DigestVerifyFinal(verify_ctx, roundtrip_der, roundtrip_der_len), 1);
	EVP_MD_CTX_free(verify_ctx);

	/* PKCS#11 ECDSA verification must reject a changed public signature. */
	sig_rs[95] ^= 1;
	free(roundtrip_der);
	roundtrip_der = NULL;
	roundtrip_der_len = 0;
	assert_int_equal(sc_asn1_sig_value_rs_to_sequence(sc_ctx, sig_rs, 96, &roundtrip_der, &roundtrip_der_len), SC_SUCCESS);
	verify_ctx = EVP_MD_CTX_new();
	assert_non_null(verify_ctx);
	assert_int_equal(EVP_DigestVerifyInit(verify_ctx, NULL, EVP_sha384(), NULL, key), 1);
	assert_int_equal(EVP_DigestVerifyUpdate(verify_ctx, message, sizeof(message) - 1), 1);
	assert_int_equal(EVP_DigestVerifyFinal(verify_ctx, roundtrip_der, roundtrip_der_len), 0);

	EVP_MD_CTX_free(verify_ctx);
	EVP_PKEY_free(key);
	free(sig_der);
	free(sig_rs);
	free(roundtrip_der);
}
#endif

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(torture_empty_rs, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_valid_format, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_valid_format_leading00, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_valid_format_long_fieldsize, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_wrong_tag_len, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_wrong_integer_tag_len, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_small_fieldsize, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_long_leading00, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_missing_tag, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_missing_integer_tag, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_secp384r1_bounds_and_padding, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_reject_noncanonical_der, setup, teardown),
		cmocka_unit_test_setup_teardown(torture_rs_encoder_rejects_invalid_lengths, setup, teardown),
#ifdef ENABLE_OPENSSL
		cmocka_unit_test_setup_teardown(torture_secp384r1_synthetic_sign_verify, setup, teardown),
#endif
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

