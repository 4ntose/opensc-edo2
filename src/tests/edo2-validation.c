/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Hardware-independent input validation tests for the e-Dowod 2.1 driver. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <string.h>
#include "libopensc/card-edo2.h"
#include "libopensc/cards.h"
#include "libopensc/pkcs15.h"
#include "libopensc/pkcs15-syn.h"
#include "libopensc/sm.h"
#include "pkcs11/edo2-usage.h"
static uint64_t fixture_pace_generation(struct sc_card *card);
static void fixture_end_pace(struct sc_card *card);
#define sc_edo2_pace_generation fixture_pace_generation
#define sc_edo2_end_pace fixture_end_pace
#include "pkcs11/edo2-session.h"
#undef sc_edo2_end_pace
#undef sc_edo2_pace_generation

/* This input-only unit test does not link the PKCS#11 slot manager. */
list_t virtual_slots;

int sc_edo2_pin1_is_authenticated(struct sc_card *card)
{
	(void)card;
	return 0;
}

/* Exercise the same lifecycle helpers as C_Login, C_Logout and object
 * lookup, with the transport result and operation teardown stubbed. */
static uint64_t fixture_generation;
static unsigned int fixture_logins_cleared;

static uint64_t fixture_pace_generation(struct sc_card *card)
{
	assert(card->type == SC_CARD_TYPE_EDO2);
	return fixture_generation;
}

static void fixture_end_pace(struct sc_card *card)
{
	assert(card->type == SC_CARD_TYPE_EDO2);
	fixture_generation = 0;
}

void pop_all_login_states(struct sc_pkcs11_slot *slot)
{
	assert(slot->login_user == -1);
	fixture_logins_cleared++;
}

void sc_pkcs11_release_operation(sc_pkcs11_operation_t **operation)
{
	*operation = NULL;
}

static void test_pkcs11_edo2_lifecycle(void)
{
	struct sc_card card = { .type = SC_CARD_TYPE_EDO2 };
	struct sc_card other_card = { .type = SC_CARD_TYPE_ESTEID_2018 };
	struct sc_pkcs11_card p11 = { .card = &card }, other_p11 = { .card = &other_card };
	struct sc_pkcs11_object profile = { 0 }, cert = { 0 };
	void *profile_address = &profile;
	struct sc_pkcs11_slot slot = {
		.p11card = &p11, .login_user = -1, .profile = profile_address
	};
	struct sc_pkcs11_slot other = { .p11card = &other_p11, .login_user = CKU_USER };
	struct sc_pkcs11_session first = { .slot = &slot }, second = { .slot = &slot };
	struct sc_pkcs11_session unrelated = { .slot = &other };
	struct sc_pkcs11_operation pending = { 0 };
	struct sc_pkcs15_object public_cert = { .type = SC_PKCS15_TYPE_CERT_X509 };
	struct sc_pkcs15_object private_key = {
		.type = SC_PKCS15_TYPE_PRKEY_EC, .flags = SC_PKCS15_CO_FLAG_PRIVATE
	};
	struct sc_pkcs15_object secret_key = {
		.type = SC_PKCS15_TYPE_SKEY_GENERIC, .flags = SC_PKCS15_CO_FLAG_PRIVATE
	};
	list_t session_list;

	assert(list_init(&session_list) == 0);
	assert(list_append(&session_list, &first) > 0);
	assert(list_append(&session_list, &second) > 0);
	assert(list_append(&session_list, &unrelated) > 0);
	assert(pkcs11_edo2_object_visible(&slot, &profile));
	assert(!pkcs11_edo2_object_visible(&slot, &cert));
	assert(pkcs11_edo2_record_login(&slot) == CKR_USER_NOT_LOGGED_IN);

	fixture_generation = 1;
	assert(pkcs11_edo2_record_login(&slot) == CKR_OK);
	slot.login_user = CKU_USER;
	assert(pkcs11_edo2_object_visible(&slot, &cert));
	assert(pkcs11_edo2_can_discover(&slot, &public_cert));
	assert(!pkcs11_edo2_can_discover(&slot, &private_key));
	assert(!pkcs11_edo2_can_discover(&slot, &secret_key));
	slot.edo2_role = PKCS11_EDO2_ROLE_PIN1;
	assert(pkcs11_edo2_can_discover(&slot, &private_key));
	assert(!pkcs11_edo2_can_discover(&slot, &secret_key));
	private_key.flags = 0;
	assert(!pkcs11_edo2_can_discover(&slot, &private_key));
	private_key.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	slot.edo2_role = PKCS11_EDO2_ROLE_CAN;
	assert(pkcs11_edo2_can_discover(&other, &private_key));
	first.operation[SC_PKCS11_OPERATION_FIND] = &pending;
	second.operation[SC_PKCS11_OPERATION_FIND] = &pending;
	unrelated.operation[SC_PKCS11_OPERATION_FIND] = &pending;
	pkcs11_edo2_sync(&slot, &session_list);
	assert(first.operation[SC_PKCS11_OPERATION_FIND] == &pending);

	/* A fresh generation after a reset cannot inherit the old login. */
	fixture_generation = 2;
	assert(!pkcs11_edo2_object_visible(&slot, &cert));
	pkcs11_edo2_sync(&slot, &session_list);
	assert(slot.login_user == -1 && slot.edo2_pace_generation == 0);
	assert(!first.operation[SC_PKCS11_OPERATION_FIND]);
	assert(!second.operation[SC_PKCS11_OPERATION_FIND]);
	assert(unrelated.operation[SC_PKCS11_OPERATION_FIND] == &pending);
	assert(other.login_user == CKU_USER && pkcs11_edo2_object_visible(&other, &cert));

	assert(pkcs11_edo2_record_login(&slot) == CKR_OK);
	slot.login_user = CKU_USER;
	second.operation[SC_PKCS11_OPERATION_FIND] = &pending;
	fixture_generation = 0; /* SM lost. */
	pkcs11_edo2_sync(&slot, &session_list);
	assert(slot.login_user == -1 && !second.operation[SC_PKCS11_OPERATION_FIND]);
	assert(!pkcs11_edo2_object_visible(&slot, &cert));

	fixture_generation = 3;
	assert(pkcs11_edo2_record_login(&slot) == CKR_OK);
	slot.login_user = CKU_USER;
	first.operation[SC_PKCS11_OPERATION_FIND] = &pending;
	pkcs11_edo2_logout(&slot, &session_list);
	assert(!fixture_generation && slot.login_user == -1);
	assert(!first.operation[SC_PKCS11_OPERATION_FIND] && fixture_logins_cleared == 3);
	assert(!pkcs11_edo2_object_visible(&slot, &cert));
	assert(pkcs11_edo2_object_visible(&slot, &profile));
	list_destroy(&session_list);
}

static CK_RV mock_verify_init(sc_pkcs11_operation_t *op, struct sc_pkcs11_object *key)
{
	(void)op;
	(void)key;
	return CKR_OK;
}

static CK_RV mock_verify_final(sc_pkcs11_operation_t *op, CK_BYTE_PTR signature,
		CK_ULONG signature_len)
{
	(void)op;
	(void)signature;
	(void)signature_len;
	return CKR_OK;
}

static void test_certificate_public_key_usage(sc_context_t *ctx)
{
	unsigned char extension[] = {
		0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x0f,
		0x04, 0x04, 0x03, 0x02, 0x07, 0x80
	};
	struct sc_pkcs15_cert cert = {
		.extensions = extension, .extensions_len = sizeof(extension)
	};
	struct sc_card card = { .type = SC_CARD_TYPE_EDO2 };
	struct sc_pkcs15_pubkey key = { .algorithm = SC_ALGORITHM_EC };
	struct sc_pkcs11_mechanism_type ecdsa = {
		.mech = CKM_ECDSA,
		.mech_info = { 256, 521, CKF_VERIFY },
		.key_types = { CKK_EC, -1 },
		.verif_init = mock_verify_init,
		.verif_final = mock_verify_final
	};
	struct sc_pkcs11_mechanism_type *mechanisms[] = { &ecdsa };
	struct sc_pkcs11_card p11 = { .card = &card, .mechanisms = mechanisms };
	struct sc_pkcs15_pubkey_info descriptor = { .usage = SC_PKCS15_PRKEY_USAGE_DERIVE };
	const unsigned int legacy = SC_PKCS15_PRKEY_USAGE_ENCRYPT |
		SC_PKCS15_PRKEY_USAGE_VERIFY | SC_PKCS15_PRKEY_USAGE_VERIFYRECOVER;

	key.u.ec.params.field_length = 384;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == 0);
	p11.nmechanisms = 1;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) ==
			SC_PKCS15_PRKEY_USAGE_VERIFY);
	assert(pkcs11_public_key_usage(&p11, NULL, &key, NULL, ctx) == 0);
	assert(pkcs11_public_key_usage(&p11, NULL, NULL, &cert, ctx) == 0);

	/* Match the personal-signature profile's contentCommitment. */
	extension[11] = 6;
	extension[12] = 0x40;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) ==
			SC_PKCS15_PRKEY_USAGE_VERIFY);
	ecdsa.mech_info.flags = CKF_SIGN;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == 0);
	ecdsa.mech_info.flags = CKF_VERIFY;
	ecdsa.mech_info.ulMaxKeySize = 256;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == 0);
	ecdsa.mech_info.ulMaxKeySize = 521;
	ecdsa.key_types[0] = CKK_RSA;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == 0);
	ecdsa.key_types[0] = CKK_EC;

	/* keyAgreement alone does not enable verification or derive. */
	extension[11] = 3;
	extension[12] = 0x08;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == 0);
	cert.extensions_len--;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == 0);
	assert(pkcs11_public_key_usage(&p11, &descriptor, &key, &cert, ctx) ==
			0);
	card.type = SC_CARD_TYPE_ESTEID_2018;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == legacy);
	card.type = SC_CARD_TYPE_EDO2;
	key.algorithm = SC_ALGORITHM_RSA;
	assert(pkcs11_public_key_usage(&p11, NULL, &key, &cert, ctx) == legacy);
}

static size_t append_tlv(unsigned char *out, unsigned char tag,
		const unsigned char *value, size_t length)
{
	size_t header = 2;
	if (length < 128) {
		out[1] = (unsigned char)length;
	} else if (length < 256) {
		out[1] = 0x81;
		out[2] = (unsigned char)length;
		header = 3;
	} else {
		out[1] = 0x82;
		out[2] = (unsigned char)(length >> 8);
		out[3] = (unsigned char)length;
		header = 4;
	}
	out[0] = tag;
	if (length)
		memcpy(out + header, value, length);
	return header + length;
}

static void expect_tokeninfo_buffer_too_small(sc_context_t *ctx,
		const unsigned char *buf, size_t len)
{
	sc_pkcs15_tokeninfo_t *ti = sc_pkcs15_tokeninfo_new();
	assert(ti != NULL);
	assert(sc_pkcs15_parse_tokeninfo_safe(ctx, ti, buf, len)
			== SC_ERROR_BUFFER_TOO_SMALL);
	sc_pkcs15_free_tokeninfo(ti);
}

static void test_tokeninfo_text_boundaries(sc_context_t *ctx)
{
	unsigned char body[300], outer[305], manufacturer[254];
	const unsigned char version[] = { 0x02, 0x01, 0x00 };
	const unsigned char flags[] = { 0x03, 0x01, 0x00 };
	const unsigned char language[] = { 0x13, 0x03, 'p', 'o', 'l' };
	size_t len;
	sc_pkcs15_tokeninfo_t *ti = sc_pkcs15_tokeninfo_new();

	assert(ti != NULL);
	memset(manufacturer, 'x', sizeof(manufacturer));
	memcpy(body, version, sizeof(version));
	len = sizeof(version) + append_tlv(body + sizeof(version), 0x0C,
			manufacturer, sizeof(manufacturer));
	memcpy(body + len, flags, sizeof(flags));
	len += sizeof(flags);
	memcpy(body + len, language, sizeof(language));
	len += sizeof(language);
	len = append_tlv(outer, 0x30, body, len);
	assert(sc_pkcs15_parse_tokeninfo_safe(ctx, ti, outer, len) == SC_SUCCESS);
	assert(strlen(ti->manufacturer_id) == sizeof(manufacturer));
	assert(strcmp(ti->preferred_language, "pol") == 0);
	sc_pkcs15_free_tokeninfo(ti);
}

static void test_tokeninfo_language(sc_context_t *ctx)
{
	static const unsigned char required[] = { 0x02, 0x01, 0x00, 0x03, 0x01, 0x00 };
	static const char *const languages[] = { NULL, "pl", "pl-PL", "i-sami-no" };
	/* At the file limit both TLVs use four-byte headers. */
	enum { max_language = MAX_FILE_SIZE - sizeof(required) - 8 };
	static unsigned char value[max_language + 1];
	static unsigned char body[MAX_FILE_SIZE + 1], outer[MAX_FILE_SIZE + 1];
	size_t i, len;
	sc_pkcs15_tokeninfo_t *ti = sc_pkcs15_tokeninfo_new();

	assert(ti != NULL);
	memcpy(body, required, sizeof(required));
	for (i = 0; i < sizeof(languages) / sizeof(languages[0]); i++) {
		const char *language = languages[i];
		size_t body_len = sizeof(required);

		if (language)
			body_len += append_tlv(body + body_len, 0x13,
					(const unsigned char *)language, strlen(language));
		len = append_tlv(outer, 0x30, body, body_len);
		assert(sc_pkcs15_parse_tokeninfo_safe(ctx, ti, outer, len) == SC_SUCCESS);
		if (language)
			assert(strcmp(ti->preferred_language, language) == 0);
		else
			assert(ti->preferred_language == NULL);
	}

	/* Build a private-use tag with repeated short subtags. */
	memset(value, 'a', sizeof(value));
	value[0] = 'x';
	for (i = 1; i + 1 < max_language; i += 3)
		value[i] = '-';
	len = sizeof(required) + append_tlv(body + sizeof(required), 0x13,
			value, max_language);
	len = append_tlv(outer, 0x30, body, len);
	assert(len == MAX_FILE_SIZE);
	assert(sc_pkcs15_parse_tokeninfo(ctx, ti, outer, len) == SC_SUCCESS);
	assert(memcmp(ti->preferred_language, value, max_language) == 0);
	assert(ti->preferred_language[max_language] == '\0');
	assert(sc_pkcs15_parse_tokeninfo_safe(ctx, ti, outer, len - 1)
			== SC_ERROR_ASN1_OBJECT_NOT_FOUND);

	len = sizeof(required) + append_tlv(body + sizeof(required), 0x13,
			value, sizeof(value));
	len = append_tlv(outer, 0x30, body, len);
	assert(len == MAX_FILE_SIZE + 1);
	expect_tokeninfo_buffer_too_small(ctx, outer, len);
	sc_pkcs15_free_tokeninfo(ti);
}

static void test_tokeninfo_capacity_errors(sc_context_t *ctx)
{
	unsigned char body[1024], outer[1100], field[600], value[300];
	size_t body_len, field_len, outer_len;
	static const unsigned char version[] = { 0x02, 0x01, 0x00 };
	static const unsigned char flags[] = { 0x03, 0x01, 0x00 };

	/* Reject strings that cannot fit even with the full array capacity. */
	memset(value, 'x', 255);
	field_len = append_tlv(field, 0x0C, value, 255);
	memcpy(body, version, sizeof(version));
	memcpy(body + sizeof(version), field, field_len);
	memcpy(body + sizeof(version) + field_len, flags, sizeof(flags));
	body_len = sizeof(version) + sizeof(flags) + field_len;
	outer_len = append_tlv(outer, 0x30, body, body_len);
	expect_tokeninfo_buffer_too_small(ctx, outer, outer_len);

	/* supportedOperations is stored in unsigned int; five data octets exceed it. */
	{
		unsigned char algo[64], wrapped[80], algorithms[100];
		unsigned char op_value[] = { 0x00, 1, 2, 3, 4, 5 };
		size_t algo_len = 0, wrapped_len, algorithms_len;
		static const unsigned char integer[] = { 0x02, 0x01, 0x01 };
		static const unsigned char null_value[] = { 0x05, 0x00 };
		memcpy(algo + algo_len, integer, sizeof(integer)); algo_len += sizeof(integer);
		memcpy(algo + algo_len, integer, sizeof(integer)); algo_len += sizeof(integer);
		memcpy(algo + algo_len, null_value, sizeof(null_value)); algo_len += sizeof(null_value);
		field_len = append_tlv(field, 0x03, op_value, sizeof(op_value));
		memcpy(algo + algo_len, field, field_len); algo_len += field_len;
		wrapped_len = append_tlv(wrapped, 0x30, algo, algo_len);
		algorithms_len = append_tlv(algorithms, 0xA2, wrapped, wrapped_len);
		memcpy(body, version, sizeof(version));
		memcpy(body + sizeof(version), flags, sizeof(flags));
		memcpy(body + sizeof(version) + sizeof(flags), algorithms, algorithms_len);
		body_len = sizeof(version) + sizeof(flags) + algorithms_len;
		outer_len = append_tlv(outer, 0x30, body, body_len);
		expect_tokeninfo_buffer_too_small(ctx, outer, outer_len);
	}

}

/* The unit harness controls PACE state without touching a card. */
static int mock_pace_established;
int sc_edo2_pace_is_established(struct sc_card *card)
{
	(void)card;
	return mock_pace_established;
}

/* Reproduce the ownership effect of a failed nested PKCS#15 bind: the bind
 * clears all DF/object lists before returning its error to the search loop. */
static int mock_parse_df_bind_failure(struct sc_pkcs15_card *p15,
		struct sc_pkcs15_df *df)
{
	(void)df;
	sc_pkcs15_card_clear(p15);
	return SC_ERROR_BUFFER_TOO_SMALL;
}

static int mock_parse_df_aodf_failure(struct sc_pkcs15_card *p15,
		struct sc_pkcs15_df *df)
{
	(void)p15;
	assert(df->type == SC_PKCS15_AODF);
	return SC_ERROR_INVALID_DATA;
}

#ifdef ENABLE_SM
static void test_edo2_aodf_path_adapter(void)
{
	static const unsigned char sscd_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
		0x00, 0x00, 0x01, 0x63, 0x42, 0x00
	};
	struct sc_card card = { .type = SC_CARD_TYPE_EDO2 };
	struct sc_app_info app = { 0 };
	struct sc_pkcs15_card p15 = { 0 };
	struct sc_pkcs15_df df = { .type = SC_PKCS15_AODF };
	struct sc_pkcs15_object objects[5] = { 0 };
	struct sc_pkcs15_auth_info auth[5] = { 0 }, before[5];
	unsigned int adapted = 0;
	size_t i;

	p15.card = &card;
	p15.app = &app;
	memcpy(app.aid.value, sscd_aid, sizeof(sscd_aid));
	app.aid.len = sizeof(sscd_aid);
	for (i = 0; i < 5; i++) {
		objects[i].type = SC_PKCS15_TYPE_AUTH_PIN;
		objects[i].df = &df;
		objects[i].data = &auth[i];
		objects[i].next = i + 1 < 5 ? &objects[i + 1] : NULL;
		auth[i].auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
		auth[i].auth_method = SC_AC_CHV;
		auth[i].attrs.pin.reference = (unsigned int)(i + 1);
		auth[i].attrs.pin.min_length = 4 + i;
		auth[i].attrs.pin.max_length = 8 + i;
		auth[i].tries_left = -1;
		auth[i].path.type = SC_PATH_TYPE_PATH;
		auth[i].path.len = sizeof(sscd_aid);
		auth[i].path.index = 0;
		auth[i].path.count = -1;
		memcpy(auth[i].path.value, sscd_aid, sizeof(sscd_aid));
	}
	p15.obj_list = objects;
	memcpy(before, auth, sizeof(auth));
	mock_pace_established = 1;
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;

	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted) == SC_SUCCESS);
	assert(adapted == 5);
	for (i = 0; i < 5; i++) {
		struct sc_pkcs15_auth_info expected = before[i];
		memset(&expected.path, 0, sizeof(expected.path));
		expected.path.type = SC_PATH_TYPE_PATH;
		expected.path.len = 0;
		expected.path.aid.len = sizeof(sscd_aid);
		expected.path.count = -1;
		memcpy(expected.path.aid.value, sscd_aid, sizeof(sscd_aid));
		assert(auth[i].path.type == SC_PATH_TYPE_PATH);
		assert(auth[i].path.len == 0);
		assert(auth[i].path.aid.len == sizeof(sscd_aid));
		assert(memcmp(auth[i].path.aid.value, sscd_aid, sizeof(sscd_aid)) == 0);
		assert(memcmp(&auth[i], &expected, sizeof(auth[i])) == 0);
	}

	/* A changed record rejects the whole AODF before any path is rewritten. */
	memcpy(auth, before, sizeof(auth));
	auth[3].path.value[0] ^= 1;
	memcpy(before, auth, sizeof(auth));
	adapted = 99;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_INVALID_DATA);
	assert(adapted == 0 && memcmp(auth, before, sizeof(auth)) == 0);

	/* PACE and both required-SM flags are hard gates, with no mutation. */
	memcpy(auth, before, sizeof(auth));
	auth[3].path.value[0] ^= 1;
	memcpy(before, auth, sizeof(auth));
	mock_pace_established = 0;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(adapted == 0 && memcmp(auth, before, sizeof(auth)) == 0);
	mock_pace_established = 1;
	card.sm_ctx.sm_flags &= ~SC_SM_FLAGS_REQUIRED;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;
	card.sm_ctx.sm_flags &= ~SC_SM_FLAGS_FAIL_CLOSED;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED
			| SC_SM_FLAGS_FAILED;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;
	card.sm_ctx.sm_mode = SM_MODE_NONE;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);

	/* The mapping is scoped to this card, exact active SSCD AID, and AODF. */
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	app.aid.value[0] ^= 1;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted)
			== SC_ERROR_INVALID_DATA);
	assert(adapted == 0 && memcmp(auth, before, sizeof(auth)) == 0);
	app.aid.value[0] ^= 1;
	card.type++;
	assert(sc_pkcs15_edo2_normalize_aodf_paths(&p15, &df, &adapted) == SC_SUCCESS);
	assert(adapted == 0);
	mock_pace_established = 0;
}

static void test_edo2_prkdf_path_adapter(void)
{
	static const u8 sscd_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
		0x00, 0x00, 0x01, 0x63, 0x42, 0x00
	};
	struct sc_card card = { .type = SC_CARD_TYPE_EDO2 };
	struct sc_app_info app = { 0 };
	struct sc_pkcs15_card p15 = { 0 };
	struct sc_pkcs15_df df = { .type = SC_PKCS15_PRKDF };
	struct sc_pkcs15_object objects[2] = { 0 };
	struct sc_pkcs15_prkey_info keys[2] = { 0 };
	struct sc_pkcs15_prkey_info before[2];
	unsigned int adapted = 0;
	size_t i;

	p15.card = &card;
	p15.app = &app;
	memcpy(app.aid.value, sscd_aid, sizeof(sscd_aid));
	app.aid.len = sizeof(sscd_aid);
	memcpy(app.ddo.aid.value, sscd_aid, sizeof(sscd_aid));
	app.ddo.aid.len = sizeof(sscd_aid);
	for (i = 0; i < 2; i++) {
		objects[i].type = SC_PKCS15_TYPE_PRKEY_EC;
		objects[i].df = &df;
		objects[i].data = &keys[i];
		objects[i].next = i + 1 < 2 ? &objects[i + 1] : NULL;
		keys[i].key_reference = (int)(0x21 + i);
		keys[i].path.type = SC_PATH_TYPE_PATH;
		keys[i].path.len = sizeof(sscd_aid);
		keys[i].path.aid.len = sizeof(sscd_aid);
		keys[i].path.index = 0;
		keys[i].path.count = -1;
		memcpy(keys[i].path.value, sscd_aid, sizeof(sscd_aid));
		memcpy(keys[i].path.aid.value, sscd_aid, sizeof(sscd_aid));
	}
	p15.obj_list = objects;
	memcpy(before, keys, sizeof(keys));
	mock_pace_established = 1;
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;

	assert(sc_pkcs15_edo2_normalize_prkdf_paths(&p15, &df, &adapted) == SC_SUCCESS);
	assert(adapted == 2);
	for (i = 0; i < 2; i++) {
		struct sc_pkcs15_prkey_info expected = before[i];
		memset(&expected.path, 0, sizeof(expected.path));
		expected.path.type = SC_PATH_TYPE_PATH;
		expected.path.aid.len = sizeof(sscd_aid);
		expected.path.count = -1;
		memcpy(expected.path.aid.value, sscd_aid, sizeof(sscd_aid));
		assert(keys[i].path.len == 0);
		assert(keys[i].path.aid.len == sizeof(sscd_aid));
		assert(memcmp(&keys[i], &expected, sizeof(keys[i])) == 0);
		/* The MSE key reference is not part of the Path adapter. */
		assert(keys[i].key_reference == before[i].key_reference);
	}

	/* A file path with AID context is not rewritten unless its value is the
	 * exact confirmed AID representation. */
	memcpy(keys, before, sizeof(keys));
	keys[1].path.value[0] ^= 1;
	memcpy(before, keys, sizeof(keys));
	adapted = 99;
	assert(sc_pkcs15_edo2_normalize_prkdf_paths(&p15, &df, &adapted) == SC_SUCCESS);
	assert(adapted == 1);
	assert(keys[1].path.len == sizeof(sscd_aid));
	assert(memcmp(&keys[1], &before[1], sizeof(keys[1])) == 0);

	/* Do not normalize unless PACE and required fail-closed SM are active. */
	memcpy(keys, before, sizeof(keys));
	mock_pace_established = 0;
	assert(sc_pkcs15_edo2_normalize_prkdf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(adapted == 0 && memcmp(keys, before, sizeof(keys)) == 0);
	mock_pace_established = 1;
	card.sm_ctx.sm_flags &= ~SC_SM_FLAGS_REQUIRED;
	assert(sc_pkcs15_edo2_normalize_prkdf_paths(&p15, &df, &adapted)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(adapted == 0 && memcmp(keys, before, sizeof(keys)) == 0);
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;

	/* Scope is the eDO2 SSCD PRKDF only. */
	app.aid.value[0] ^= 1;
	assert(sc_pkcs15_edo2_normalize_prkdf_paths(&p15, &df, &adapted)
			== SC_ERROR_INVALID_DATA);
	assert(adapted == 0 && memcmp(keys, before, sizeof(keys)) == 0);
	app.aid.value[0] ^= 1;
	df.type = SC_PKCS15_CDF;
	assert(sc_pkcs15_edo2_normalize_prkdf_paths(&p15, &df, &adapted) == SC_SUCCESS);
	assert(adapted == 0);
	mock_pace_established = 0;
}
#endif

int main(void)
{
	static const unsigned char valid_can[] = "123456";
	static const unsigned char invalid_can[] = "12a456";
	struct sc_path path = { 0 };
	char path_string[SC_MAX_PATH_STRING_SIZE + SC_MAX_AID_STRING_SIZE];
#ifdef ENABLE_SM
	test_edo2_aodf_path_adapter();
	test_edo2_prkdf_path_adapter();
#endif

	assert(sc_edo2_validate_can(valid_can, 6) == SC_SUCCESS);
	assert(sc_edo2_validate_can(NULL, 6) == SC_ERROR_INVALID_ARGUMENTS);
	assert(sc_edo2_validate_can(valid_can, 0) == SC_ERROR_INVALID_ARGUMENTS);
	assert(sc_edo2_validate_can(valid_can, 5) == SC_ERROR_INVALID_PIN_LENGTH);
	assert(sc_edo2_validate_can(valid_can, 7) == SC_ERROR_INVALID_PIN_LENGTH);
	assert(sc_edo2_validate_can(invalid_can, 6) == SC_ERROR_INVALID_ARGUMENTS);
	{
		struct sc_context *ctx = NULL;
		sc_context_param_t cp = { 0 };
		cp.app_name = "edo2-tokeninfo-capacity-test";
		assert(sc_context_create(&ctx, &cp) == SC_SUCCESS);
		test_pkcs11_edo2_lifecycle();
		test_certificate_public_key_usage(ctx);
		test_tokeninfo_text_boundaries(ctx);
		test_tokeninfo_language(ctx);
		test_tokeninfo_capacity_errors(ctx);
		sc_release_context(ctx);
	}

	path.type = SC_PATH_TYPE_PATH;
	path.len = 2;
	path.value[0] = 0x3f;
	path.value[1] = 0x00;
	assert(sc_edo2_validate_path(&path) == SC_SUCCESS);
	path.len = 1;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_INVALID_ARGUMENTS);
	path.len = SC_MAX_PATH_SIZE + 1;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_INVALID_ARGUMENTS);
	assert(sc_path_print(path_string, sizeof(path_string), &path)
			== SC_ERROR_INVALID_ARGUMENTS);
	path.len = 4;
	path.value[2] = 0x3f;
	path.value[3] = 0x00;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_INVALID_ARGUMENTS);

	path.type = SC_PATH_TYPE_DF_NAME;
	path.len = 1;
	assert(sc_edo2_validate_path(&path) == SC_SUCCESS);
	path.len = SC_MAX_AID_SIZE + 1;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_INVALID_ARGUMENTS);

	path.type = SC_PATH_TYPE_PATH_PROT;
	path.len = 0;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_NOT_SUPPORTED);
	path.type = SC_PATH_TYPE_FILE_ID;
	path.len = 4;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_INVALID_ARGUMENTS);
	path.len = 2;
	path.aid.len = 0;
	assert(sc_edo2_validate_path(&path) == SC_SUCCESS);
	path.aid.len = SC_MAX_AID_SIZE + 1;
	assert(sc_edo2_validate_path(&path) == SC_ERROR_INVALID_ARGUMENTS);
	assert(sc_path_print(path_string, sizeof(path_string), &path)
			== SC_ERROR_INVALID_ARGUMENTS);
	assert(sc_edo2_validate_path(NULL) == SC_ERROR_INVALID_ARGUMENTS);
	assert(sc_edo2_sm_state_consistent(0, 0, 0, 0x200));
	assert(sc_edo2_sm_state_consistent(1, 1, 0, 0x200));
	assert(sc_edo2_sm_state_consistent(1, 0, 0x200, 0x200));
	assert(!sc_edo2_sm_state_consistent(1, 0, 0, 0x200));

	/* Only exact, absolute MF paths for the two verified EFs use direct FID
	 * selection; AID-relative and all other MF paths retain normal handling. */
	{
		static const unsigned char dir_path[] = { 0x3F, 0x00, 0x2F, 0x00 };
		static const unsigned char ca_path[] = { 0x3F, 0x00, 0x01, 0x1C };
		static const unsigned char other_path[] = { 0x3F, 0x00, 0x01, 0x01 };
		assert(sc_edo2_is_direct_mf_child(dir_path, sizeof(dir_path)));
		assert(sc_edo2_is_direct_mf_child(ca_path, sizeof(ca_path)));
		assert(!sc_edo2_is_direct_mf_child(other_path, sizeof(other_path)));
		assert(!sc_edo2_is_direct_mf_child(dir_path, sizeof(dir_path) - 1));
		assert(!sc_edo2_is_direct_mf_child(NULL, sizeof(dir_path)));
	}
	{
		static const unsigned char sscd_aid[] = {
			0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
			0x00, 0x00, 0x01, 0x63, 0x42, 0x00
		};
		struct sc_context *ctx = NULL;
		sc_context_param_t cp = { 0 };
		struct sc_card card = { 0 };
		struct sc_aid aid = { 0 };
		struct sc_pkcs15_card *p15;
		struct sc_pkcs15_search_key sk = { 0 };
		struct sc_pkcs15_auth_info *pin;
		struct sc_pkcs15_df *df, *bootstrap = NULL;

		cp.app_name = "edo2-pkcs15-bootstrap-test";
		assert(sc_context_create(&ctx, &cp) == SC_SUCCESS);
		card.ctx = ctx;
		card.type = SC_CARD_TYPE_EDO2;
		memcpy(aid.value, sscd_aid, sizeof(sscd_aid));
		aid.len = sizeof(sscd_aid);
		p15 = sc_pkcs15_card_new();
		assert(p15 != NULL);
		p15->card = &card;
		assert(sc_pkcs15emu_edo2_init_ex(p15, &aid) == SC_SUCCESS);
		assert(p15->tokeninfo->label != NULL);
		assert(strcmp(p15->tokeninfo->label, "e-Dowod SSCD") == 0);
		assert(p15->obj_list != NULL);
		assert(p15->obj_list->type == SC_PKCS15_TYPE_AUTH_PIN);
		assert(p15->obj_list->df != NULL);
		assert(p15->obj_list->df->type == SC_PKCS15_AODF);
		assert(p15->obj_list->df->path.len == 0);
		assert(p15->obj_list->df->enumerated);
		pin = p15->obj_list->data;
		assert(pin != NULL && pin->attrs.pin.reference == 0x02);
		assert(pin->attrs.pin.min_length == 6 && pin->attrs.pin.max_length == 6);
		for (df = p15->df_list; df; df = df->next) {
			if (df->type == SC_PKCS15_CDF && df->path.len == 0
					&& df->path.aid.len == sizeof(sscd_aid)) {
				bootstrap = df;
				break;
			}
		}
		assert(bootstrap != NULL);
		sk.class_mask = SC_PKCS15_SEARCH_CLASS_CERT;
		assert(sc_pkcs15_search_objects(p15, &sk, NULL, 0) == 0);
		assert(bootstrap->enumerated == 0);
		{
			struct sc_pkcs15_object cert = { 0 }, private_cert = { 0 }, key = { 0 };
			struct sc_pkcs15_id pin_auth_id = { 0 };
			cert.type = SC_PKCS15_TYPE_CERT_X509;
			cert.auth_id.len = 1;
			cert.auth_id.value[0] = 0x42;
			private_cert.type = SC_PKCS15_TYPE_CERT_X509;
			private_cert.auth_id = cert.auth_id;
			private_cert.flags = SC_PKCS15_CO_FLAG_PRIVATE;
			key.type = SC_PKCS15_TYPE_PRKEY_EC;
			key.auth_id = cert.auth_id;
			assert(!sc_pkcs15_edo2_public_cert_after_pace(p15, &cert));
			assert(!sc_pkcs15_edo2_object_matches_login(p15, &pin_auth_id, &cert));
			mock_pace_established = 1;
			assert(sc_pkcs15_edo2_public_cert_after_pace(p15, &cert));
			assert(sc_pkcs15_edo2_object_matches_login(p15, &pin_auth_id, &cert));
			assert(!sc_pkcs15_edo2_public_cert_after_pace(p15, &private_cert));
			assert(!sc_pkcs15_edo2_object_matches_login(p15, &pin_auth_id, &private_cert));
			assert(!sc_pkcs15_edo2_public_cert_after_pace(p15, &key));
			assert(!sc_pkcs15_edo2_object_matches_login(p15, &pin_auth_id, &key));
			card.type = SC_CARD_TYPE_EDO2 + 1;
			assert(!sc_pkcs15_edo2_object_matches_login(p15, &pin_auth_id, &cert));
			card.type = SC_CARD_TYPE_EDO2;
			pin_auth_id = cert.auth_id;
			mock_pace_established = 0;
			assert(sc_pkcs15_edo2_object_matches_login(p15, &pin_auth_id, &cert));
			mock_pace_established = 0;
		}
		sc_pkcs15_card_free(p15);
		sc_release_context(ctx);
	}
	/* Regression: failed post-PACE bind clears the list while generic
	 * enumeration is on its current DF node. The error must return directly
	 *; continuing the for-loop would read df->next from freed memory. */
	{
		struct sc_context *ctx = NULL;
		sc_context_param_t cp = { 0 };
		struct sc_card card = { 0 };
		struct sc_pkcs15_card *p15;
		struct sc_pkcs15_search_key sk = { 0 };
		struct sc_aid aid = { 0 };
		static const unsigned char sscd_aid[] = {
			0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
			0x00, 0x00, 0x01, 0x63, 0x42, 0x00
		};

		cp.app_name = "edo2-pkcs15-bind-failure-test";
		assert(sc_context_create(&ctx, &cp) == SC_SUCCESS);
		card.ctx = ctx;
		card.type = SC_CARD_TYPE_EDO2;
		memcpy(aid.value, sscd_aid, sizeof(sscd_aid));
		aid.len = sizeof(sscd_aid);
		p15 = sc_pkcs15_card_new();
		assert(p15 != NULL);
		p15->card = &card;
		assert(sc_pkcs15emu_edo2_init_ex(p15, &aid) == SC_SUCCESS);
		mock_pace_established = 1;
		p15->ops.parse_df = mock_parse_df_bind_failure;
		sk.class_mask = SC_PKCS15_SEARCH_CLASS_CERT;
		assert(sc_pkcs15_search_objects(p15, &sk, NULL, 0)
				== SC_ERROR_BUFFER_TOO_SMALL);
		assert(p15->df_list == NULL);
		assert(p15->obj_list == NULL);
		sc_pkcs15_card_free(p15);
		sc_release_context(ctx);
	}
	/* An eDO2 AODF parse error must be propagated. Generic PKCS#15 enumeration
	 * historically skipped failed DFs and could continue with partial state. */
	{
		struct sc_context *ctx = NULL;
		sc_context_param_t cp = { 0 };
		struct sc_card card = { 0 };
		struct sc_pkcs15_card *p15;
		struct sc_pkcs15_search_key sk = { 0 };
		struct sc_path aodf_path = { .type = SC_PATH_TYPE_FILE_ID, .len = 2 };

		cp.app_name = "edo2-aodf-failure-propagation-test";
		assert(sc_context_create(&ctx, &cp) == SC_SUCCESS);
		card.ctx = ctx;
		card.type = SC_CARD_TYPE_EDO2;
		p15 = sc_pkcs15_card_new();
		assert(p15 != NULL);
		p15->card = &card;
		assert(sc_pkcs15_add_df(p15, SC_PKCS15_AODF, &aodf_path) == SC_SUCCESS);
		p15->ops.parse_df = mock_parse_df_aodf_failure;
		sk.class_mask = SC_PKCS15_SEARCH_CLASS_AUTH;
		assert(sc_pkcs15_search_objects(p15, &sk, NULL, 0) == SC_ERROR_INVALID_DATA);
		sc_pkcs15_card_free(p15);
		sc_release_context(ctx);
	}
	return 0;
}
