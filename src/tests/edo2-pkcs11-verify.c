/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Offline PKCS#11 API test for eDO2 ECDSA verification/signing policy. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include "pkcs11/sc-pkcs11.h"
#include "pkcs11/edo2-session.h"
#include "libopensc/opensc.h"
#include "libopensc/cards.h"
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>

struct verify_fixture_object {
	struct sc_pkcs11_object base;
	const unsigned char *spki;
	CK_ULONG spki_len;
	CK_BBOOL verify;
};

static int slot_seeker(const void *element, const void *key)
{
	const struct sc_pkcs11_slot *slot = element;
	return slot->id == *(const CK_SLOT_ID *)key;
}

static int session_seeker(const void *element, const void *key)
{
	const struct sc_pkcs11_session *session = element;
	return session->handle == *(const CK_SESSION_HANDLE *)key;
}

static int object_seeker(const void *element, const void *key)
{
	const struct sc_pkcs11_object *object = element;
	return object->handle == *(const CK_OBJECT_HANDLE *)key;
}

static CK_RV fixture_get_attribute(struct sc_pkcs11_session *session, void *ptr,
		CK_ATTRIBUTE_PTR attr)
{
	struct verify_fixture_object *obj = ptr;
	const void *value;
	CK_KEY_TYPE key_type = CKK_EC;
	size_t len;

	(void)session;
	switch (attr->type) {
	case CKA_KEY_TYPE:
		value = &key_type;
		len = sizeof(key_type);
		break;
	case CKA_VERIFY:
		value = &obj->verify;
		len = sizeof(obj->verify);
		break;
	case CKA_SPKI:
	case CKA_VALUE:
		value = obj->spki;
		len = obj->spki_len;
		break;
	default:
		return CKR_ATTRIBUTE_TYPE_INVALID;
	}
	if (!attr->pValue) {
		attr->ulValueLen = len;
		return CKR_OK;
	}
	if (attr->ulValueLen < len) {
		attr->ulValueLen = len;
		return CKR_BUFFER_TOO_SMALL;
	}
	memcpy(attr->pValue, value, len);
	attr->ulValueLen = len;
	return CKR_OK;
}

static struct sc_pkcs11_object_ops fixture_ops = {
	.get_attribute = fixture_get_attribute
};

int main(void)
{
	sc_context_param_t param = { 0 };
	struct sc_card card = { .type = SC_CARD_TYPE_EDO2 };
	struct sc_pkcs11_card p11 = { .card = &card };
	struct sc_pkcs11_slot slot = { .id = 7, .p11card = &p11 };
	struct verify_fixture_object key = { .base = { .handle = 17, .ops = &fixture_ops }, .verify = CK_TRUE };
	CK_MECHANISM_INFO info;
	CK_MECHANISM_TYPE *mechs = NULL;
	CK_MECHANISM_TYPE ecdsa_mechanisms[] = {
		CKM_ECDSA, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384
	};
	CK_MECHANISM mechanism = { CKM_ECDSA_SHA384, NULL, 0 };
	CK_ULONG mech_count = 0;
	CK_SESSION_HANDLE session;
	CK_ULONG i;
	EVP_PKEY_CTX *keygen = NULL;
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *sign_ctx = NULL;
	unsigned char *spki = NULL, *spki_cursor, *der_sig = NULL, *raw_sig = NULL;
	const unsigned char *der_cursor;
	ECDSA_SIG *ecdsa_sig = NULL;
	const BIGNUM *sig_r, *sig_s;
	size_t spki_len, der_sig_len = 0;
	const unsigned char message[] = "eDO2 PKCS11 verify-only test";

	param.app_name = "edo2-pkcs11-ecdsa-test";
	assert(sc_context_create(&context, &param) == SC_SUCCESS);
	assert(list_init(&sessions) == 0);
	assert(list_attributes_seeker(&sessions, session_seeker) == 0);
	assert(list_init(&virtual_slots) == 0);
	assert(list_attributes_seeker(&virtual_slots, slot_seeker) == 0);
	assert(list_init(&slot.objects) == 0);
	assert(list_attributes_seeker(&slot.objects, object_seeker) == 0);
	slot.slot_info.flags = CKF_TOKEN_PRESENT;
	slot.login_user = -1;
	slot.edo2_role = PKCS11_EDO2_ROLE_PIN1;
	slot.profile = (void *)&key;
	assert(list_append(&virtual_slots, &slot) > 0);
	assert(list_append(&slot.objects, &key.base) > 0);

	assert(sc_pkcs11_register_generic_mechanisms(&p11) == CKR_OK);
	assert(sc_pkcs11_register_edo2_ecdsa_mechanisms(&p11) == CKR_OK);
	assert(C_GetMechanismList(slot.id, NULL, &mech_count) == CKR_OK);
	mechs = calloc(mech_count, sizeof(*mechs));
	assert(mechs);
	assert(C_GetMechanismList(slot.id, mechs, &mech_count) == CKR_OK);
	for (i = 0; i < sizeof(ecdsa_mechanisms) / sizeof(ecdsa_mechanisms[0]); i++) {
		CK_ULONG j;
		int found = 0;
		for (j = 0; j < mech_count; j++)
			found |= mechs[j] == ecdsa_mechanisms[i];
		assert(found);
		assert(C_GetMechanismInfo(slot.id, ecdsa_mechanisms[i], &info) == CKR_OK);
		assert((info.flags & CKF_VERIFY) != 0);
		assert((info.flags & CKF_SIGN) != 0);
		/* The raw mechanism is hardware-backed. Hash/sign composites include
		 * software hashing, so OpenSC omits CKF_HW for those variants. */
		assert(!!(info.flags & CKF_HW) == (i == 0));
		assert(info.ulMinKeySize == 384 && info.ulMaxKeySize == 384);
	}
	assert(C_GetMechanismInfo(slot.id, CKM_ECDSA_SHA384, &info) == CKR_OK);
	assert(C_GetMechanismInfo(slot.id, CKM_ECDSA_SHA1, &info) == CKR_MECHANISM_INVALID);
	assert(C_GetMechanismInfo(slot.id, CKM_ECDSA_SHA224, &info) == CKR_MECHANISM_INVALID);
	assert(C_GetMechanismInfo(slot.id, CKM_ECDSA_SHA512, &info) == CKR_MECHANISM_INVALID);
	assert(C_GetMechanismInfo(slot.id, CKM_ECDSA_SHA3_384, &info) == CKR_MECHANISM_INVALID);
	assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &session) == CKR_OK);

	keygen = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	assert(keygen);
	assert(EVP_PKEY_keygen_init(keygen) == 1);
	assert(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(keygen, NID_secp384r1) == 1);
	assert(EVP_PKEY_keygen(keygen, &pkey) == 1);
	EVP_PKEY_CTX_free(keygen);
	spki_len = (size_t)i2d_PUBKEY(pkey, NULL);
	assert(spki_len > 0);
	spki = malloc(spki_len);
	assert(spki);
	spki_cursor = spki;
	assert(i2d_PUBKEY(pkey, &spki_cursor) == (int)spki_len);
	key.spki = spki;
	key.spki_len = (CK_ULONG)spki_len;

	sign_ctx = EVP_MD_CTX_new();
	assert(sign_ctx);
	assert(EVP_DigestSignInit(sign_ctx, NULL, EVP_sha384(), NULL, pkey) == 1);
	assert(EVP_DigestSignUpdate(sign_ctx, message, sizeof(message) - 1) == 1);
	assert(EVP_DigestSignFinal(sign_ctx, NULL, &der_sig_len) == 1);
	der_sig = malloc(der_sig_len);
	assert(der_sig);
	assert(EVP_DigestSignFinal(sign_ctx, der_sig, &der_sig_len) == 1);
	EVP_MD_CTX_free(sign_ctx);
	raw_sig = calloc(1, 96);
	assert(raw_sig);
	der_cursor = der_sig;
	ecdsa_sig = d2i_ECDSA_SIG(NULL, &der_cursor, (long)der_sig_len);
	assert(ecdsa_sig && der_cursor == der_sig + der_sig_len);
	ECDSA_SIG_get0(ecdsa_sig, &sig_r, &sig_s);
	assert(BN_bn2binpad(sig_r, raw_sig, 48) == 48);
	assert(BN_bn2binpad(sig_s, raw_sig + 48, 48) == 48);
	ECDSA_SIG_free(ecdsa_sig);

	/* Exercise the public PKCS#11 entry points against only synthetic data. */
	assert(C_VerifyInit(session, &mechanism, key.base.handle) == CKR_OK);
	assert(C_Verify(session, (CK_BYTE_PTR)message, sizeof(message) - 1,
			raw_sig, 96) == CKR_OK);
	assert(C_VerifyInit(session, &mechanism, key.base.handle) == CKR_OK);
	raw_sig[95] ^= 1;
	assert(C_Verify(session, (CK_BYTE_PTR)message, sizeof(message) - 1,
			raw_sig, 96) == CKR_SIGNATURE_INVALID);
	assert(C_VerifyInit(session, &mechanism, key.base.handle) == CKR_OK);
	assert(C_Verify(session, (CK_BYTE_PTR)message, sizeof(message) - 1,
			raw_sig, 95) == CKR_SIGNATURE_LEN_RANGE);
	mechanism.mechanism = CKM_ECDSA_SHA3_384;
	assert(C_VerifyInit(session, &mechanism, key.base.handle) == CKR_MECHANISM_INVALID);
	mechanism.mechanism = CKM_ECDSA_SHA384;
	key.verify = CK_FALSE;
	assert(C_VerifyInit(session, &mechanism, key.base.handle) == CKR_KEY_FUNCTION_NOT_PERMITTED);
	key.verify = CK_TRUE;
	assert(C_SignInit(session, &mechanism, key.base.handle) == CKR_USER_NOT_LOGGED_IN);

	assert(C_CloseSession(session) == CKR_OK);
	for (i = 0; i < p11.nmechanisms; i++)
		sc_pkcs11_free_mechanism(&p11.mechanisms[i]);
	free(p11.mechanisms);
	free(mechs);
	free(spki);
	free(der_sig);
	free(raw_sig);
	EVP_PKEY_free(pkey);
	list_destroy(&slot.objects);
	list_destroy(&sessions);
	list_destroy(&virtual_slots);
	sc_release_context(context);
	context = NULL;
	return 0;
}
