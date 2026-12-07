/* Exercise the production eDO2 personal-signature PIN resolver offline. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>

#include "libopensc/card-edo2.h"
#include "libopensc/cards.h"
#include "libopensc/pkcs15-syn.h"

static unsigned char *certificate_der;
static size_t certificate_der_len;
static unsigned int verify_dispatches;

static int count_pin_cmd_dispatch(struct sc_card *card,
		struct sc_pin_cmd_data *data, int *tries_left)
{
	(void)card;
	(void)data;
	(void)tries_left;
	verify_dispatches++;
	return SC_SUCCESS;
}

int __wrap_sc_edo2_pace_is_established(struct sc_card *card)
{
	return card && card->type == SC_CARD_TYPE_EDO2;
}

int __wrap_sc_pkcs15_read_certificate(struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_cert_info *info, int flags,
		struct sc_pkcs15_cert **cert_out)
{
	struct sc_pkcs15_cert *cert;
	(void)p15card;
	(void)info;
	(void)flags;
	assert(cert_out != NULL && certificate_der && certificate_der_len > 0);
	cert = calloc(1, sizeof(*cert));
	assert(cert != NULL);
	cert->data.value = malloc(certificate_der_len);
	assert(cert->data.value != NULL);
	memcpy(cert->data.value, certificate_der, certificate_der_len);
	cert->data.len = certificate_der_len;
	*cert_out = cert;
	return SC_SUCCESS;
}

static void make_certificate(const char *policy_oid, int content_commitment)
{
	X509 *x509 = X509_new();
	X509_EXTENSION *extension;
	ASN1_BIT_STRING *usage = ASN1_BIT_STRING_new();
	CERTIFICATEPOLICIES *policies = sk_POLICYINFO_new_null();
	POLICYINFO *policy = POLICYINFO_new();
	EVP_PKEY_CTX *key_ctx = NULL;
	EVP_PKEY *key = NULL;
	X509_NAME *name;
	unsigned char *cursor;
	int length;

	assert(x509 != NULL && usage != NULL && policies != NULL && policy != NULL);
	key_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	assert(key_ctx != NULL && EVP_PKEY_keygen_init(key_ctx) > 0 &&
		EVP_PKEY_CTX_set_ec_paramgen_curve_nid(key_ctx, NID_secp384r1) > 0 &&
		EVP_PKEY_keygen(key_ctx, &key) > 0);
	EVP_PKEY_CTX_free(key_ctx);
	assert(X509_set_version(x509, 2) == 1);
	assert(ASN1_INTEGER_set(X509_get_serialNumber(x509), 1) == 1);
	assert(X509_gmtime_adj(X509_getm_notBefore(x509), 0) != NULL &&
		X509_gmtime_adj(X509_getm_notAfter(x509), 3600) != NULL);
	name = X509_get_subject_name(x509);
	assert(name != NULL && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
		(const unsigned char *)"fixture", -1, -1, 0) == 1);
	assert(X509_set_issuer_name(x509, name) == 1 &&
		X509_set_pubkey(x509, key) == 1);
	ASN1_BIT_STRING_set_bit(usage, 1, content_commitment);
	extension = X509V3_EXT_i2d(NID_key_usage, 1, usage);
	assert(extension != NULL && X509_add_ext(x509, extension, -1) == 1);
	X509_EXTENSION_free(extension);
	ASN1_BIT_STRING_free(usage);
	policy->policyid = OBJ_txt2obj(policy_oid, 1);
	assert(policy->policyid != NULL && sk_POLICYINFO_push(policies, policy) == 1);
	extension = X509V3_EXT_i2d(NID_certificate_policies, 0, policies);
	assert(extension != NULL && X509_add_ext(x509, extension, -1) == 1);
	X509_EXTENSION_free(extension);
	CERTIFICATEPOLICIES_free(policies);
	assert(X509_sign(x509, key, EVP_sha384()) > 0);
	length = i2d_X509(x509, NULL);
	assert(length > 0 && length <= 16384);
	certificate_der = malloc((size_t)length);
	assert(certificate_der != NULL);
	cursor = certificate_der;
	assert(i2d_X509(x509, &cursor) == length);
	certificate_der_len = (size_t)length;
	X509_free(x509);
	EVP_PKEY_free(key);
}

static void clear_certificate(void)
{
	if (certificate_der) {
		OPENSSL_cleanse(certificate_der, certificate_der_len);
		free(certificate_der);
	}
	certificate_der = NULL;
	certificate_der_len = 0;
}

static void set_personal_pin(struct sc_pkcs15_auth_info *auth)
{
	memset(auth, 0, sizeof(*auth));
	auth->auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	auth->auth_id.len = 1;
	auth->auth_id.value[0] = 0x52;
	auth->attrs.pin.reference = 0x82;
	auth->attrs.pin.flags = 0x0832;
	auth->attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	auth->attrs.pin.min_length = 6;
	auth->attrs.pin.max_length = 6;
	auth->attrs.pin.stored_length = 8;
	auth->attrs.pin.pad_char = 0x00;
}

int main(void)
{
	static const char personal_policy[] = "1.2.616.1.101.5.2.1.1.1.2";
	static const char identity_policy[] = "1.2.616.1.101.5.2.1.1.1.1";
	struct sc_context ctx = { 0 };
	struct sc_reader reader = { 0 };
	struct sc_card_operations card_ops = { .pin_cmd = count_pin_cmd_dispatch };
	struct sc_card card = { .ctx = &ctx, .type = SC_CARD_TYPE_EDO2,
		.reader = &reader,
		.ops = &card_ops };
	struct sc_pkcs15_card p15 = { .card = &card };
	struct sc_pkcs15_df aodf = { .type = SC_PKCS15_AODF };
	struct sc_pkcs15_df prkdf = { .type = SC_PKCS15_PRKDF };
	struct sc_pkcs15_df pukdf = { .type = SC_PKCS15_PUKDF };
	struct sc_pkcs15_df cdf = { .type = SC_PKCS15_CDF };
	struct sc_pkcs15_auth_info auth_info;
	struct sc_pkcs15_auth_info pin1_info = { 0 };
	struct sc_pkcs15_prkey_info prkey_info = { 0 };
	struct sc_pkcs15_pubkey_info pubkey_info = { 0 };
	struct sc_pkcs15_cert_info cert_info = { 0 };
	struct sc_pkcs15_object auth = { 0 }, key = { 0 }, pubkey = { 0 }, cert = { 0 };
	struct sc_pkcs15_object pin1_auth = { 0 };
	struct sc_pkcs15_object *resolved = NULL;
	static const unsigned char six_byte_credential[] = "xxxxxx";
	int rc;

	set_personal_pin(&auth_info);
	auth.type = SC_PKCS15_TYPE_AUTH_PIN;
	auth.data = &auth_info;
	auth.df = &aodf;
	key.type = SC_PKCS15_TYPE_PRKEY_EC;
	key.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	key.data = &prkey_info;
	key.df = &prkdf;
	key.auth_id = auth_info.auth_id;
	prkey_info.id.len = 1;
	prkey_info.id.value[0] = 0x61;
	prkey_info.native = 1;
	prkey_info.field_length = 384;
	prkey_info.usage = SC_PKCS15_PRKEY_USAGE_NONREPUDIATION;
	pubkey.type = SC_PKCS15_TYPE_PUBKEY_EC;
	pubkey.data = &pubkey_info;
	pubkey.df = &pukdf;
	pubkey_info.id = prkey_info.id;
	cert.type = SC_PKCS15_TYPE_CERT_X509;
	cert.data = &cert_info;
	cert.df = &cdf;
	cert_info.id = prkey_info.id;
	auth.next = &key;
	key.next = &pubkey;
	pubkey.next = &cert;
	p15.obj_list = &auth;

	make_certificate(personal_policy, 1);
	rc = sc_pkcs15_edo2_find_personal_signature_pin(&p15, &resolved);
	assert(rc == SC_SUCCESS && resolved == &auth);
	clear_certificate();

	/* NSS/Poppler may try one supplied credential against each login-required
	 * slot. A six-byte value sent to the four-byte PIN1 object must be rejected
	 * by the production PKCS#15 validator before the card PIN callback. */
	pin1_info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	pin1_info.attrs.pin.reference = 0x02;
	pin1_info.attrs.pin.min_length = 4;
	pin1_info.attrs.pin.max_length = 4;
	pin1_info.attrs.pin.stored_length = 4;
	pin1_auth.type = SC_PKCS15_TYPE_AUTH_PIN;
	pin1_auth.data = &pin1_info;
	verify_dispatches = 0;
	rc = sc_pkcs15_verify_pin(&p15, &pin1_auth, six_byte_credential,
		sizeof(six_byte_credential) - 1);
	assert(rc == SC_ERROR_INVALID_PIN_LENGTH);
	assert(verify_dispatches == 0);

	/* A certificate with the identity policy is not a personal-signature
	 * credential even if its key usage is otherwise plausible. */
	make_certificate(identity_policy, 1);
	resolved = NULL;
	rc = sc_pkcs15_edo2_find_personal_signature_pin(&p15, &resolved);
	assert(rc == SC_ERROR_OBJECT_NOT_FOUND && resolved == NULL);
	clear_certificate();

	/* Missing required padding metadata fails closed before the auth object can
	 * be selected by its graph. */
	set_personal_pin(&auth_info);
	auth_info.attrs.pin.stored_length = 7;
	make_certificate(personal_policy, 1);
	rc = sc_pkcs15_edo2_find_personal_signature_pin(&p15, &resolved);
	assert(rc == SC_ERROR_OBJECT_NOT_FOUND && resolved == NULL);
	clear_certificate();
	set_personal_pin(&auth_info);

	/* A duplicate AODF candidate makes role resolution ambiguous. */
	{
		struct sc_pkcs15_auth_info duplicate_info = auth_info;
		struct sc_pkcs15_object duplicate = auth;
		duplicate.data = &duplicate_info;
		duplicate.next = &key;
		auth.next = &duplicate;
		make_certificate(personal_policy, 1);
		resolved = NULL;
		rc = sc_pkcs15_edo2_find_personal_signature_pin(&p15, &resolved);
		assert(rc == SC_ERROR_INVALID_DATA && resolved == NULL);
		clear_certificate();
		auth.next = &key;
	}

	puts("production eDO2 PIN resolver and pre-transport PIN length guard: PASS");
	return 0;
}
