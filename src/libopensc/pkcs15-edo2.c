/* PKCS#15 bootstrap for Polish e-Dowod 2.1.
 * The SSCD application is protected by PACE, so expose only the CAN
 * authentication object before login. After successful PACE, defer to the
 * regular OpenSC PKCS#15 bind and ODF/CDF parsers.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <string.h>

#ifdef ENABLE_OPENSSL
#include <openssl/x509v3.h>
#include <openssl/crypto.h>
#endif

#include "internal.h"
#include "cards.h"
#include "card-edo2.h"
#include "pkcs15.h"
#include "sm.h"

static const u8 edo2_sscd_aid[] = {
	0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
	0x00, 0x00, 0x01, 0x63, 0x42, 0x00
};

/* The card's AODF encodes the SSCD AID as an ordinary 12-byte Path. Keep
 * ASN.1/PKCS#15 decoding generic; translate this confirmed eDO2 convention
 * only after the standard parser has created the authentication objects. */
int
sc_pkcs15_edo2_normalize_aodf_paths(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_df *df, unsigned int *adapted_count)
{
	struct sc_pkcs15_object *obj;
	struct sc_path selector;
	unsigned int count = 0;

	if (adapted_count)
		*adapted_count = 0;
	if (!p15card || !p15card->card || !df || !adapted_count)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (p15card->card->type != SC_CARD_TYPE_EDO2 || df->type != SC_PKCS15_AODF)
		return SC_SUCCESS;
	if (!p15card->app || p15card->app->aid.len != sizeof(edo2_sscd_aid) ||
			memcmp(p15card->app->aid.value, edo2_sscd_aid,
				sizeof(edo2_sscd_aid)) != 0)
		return SC_ERROR_INVALID_DATA;
	if (!sc_edo2_pace_is_established(p15card->card))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
#ifdef ENABLE_SM
	if (p15card->card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
			(p15card->card->sm_ctx.sm_flags &
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED)) !=
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED) ||
			(p15card->card->sm_ctx.sm_flags & SC_SM_FLAGS_FAILED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
#else
	return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
#endif

	/* Validate all AODF authentication objects before changing any path. This
	 * avoids partial normalization if the card profile ever changes. */
	for (obj = p15card->obj_list; obj; obj = obj->next) {
		const struct sc_pkcs15_auth_info *auth;

		if (obj->df != df ||
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_AUTH)
			continue;
		if (!obj->data)
			return SC_ERROR_INVALID_DATA;
		auth = obj->data;
		if (auth->path.type != SC_PATH_TYPE_PATH ||
				auth->path.aid.len != 0 || auth->path.len != sizeof(edo2_sscd_aid) ||
				auth->path.index != 0 || auth->path.count != -1 ||
				memcmp(auth->path.value, edo2_sscd_aid,
					sizeof(edo2_sscd_aid)) != 0)
			return SC_ERROR_INVALID_DATA;
		count++;
	}
	if (count == 0)
		return SC_SUCCESS;

	memset(&selector, 0, sizeof(selector));
	selector.type = SC_PATH_TYPE_PATH;
	selector.aid.len = sizeof(edo2_sscd_aid);
	memcpy(selector.aid.value, edo2_sscd_aid, sizeof(edo2_sscd_aid));
	selector.count = -1;
	for (obj = p15card->obj_list; obj; obj = obj->next) {
		struct sc_pkcs15_auth_info *auth;

		if (obj->df != df ||
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_AUTH)
			continue;
		auth = obj->data;
		auth->path = selector;
	}
	*adapted_count = count;
	sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
		"eDO2 AODF path adapter applied: auth_objects=%u", count);
	return SC_SUCCESS;
}

/* A candidate eDO2 PrKDF representation may encode the application-level key
 * Path as the SSCD AID in value, while the PKCS#15 decoder also attaches that
 * AID as the Path application context. Convert only after exact in-memory
 * equality checks, to the standard AID-only form used for an application-DF
 * private-key object. Keep key_reference untouched: it is used later in MSE. */
int
sc_pkcs15_edo2_normalize_prkdf_paths(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_df *df, unsigned int *adapted_count)
{
	struct sc_pkcs15_object *obj;
	struct sc_path selector;
	unsigned int count = 0;

	if (adapted_count)
		*adapted_count = 0;
	if (!p15card || !p15card->card || !df || !adapted_count)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (p15card->card->type != SC_CARD_TYPE_EDO2 || df->type != SC_PKCS15_PRKDF)
		return SC_SUCCESS;
	if (!p15card->app || p15card->app->aid.len != sizeof(edo2_sscd_aid) ||
			memcmp(p15card->app->aid.value, edo2_sscd_aid,
				sizeof(edo2_sscd_aid)) != 0)
		return SC_ERROR_INVALID_DATA;
	if (!sc_edo2_pace_is_established(p15card->card))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
#ifdef ENABLE_SM
	if (p15card->card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
			(p15card->card->sm_ctx.sm_flags &
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED)) !=
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED) ||
			(p15card->card->sm_ctx.sm_flags & SC_SM_FLAGS_FAILED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
#else
	return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
#endif

	/* Validate the complete matching set before mutating any key Path. Other
	 * PrKDF records can legitimately describe file-backed keys; leave those
	 * alone. */
	for (obj = p15card->obj_list; obj; obj = obj->next) {
		const struct sc_pkcs15_prkey_info *key;

		if (obj->df != df ||
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_PRKEY)
			continue;
		if (!obj->data)
			return SC_ERROR_INVALID_DATA;
		key = obj->data;
		if (key->path.type != SC_PATH_TYPE_PATH ||
				key->path.len != sizeof(edo2_sscd_aid) ||
				key->path.aid.len != sizeof(edo2_sscd_aid) ||
				key->path.index != 0 || key->path.count != -1)
			continue;
		if (memcmp(key->path.value, edo2_sscd_aid,
				sizeof(edo2_sscd_aid)) != 0 ||
				memcmp(key->path.aid.value, edo2_sscd_aid,
					sizeof(edo2_sscd_aid)) != 0)
			continue;
		count++;
	}
	if (count == 0)
		return SC_SUCCESS;

	memset(&selector, 0, sizeof(selector));
	selector.type = SC_PATH_TYPE_PATH;
	selector.aid.len = sizeof(edo2_sscd_aid);
	memcpy(selector.aid.value, edo2_sscd_aid, sizeof(edo2_sscd_aid));
	selector.count = -1;
	for (obj = p15card->obj_list; obj; obj = obj->next) {
		struct sc_pkcs15_prkey_info *key;

		if (obj->df != df ||
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_PRKEY)
			continue;
		key = obj->data;
		if (key->path.type == SC_PATH_TYPE_PATH &&
				key->path.len == sizeof(edo2_sscd_aid) &&
				key->path.aid.len == sizeof(edo2_sscd_aid) &&
				key->path.index == 0 && key->path.count == -1 &&
				memcmp(key->path.value, edo2_sscd_aid,
					sizeof(edo2_sscd_aid)) == 0 &&
				memcmp(key->path.aid.value, edo2_sscd_aid,
					sizeof(edo2_sscd_aid)) == 0) {
			struct sc_path normalized = selector;
			/* Preserve Path range fields and the key reference stored outside
			 * Path. For this application-DF SDO, an absent range is canonical. */
			normalized.index = key->path.index;
			normalized.count = key->path.count;
			key->path = normalized;
		}
	}
	*adapted_count = count;
	sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
		"eDO2 PrKDF path adapter applied: private_keys=%u", count);
	return SC_SUCCESS;
}

static unsigned int
edo2_count_objects(const struct sc_pkcs15_card *p15card)
{
	const struct sc_pkcs15_object *obj;
	unsigned int count = 0;

	for (obj = p15card ? p15card->obj_list : NULL; obj; obj = obj->next)
		count++;
	return count;
}

static unsigned int
edo2_count_dfs(const struct sc_pkcs15_card *p15card)
{
	const struct sc_pkcs15_df *df;
	unsigned int count = 0;

	for (df = p15card ? p15card->df_list : NULL; df; df = df->next)
		count++;
	return count;
}

int
sc_pkcs15_edo2_public_cert_after_pace(const struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_object *obj)
{
	return p15card && p15card->card
			&& p15card->card->type == SC_CARD_TYPE_EDO2
			&& sc_edo2_pace_is_established(p15card->card)
			&& obj
			&& (obj->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_CERT
			&& !(obj->flags & SC_PKCS15_CO_FLAG_PRIVATE);
}

int
sc_pkcs15_edo2_object_matches_login(const struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_id *login_auth_id, const struct sc_pkcs15_object *obj)
{
	if (!login_auth_id || !obj)
		return 0;
	return sc_pkcs15_compare_id(login_auth_id, &obj->auth_id)
			|| sc_pkcs15_edo2_public_cert_after_pace(p15card, obj);
}

#ifdef ENABLE_OPENSSL
static int
edo2_pin2_metadata_supported(const struct sc_pkcs15_auth_info *auth)
{
	const unsigned int required_flags = SC_PKCS15_PIN_FLAG_LOCAL |
		SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_NEEDS_PADDING |
		SC_PKCS15_PIN_FLAG_EXCHANGE_REF_DATA;

	return auth && auth->auth_type == SC_PKCS15_PIN_AUTH_TYPE_PIN &&
		auth->attrs.pin.reference > 0 && auth->attrs.pin.reference <= 0xff &&
		auth->attrs.pin.type == SC_PKCS15_PIN_TYPE_ASCII_NUMERIC &&
		auth->attrs.pin.min_length == 6 && auth->attrs.pin.max_length == 6 &&
		auth->attrs.pin.stored_length == 8 && auth->attrs.pin.pad_char == 0x00 &&
		(auth->attrs.pin.flags & required_flags) == required_flags &&
		!(auth->attrs.pin.flags & (SC_PKCS15_PIN_FLAG_SO_PIN |
			SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN));
}

static int
edo2_cert_is_identity_auth(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_object *cert_obj)
{
	struct sc_pkcs15_cert_info *cert_info;
	struct sc_pkcs15_cert *cert = NULL;
	const unsigned char *cursor;
	X509 *x509 = NULL;
	CERTIFICATEPOLICIES *policies = NULL;
	EXTENDED_KEY_USAGE *eku = NULL;
	ASN1_BIT_STRING *usage = NULL;
	int result = 0, has_policy = 0, has_client_auth = 0, i;

	if (!p15card || !cert_obj || !cert_obj->data)
		return 0;
	cert_info = cert_obj->data;
	if (sc_pkcs15_read_certificate(p15card, cert_info, 0, &cert) != SC_SUCCESS ||
		!cert || !cert->data.value || !cert->data.len || cert->data.len > 16384)
		goto out;
	cursor = cert->data.value;
	x509 = d2i_X509(NULL, &cursor, (long)cert->data.len);
	if (!x509 || cursor != cert->data.value + cert->data.len)
		goto out;
	policies = X509_get_ext_d2i(x509, NID_certificate_policies, NULL, NULL);
	eku = X509_get_ext_d2i(x509, NID_ext_key_usage, NULL, NULL);
	usage = X509_get_ext_d2i(x509, NID_key_usage, NULL, NULL);
	if (!policies || !eku || !usage)
		goto out;
	for (i = 0; i < sk_POLICYINFO_num(policies); i++) {
		POLICYINFO *policy = sk_POLICYINFO_value(policies, i);
		char oid[128];
		if (policy && policy->policyid &&
				OBJ_obj2txt(oid, sizeof(oid), policy->policyid, 1) > 0 &&
				strcmp(oid, "1.2.616.1.101.5.2.1.1.1.1") == 0)
			has_policy = 1;
	}
	for (i = 0; i < sk_ASN1_OBJECT_num(eku); i++) {
		if (OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, i)) == NID_client_auth)
			has_client_auth = 1;
	}
	result = has_policy && has_client_auth &&
		ASN1_BIT_STRING_get_bit(usage, 0);
out:
	if (cert && cert->data.value)
		OPENSSL_cleanse(cert->data.value, cert->data.len);
	X509_free(x509);
	CERTIFICATEPOLICIES_free(policies);
	EXTENDED_KEY_USAGE_free(eku);
	ASN1_BIT_STRING_free(usage);
	sc_pkcs15_free_certificate(cert);
	return result;
}

static int
edo2_cert_is_personal_signature(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_object *cert_obj)
{
	struct sc_pkcs15_cert_info *cert_info;
	struct sc_pkcs15_cert *cert = NULL;
	const unsigned char *cursor;
	X509 *x509 = NULL;
	CERTIFICATEPOLICIES *policies = NULL;
	ASN1_BIT_STRING *usage = NULL;
	int result = 0, has_policy = 0, i;

	if (!p15card || !cert_obj || !cert_obj->data)
		return 0;
	cert_info = cert_obj->data;
	if (sc_pkcs15_read_certificate(p15card, cert_info, 0, &cert) != SC_SUCCESS ||
		!cert || !cert->data.value || !cert->data.len || cert->data.len > 16384)
		goto out;
	cursor = cert->data.value;
	x509 = d2i_X509(NULL, &cursor, (long)cert->data.len);
	if (!x509 || cursor != cert->data.value + cert->data.len)
		goto out;
	policies = X509_get_ext_d2i(x509, NID_certificate_policies, NULL, NULL);
	usage = X509_get_ext_d2i(x509, NID_key_usage, NULL, NULL);
	if (!policies || !usage)
		goto out;
	for (i = 0; i < sk_POLICYINFO_num(policies); i++) {
		POLICYINFO *policy = sk_POLICYINFO_value(policies, i);
		char oid[128];
		if (policy && policy->policyid &&
				OBJ_obj2txt(oid, sizeof(oid), policy->policyid, 1) > 0 &&
				strcmp(oid, "1.2.616.1.101.5.2.1.1.1.2") == 0)
			has_policy = 1;
	}
	/* The personal-signature profile is identified by policy .2 and the
	 * contentCommitment Key Usage bit. It does not require an EKU extension. */
	result = has_policy && ASN1_BIT_STRING_get_bit(usage, 1);
out:
	if (cert && cert->data.value)
		OPENSSL_cleanse(cert->data.value, cert->data.len);
	X509_free(x509);
	CERTIFICATEPOLICIES_free(policies);
	ASN1_BIT_STRING_free(usage);
	sc_pkcs15_free_certificate(cert);
	return result;
}
#endif

int
sc_pkcs15_edo2_find_identity_auth(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_object **pin_obj)
{
#ifdef ENABLE_OPENSSL
	struct sc_pkcs15_object *auth_obj, *candidate = NULL;
	unsigned int matches = 0;

	if (pin_obj)
		*pin_obj = NULL;
	if (!p15card || !p15card->card || !pin_obj ||
		p15card->card->type != SC_CARD_TYPE_EDO2 ||
		!sc_edo2_pace_is_established(p15card->card))
		return SC_ERROR_INVALID_ARGUMENTS;
	for (auth_obj = p15card->obj_list; auth_obj; auth_obj = auth_obj->next) {
		struct sc_pkcs15_auth_info *auth;
		struct sc_pkcs15_object *key_obj;
		unsigned int private_links = 0, identity_keys = 0;

		if (!auth_obj->df || auth_obj->df->type != SC_PKCS15_AODF ||
				!auth_obj->data ||
				(auth_obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_AUTH)
			continue;
		auth = auth_obj->data;
		if (auth->auth_type != SC_PKCS15_PIN_AUTH_TYPE_PIN || !auth->auth_id.len)
			continue;
		for (key_obj = p15card->obj_list; key_obj; key_obj = key_obj->next) {
			struct sc_pkcs15_prkey_info *key_info;
			struct sc_pkcs15_object *other;
			unsigned int public_links = 0, certificate_links = 0;
			int identity_certificate = 0;

			if (!key_obj->df || key_obj->df->type != SC_PKCS15_PRKDF ||
					!key_obj->data ||
					(key_obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_PRKEY ||
					!sc_pkcs15_compare_id(&key_obj->auth_id, &auth->auth_id))
				continue;
			private_links++;
			key_info = key_obj->data;
			for (other = p15card->obj_list; other; other = other->next) {
				if (!other->data)
					continue;
				if (other->df && other->df->type == SC_PKCS15_PUKDF &&
						(other->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_PUBKEY &&
						sc_pkcs15_compare_id(&((struct sc_pkcs15_pubkey_info *)other->data)->id,
							&key_info->id))
					public_links++;
				if (other->df && other->df->type == SC_PKCS15_CDF &&
						(other->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_CERT &&
						sc_pkcs15_compare_id(&((struct sc_pkcs15_cert_info *)other->data)->id,
							&key_info->id)) {
					certificate_links++;
					if (edo2_cert_is_identity_auth(p15card, other))
						identity_certificate++;
				}
			}
			if (public_links == 1 && certificate_links == 1 && identity_certificate == 1)
				identity_keys++;
		}
		if (private_links == 1 && identity_keys == 1) {
			candidate = auth_obj;
			matches++;
		}
	}
	if (matches != 1)
		return matches ? SC_ERROR_INVALID_DATA : SC_ERROR_OBJECT_NOT_FOUND;
	*pin_obj = candidate;
	return SC_SUCCESS;
#else
	(void)p15card;
	if (pin_obj)
		*pin_obj = NULL;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

int
sc_pkcs15_edo2_is_identity_auth_key(struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_object *key_obj)
{
	struct sc_pkcs15_object *auth_obj = NULL;
	const struct sc_pkcs15_auth_info *auth;
	const struct sc_pkcs15_prkey_info *key_info;
	int r;

	if (!p15card || !key_obj || !key_obj->data ||
			(key_obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_PRKEY ||
			!key_obj->df || key_obj->df->type != SC_PKCS15_PRKDF)
		return 0;
	r = sc_pkcs15_edo2_find_identity_auth(p15card, &auth_obj);
	if (r != SC_SUCCESS || !auth_obj || !auth_obj->data)
		return 0;
	auth = auth_obj->data;
	key_info = key_obj->data;
	return sc_pkcs15_compare_id(&key_obj->auth_id, &auth->auth_id) &&
		key_info->native && key_info->field_length == 384 &&
		(key_info->usage & (SC_PKCS15_PRKEY_USAGE_SIGN |
			SC_PKCS15_PRKEY_USAGE_SIGNRECOVER |
			SC_PKCS15_PRKEY_USAGE_NONREPUDIATION));
}

int
sc_pkcs15_edo2_find_personal_signature_objects(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_object **pin_obj,
		struct sc_pkcs15_object **private_key_obj)
{
#ifdef ENABLE_OPENSSL
	struct sc_pkcs15_object *auth_obj, *candidate = NULL, *candidate_key = NULL;
	unsigned int matches = 0;

	if (pin_obj)
		*pin_obj = NULL;
	if (private_key_obj)
		*private_key_obj = NULL;
	if (!p15card || !p15card->card || !pin_obj || !private_key_obj ||
		p15card->card->type != SC_CARD_TYPE_EDO2 ||
		!sc_edo2_pace_is_established(p15card->card))
		return SC_ERROR_INVALID_ARGUMENTS;
	for (auth_obj = p15card->obj_list; auth_obj; auth_obj = auth_obj->next) {
		struct sc_pkcs15_auth_info *auth;
		struct sc_pkcs15_object *key_obj;
		struct sc_pkcs15_object *signature_key = NULL;
		unsigned int private_links = 0, signature_keys = 0;

		if (!auth_obj->df || auth_obj->df->type != SC_PKCS15_AODF ||
				!auth_obj->data ||
				(auth_obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_AUTH)
			continue;
		auth = auth_obj->data;
		if (!edo2_pin2_metadata_supported(auth) || !auth->auth_id.len)
			continue;
		for (key_obj = p15card->obj_list; key_obj; key_obj = key_obj->next) {
			struct sc_pkcs15_prkey_info *key_info;
			struct sc_pkcs15_object *other;
			unsigned int public_links = 0, certificate_links = 0;
			int signature_certificate = 0;

			if (!key_obj->df || key_obj->df->type != SC_PKCS15_PRKDF ||
					!key_obj->data ||
					(key_obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_PRKEY ||
					!sc_pkcs15_compare_id(&key_obj->auth_id, &auth->auth_id))
				continue;
			private_links++;
			key_info = key_obj->data;
			for (other = p15card->obj_list; other; other = other->next) {
				if (!other->data)
					continue;
				if (other->df && other->df->type == SC_PKCS15_PUKDF &&
						(other->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_PUBKEY &&
						sc_pkcs15_compare_id(&((struct sc_pkcs15_pubkey_info *)other->data)->id,
							&key_info->id))
					public_links++;
				if (other->df && other->df->type == SC_PKCS15_CDF &&
						(other->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_CERT &&
						sc_pkcs15_compare_id(&((struct sc_pkcs15_cert_info *)other->data)->id,
							&key_info->id)) {
					certificate_links++;
					if (edo2_cert_is_personal_signature(p15card, other))
						signature_certificate++;
				}
			}
			if (public_links == 1 && certificate_links == 1 &&
					signature_certificate == 1 && key_info->native &&
					key_info->field_length == 384 &&
					(key_info->usage & (SC_PKCS15_PRKEY_USAGE_SIGN |
						SC_PKCS15_PRKEY_USAGE_SIGNRECOVER |
						SC_PKCS15_PRKEY_USAGE_NONREPUDIATION))) {
				signature_keys++;
				signature_key = key_obj;
			}
		}
		if (private_links == 1 && signature_keys == 1) {
			candidate = auth_obj;
			candidate_key = signature_key;
			matches++;
		}
	}
	if (matches != 1)
		return matches ? SC_ERROR_INVALID_DATA : SC_ERROR_OBJECT_NOT_FOUND;
	*pin_obj = candidate;
	*private_key_obj = candidate_key;
	return SC_SUCCESS;
#else
	(void)p15card;
	if (pin_obj)
		*pin_obj = NULL;
	if (private_key_obj)
		*private_key_obj = NULL;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

int
sc_pkcs15_edo2_find_personal_signature_pin(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_object **pin_obj)
{
	struct sc_pkcs15_object *private_key = NULL;
	return sc_pkcs15_edo2_find_personal_signature_objects(p15card, pin_obj,
			&private_key);
}

static void
edo2_log_aodf(const struct sc_pkcs15_card *p15card, const struct sc_pkcs15_df *df)
{
	const struct sc_pkcs15_object *obj;
	unsigned int ordinal = 0;

	for (obj = p15card->obj_list; obj; obj = obj->next) {
		const struct sc_pkcs15_auth_info *auth;
		const struct sc_pkcs15_pin_attributes *pin;
		const struct sc_pkcs15_object *key;
		unsigned int private_key_links = 0;
		const char *hint = "unresolved";

		if (obj->df != df || !obj->data ||
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) != SC_PKCS15_TYPE_AUTH)
			continue;
		auth = obj->data;
		ordinal++;
		if (auth->auth_id.len) {
			for (key = p15card->obj_list; key; key = key->next) {
				if ((key->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_PRKEY &&
						sc_pkcs15_compare_id(&key->auth_id, &auth->auth_id))
					private_key_links++;
			}
		}
		if (auth->auth_type != SC_PKCS15_PIN_AUTH_TYPE_PIN) {
			sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
				"eDO2 AODF entry: ordinal=%u auth_type=%u private_key_links=%u role_hint=unresolved",
				ordinal, auth->auth_type, private_key_links);
			continue;
		}

		pin = &auth->attrs.pin;
		if (pin->flags & SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN)
			hint = "unblock";
		else if (pin->flags & SC_PKCS15_PIN_FLAG_SO_PIN)
			hint = "security-officer";
		else if (pin->min_length == 4 && pin->max_length == 4)
			hint = "pin1-candidate";
		else if (pin->min_length == 6 && pin->max_length == 6)
			hint = "pin2-candidate";

		sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
			"eDO2 AODF entry: ordinal=%u auth_type=%u pin_type=%u pin_flags=0x%x min=%zu max=%zu stored=%zu private_key_links=%u role_hint=%s",
			ordinal, auth->auth_type, pin->type, pin->flags,
			pin->min_length, pin->max_length, pin->stored_length, private_key_links, hint);
	}
}

static void
edo2_discard_aodf_objects(struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_df *df)
{
	struct sc_pkcs15_object *obj, *next;

	for (obj = p15card->obj_list; obj; obj = next) {
		next = obj->next;
		if (obj->df == df &&
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_AUTH) {
			sc_pkcs15_remove_object(p15card, obj);
			sc_pkcs15_free_object(obj);
		}
	}
}

static void
edo2_discard_prkdf_objects(struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_df *df)
{
	struct sc_pkcs15_object *obj, *next;

	for (obj = p15card->obj_list; obj; obj = next) {
		next = obj->next;
		if (obj->df == df &&
				(obj->type & SC_PKCS15_TYPE_CLASS_MASK) == SC_PKCS15_TYPE_PRKEY) {
			sc_pkcs15_remove_object(p15card, obj);
			sc_pkcs15_free_object(obj);
		}
	}
}

static int
edo2_parse_df(struct sc_pkcs15_card *p15card, struct sc_pkcs15_df *df)
{
	int r;

	if (!p15card || !df)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (df->enumerated)
		return SC_SUCCESS;

	/* The zero-length CDF is a bootstrap marker, not a file on the card.
	 * It is queried by PKCS#11 before login; do no I/O until PACE is known
	 * to be established. The ordinary bind then supplies the real DF list. */
	if (df->type == SC_PKCS15_CDF && df->path.len == 0
			&& df->path.aid.len == sizeof(edo2_sscd_aid)) {
		struct sc_aid aid;
		unsigned int dfs_before, objects_before;

		if (!sc_edo2_pace_is_established(p15card->card)) {
			sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
				"eDO2 PKCS15 bootstrap deferred: PACE not established; df_type=%u",
				df->type);
			return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
		}
		if (memcmp(df->path.aid.value, edo2_sscd_aid,
				sizeof(edo2_sscd_aid)) != 0)
			return SC_ERROR_INVALID_ARGUMENTS;

		aid = df->path.aid;
		dfs_before = edo2_count_dfs(p15card);
		objects_before = edo2_count_objects(p15card);
		sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
			"eDO2 PKCS15 bind begin: dfs=%u objects=%u", dfs_before, objects_before);
		r = sc_pkcs15_bind_internal(p15card, &aid);
		sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
			"eDO2 PKCS15 bind end: rc=%d dfs=%u objects=%u",
			r, edo2_count_dfs(p15card), edo2_count_objects(p15card));
		if (r == SC_SUCCESS)
			df->enumerated = 1;
		return r;
	}
	{
		unsigned int objects_before = edo2_count_objects(p15card);
		int fid = -1;

		if (df->path.len >= 2)
			fid = ((int)df->path.value[df->path.len - 2] << 8)
					| df->path.value[df->path.len - 1];
		sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
			"eDO2 PKCS15 DF parse begin: type=%u fid=%04X index=%u length=%d",
			df->type, fid < 0 ? 0 : fid, df->path.index, df->path.count);
		r = sc_pkcs15_parse_df(p15card, df);
		sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
			"eDO2 PKCS15 DF parse end: type=%u fid=%04X rc=%d objects=%u",
			df->type, fid < 0 ? 0 : fid, r,
			edo2_count_objects(p15card) - objects_before);
		if (r != SC_SUCCESS && df->type == SC_PKCS15_AODF) {
			edo2_discard_aodf_objects(p15card, df);
			return r;
		}
		if (r == SC_SUCCESS && df->type == SC_PKCS15_PRKDF) {
			unsigned int adapted = 0;
			int adapter_rc = sc_pkcs15_edo2_normalize_prkdf_paths(
					p15card, df, &adapted);
			if (adapter_rc != SC_SUCCESS) {
				edo2_discard_prkdf_objects(p15card, df);
				return adapter_rc;
			}
			sc_debug(p15card->card->ctx, SC_LOG_DEBUG_VERBOSE_TOOL,
				"eDO2 PrKDF path adapter result=0 normalized=%u", adapted);
		}
		if (r == SC_SUCCESS && df->type == SC_PKCS15_AODF) {
			unsigned int adapted = 0;
			int adapter_rc = sc_pkcs15_edo2_normalize_aodf_paths(
					p15card, df, &adapted);
			if (adapter_rc != SC_SUCCESS) {
				edo2_discard_aodf_objects(p15card, df);
				return adapter_rc;
			}
			edo2_log_aodf(p15card, df);
		}
		return r;
	}
}

int
sc_pkcs15emu_edo2_init_ex(struct sc_pkcs15_card *p15card, struct sc_aid *aid)
{
	struct sc_pkcs15_auth_info pin_info;
	struct sc_pkcs15_object pin_obj;
	struct sc_path bootstrap_path;
	struct sc_file *file_app;
	struct sc_pkcs15_df *df;
	int r;

	if (!p15card || !p15card->card || p15card->card->type != SC_CARD_TYPE_EDO2
			|| !aid || aid->len != sizeof(edo2_sscd_aid)
			|| memcmp(aid->value, edo2_sscd_aid, sizeof(edo2_sscd_aid)) != 0)
		return SC_ERROR_WRONG_CARD;

	/* Retain the confirmed SSCD AID as the temporary application path. The
	 * ordinary bind after PACE replaces this with the parsed EF.DIR record. */
	file_app = sc_file_new();
	if (!file_app)
		return SC_ERROR_OUT_OF_MEMORY;
	file_app->path.type = SC_PATH_TYPE_DF_NAME;
	file_app->path.len = aid->len;
	memcpy(file_app->path.value, aid->value, aid->len);
	p15card->file_app = file_app;
	p15card->flags |= SC_PKCS15_CARD_FLAG_EMULATED;
	p15card->opts.use_pin_cache = 0;
	p15card->tokeninfo->label = strdup("e-Dowod SSCD");
	p15card->tokeninfo->manufacturer_id = strdup("Polish eID");
	if (!p15card->tokeninfo->label || !p15card->tokeninfo->manufacturer_id)
		return SC_ERROR_OUT_OF_MEMORY;

	memset(&pin_info, 0, sizeof(pin_info));
	memset(&pin_obj, 0, sizeof(pin_obj));
	memset(&bootstrap_path, 0, sizeof(bootstrap_path));
	pin_info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	pin_info.auth_method = SC_AC_CHV;
	pin_info.attrs.pin.reference = 0x02; /* PACE CAN reference */
	pin_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	pin_info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
	pin_info.attrs.pin.min_length = 6;
	pin_info.attrs.pin.stored_length = 6;
	pin_info.attrs.pin.max_length = 6;
	pin_info.attrs.pin.pad_char = 0xFF;
	pin_info.tries_left = -1;
	strlcpy(pin_obj.label, "CAN", sizeof(pin_obj.label));
	pin_obj.flags = SC_PKCS15_PIN_FLAG_INITIALIZED;
	/* The CAN is synthetic. Give it an already enumerated AODF with
	 * no file path so the emulation helper does not synthesize 11001101. */
	r = sc_pkcs15_add_df(p15card, SC_PKCS15_AODF, &bootstrap_path);
	if (r != SC_SUCCESS)
		return r;

	for (df = p15card->df_list; df->next; df = df->next)
		;
	df->enumerated = 1;

	r = sc_pkcs15emu_add_pin_obj(p15card, &pin_obj, &pin_info);
	if (r != SC_SUCCESS)
		return r;

	bootstrap_path.aid = *aid;
	r = sc_pkcs15_add_df(p15card, SC_PKCS15_CDF, &bootstrap_path);
	if (r != SC_SUCCESS)
		return r;
	p15card->ops.parse_df = edo2_parse_df;
	return SC_SUCCESS;
}
