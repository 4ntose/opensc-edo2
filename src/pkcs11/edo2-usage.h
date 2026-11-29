/* SPDX-License-Identifier: LGPL-2.1-or-later */

#ifndef OPENSC_PKCS11_EDO2_USAGE_H
#define OPENSC_PKCS11_EDO2_USAGE_H

#include "sc-pkcs11.h"
#include "libopensc/cards.h"

/* Keep the existing descriptor and other-card policies. For an eDO2 EC
 * key built from a certificate, require both X.509 and mechanism evidence. */
static inline unsigned int
pkcs11_public_key_usage(const struct sc_pkcs11_card *card,
		const struct sc_pkcs15_pubkey_info *info,
		const struct sc_pkcs15_pubkey *key, struct sc_pkcs15_cert *cert,
		struct sc_context *ctx)
{
	static const struct sc_object_id key_usage_oid = {{ 2, 5, 29, 15, -1 }};
	unsigned int key_usage = 0;
	unsigned int i;
	size_t bits;

	if (card->card->type != SC_CARD_TYPE_EDO2 ||
			(key && key->algorithm != SC_ALGORITHM_EC))
		return info ? info->usage : SC_PKCS15_PRKEY_USAGE_ENCRYPT |
			SC_PKCS15_PRKEY_USAGE_VERIFY | SC_PKCS15_PRKEY_USAGE_VERIFYRECOVER;

	if (!key)
		return 0;
	bits = key->u.ec.params.field_length;
	if (!bits || !cert || sc_pkcs15_get_bitstring_extension(ctx, cert,
			&key_usage_oid, &key_usage, NULL) != SC_SUCCESS ||
			!(key_usage & (SC_X509_DIGITAL_SIGNATURE | SC_X509_NON_REPUDIATION)))
		return 0;
	if (info && !(info->usage & SC_PKCS15_PRKEY_USAGE_VERIFY))
		return 0;

	for (i = 0; i < card->nmechanisms; i++) {
		const struct sc_pkcs11_mechanism_type *mech = card->mechanisms[i];
		unsigned int j;

		if (!mech || !(mech->mech_info.flags & CKF_VERIFY) ||
				!mech->verif_init || !mech->verif_final ||
				bits < mech->mech_info.ulMinKeySize ||
				bits > mech->mech_info.ulMaxKeySize)
			continue;

		for (j = 0; j < MAX_KEY_TYPES && mech->key_types[j] >= 0; j++)
			if (mech->key_types[j] == CKK_EC)
				return SC_PKCS15_PRKEY_USAGE_VERIFY;
	}
	return 0;
}

#endif
