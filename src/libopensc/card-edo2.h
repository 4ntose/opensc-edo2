/* Internal validation helpers shared by the e-Dowod 2.1 driver and tests. */
#ifndef OPENSC_CARD_EDO2_H
#define OPENSC_CARD_EDO2_H

#include <stdint.h>
#include <stddef.h>
#include "libopensc/opensc.h"

/* True only while the eDO2 PACE channel is known to be established. */
int sc_edo2_pace_is_established(struct sc_card *card);
/* Zero for invalid PACE; changes on each newly established channel. */
uint64_t sc_edo2_pace_generation(struct sc_card *card);
/* True only if the requested AID was selected successfully on this reader
 * and in the current software-PACE generation. */
int sc_edo2_selected_aid_is_current(struct sc_card *card,
		const unsigned char *aid, size_t aid_len);
/* SELECT an AID-only application SDO path unless it is already confirmed. */
int sc_edo2_select_sdo_application_if_needed(struct sc_card *card,
		const sc_path_t *path);
/* Register the uniquely resolved identity-authentication PIN reference. */
int sc_edo2_set_pin1_reference(struct sc_card *card, unsigned int reference);
/* Register the uniquely resolved personal-signature PIN reference. */
int sc_edo2_set_pin2_reference(struct sc_card *card, unsigned int reference);
/* Register the PrKDF key reference associated with the uniquely resolved PIN1 role. */
int sc_edo2_set_identity_key_reference(struct sc_card *card, unsigned int reference);
/* Register the PrKDF key reference associated with the uniquely resolved PIN2 role. */
int sc_edo2_set_personal_key_reference(struct sc_card *card, unsigned int reference);
enum sc_edo2_sign_role {
	SC_EDO2_SIGN_ROLE_NONE = 0,
	SC_EDO2_SIGN_ROLE_PIN1 = 1,
	SC_EDO2_SIGN_ROLE_PIN2 = 2
};
/* Resolve authorization only when the PrKDF key reference is uniquely bound
 * to the corresponding PIN role. PIN1 and PIN2 can never authorize each
 * other's signing key. */
static inline int sc_edo2_sign_role_for_key(unsigned int key_reference,
		unsigned int identity_key_reference,
		unsigned int personal_key_reference,
		int pin1_authenticated, int pin2_authenticated)
{
	if (identity_key_reference && personal_key_reference &&
		identity_key_reference == personal_key_reference &&
		key_reference == identity_key_reference)
		return SC_EDO2_SIGN_ROLE_NONE;
	if (personal_key_reference && key_reference == personal_key_reference)
		return pin2_authenticated ? SC_EDO2_SIGN_ROLE_PIN2 :
			SC_EDO2_SIGN_ROLE_NONE;
	if (identity_key_reference && key_reference == identity_key_reference)
		return pin1_authenticated ? SC_EDO2_SIGN_ROLE_PIN1 :
			SC_EDO2_SIGN_ROLE_NONE;
	return SC_EDO2_SIGN_ROLE_NONE;
}
/* True only after PIN1 VERIFY succeeded in the current PACE generation. */
int sc_edo2_pin1_is_authenticated(struct sc_card *card);
/* Clear the host-side PIN1 authentication state without ending PACE/SM. */
void sc_edo2_clear_pin1_authentication(struct sc_card *card);
/* True only after PIN2 VERIFY succeeded in the current PACE generation. */
int sc_edo2_pin2_is_authenticated(struct sc_card *card);
/* Clear host-side PIN2 authentication without ending PACE/SM. */
void sc_edo2_clear_pin2_authentication(struct sc_card *card);
/* End host authorization without issuing a command to the card. */
void sc_edo2_end_pace(struct sc_card *card);
/* Optionally establish PACE from card_driver edo2.can. configured is set when
 * the option exists, including invalid values. Secret contents are never
 * returned to the caller or logged. */
int sc_edo2_auto_pace_from_config(struct sc_card *card, int *configured);
/* Automatic-PACE variant for PKCS#11 discovery. It selects the supplied,
 * metadata-derived eMRTD application and holds the card transaction across
 * SELECT eMRTD, CardAccess retrieval and PACE. */
int sc_edo2_auto_pace_from_config_after_app(struct sc_card *card,
		const struct sc_app_info *app_info, int *configured);

static inline void sc_edo2_clear_pace_state(int *established, int *unknown,
		int *reader_managed, unsigned int *sm_flags)
{
	if (established)
		*established = 0;
	if (unknown)
		*unknown = 0;
	if (reader_managed)
		*reader_managed = 0;
	if (sm_flags)
		*sm_flags &= ~(SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED
				| SC_SM_FLAGS_FAILED);
}

static inline int sc_edo2_validate_can(const unsigned char *can, size_t len)
{
	size_t i;

	if (!can || !len)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (len != 6)
		return SC_ERROR_INVALID_PIN_LENGTH;
	for (i = 0; i < len; i++) {
		if (can[i] < '0' || can[i] > '9')
			return SC_ERROR_INVALID_ARGUMENTS;
	}
	return SC_SUCCESS;
}

static inline int sc_edo2_validate_path(const struct sc_path *path)
{
	size_t i;

	if (!path)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (path->len > SC_MAX_PATH_SIZE || path->aid.len > SC_MAX_AID_SIZE)
		return SC_ERROR_INVALID_ARGUMENTS;
	switch (path->type) {
	case SC_PATH_TYPE_PATH:
		if (path->len & 1)
			return SC_ERROR_INVALID_ARGUMENTS;
		for (i = 0; i < path->len / 2; i++) {
			if (path->value[2 * i] == 0x3F
					&& path->value[2 * i + 1] == 0x00 && i != 0)
				return SC_ERROR_INVALID_ARGUMENTS;
		}
		return SC_SUCCESS;
	case SC_PATH_TYPE_FILE_ID:
		return path->len == 2 ? SC_SUCCESS : SC_ERROR_INVALID_ARGUMENTS;
	case SC_PATH_TYPE_DF_NAME:
		if (!path->len || path->len > SC_MAX_AID_SIZE)
			return SC_ERROR_INVALID_ARGUMENTS;
		return SC_SUCCESS;
	default:
		return SC_ERROR_NOT_SUPPORTED;
	}
}

static inline int sc_edo2_sm_state_consistent(int pace_established,
		int reader_managed, int sm_mode, int transmit_mode)
{
	return !pace_established || reader_managed || sm_mode == transmit_mode;
}

/* These two MF children were confirmed selectable directly by FID on eDO 2.1. */
static inline int sc_edo2_is_direct_mf_child(const unsigned char *path,
		size_t pathlen)
{
	if (!path || pathlen != 4 || path[0] != 0x3F || path[1] != 0x00)
		return 0;
	return (path[2] == 0x2F && path[3] == 0x00)
			|| (path[2] == 0x01 && path[3] == 0x1C);
}

#endif
