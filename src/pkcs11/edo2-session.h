#ifndef OPENSC_PKCS11_EDO2_SESSION_H
#define OPENSC_PKCS11_EDO2_SESSION_H

#include "sc-pkcs11.h"
#include "libopensc/card-edo2.h"
#include "libopensc/cards.h"

/* Optional test-harness diagnostics: fixed stage labels, return codes and
 * aggregate counts only. Never includes APDUs, PINs, CANs or payloads. */
void pkcs11_edo2_safe_diagnostic(const char *stage, long result,
		unsigned long count_a, unsigned long count_b);

static inline int
pkcs11_edo2_slot(const struct sc_pkcs11_slot *slot)
{
	return slot && slot->p11card && slot->p11card->card &&
		slot->p11card->card->type == SC_CARD_TYPE_EDO2;
}

static inline CK_RV
pkcs11_login_error(const struct sc_pkcs11_slot *slot, int result)
{
	if (pkcs11_edo2_slot(slot) && result == SC_ERROR_CARD_RESET_REQUIRED)
		return CKR_DEVICE_ERROR;
	return sc_to_cryptoki_error(result, "C_Login");
}

enum {
	PKCS11_EDO2_ROLE_UNSET = 0,
	PKCS11_EDO2_ROLE_CAN = 1,
	PKCS11_EDO2_ROLE_PIN1 = 2,
	PKCS11_EDO2_ROLE_PIN2 = 3
};

static inline int
pkcs11_edo2_pin_cache_allowed(const struct sc_pkcs11_slot *slot)
{
	return !pkcs11_edo2_slot(slot) ||
		(slot->edo2_role != PKCS11_EDO2_ROLE_PIN1 &&
		 slot->edo2_role != PKCS11_EDO2_ROLE_PIN2);
}

static inline CK_FLAGS
pkcs11_edo2_retry_flags(int tries_left, int max_tries)
{
	if (tries_left < 0)
		return 0;
	if (tries_left == 0)
		return CKF_USER_PIN_LOCKED;
	if (tries_left == 1 || max_tries == 1)
		return CKF_USER_PIN_FINAL_TRY;
	if (tries_left > 1 && max_tries > 1 && tries_left < max_tries)
		return CKF_USER_PIN_COUNT_LOW;
	return 0;
}

static inline void
pkcs11_edo2_release_login_lock(struct sc_pkcs11_slot *slot)
{
	if (slot->edo2_login_lock && slot->p11card && slot->p11card->framework &&
			slot->p11card->framework->release_login_lock)
		slot->p11card->framework->release_login_lock(slot);
}

static inline void
pkcs11_edo2_clear_private_handles(struct sc_pkcs11_slot *slot)
{
	size_t i;

	for (i = 0; i < list_size(&slot->objects); i++) {
		struct sc_pkcs11_object *object = list_get_at(&slot->objects, i);

		if (object->flags & SC_PKCS11_OBJECT_EDO2_PRIVATE)
			object->handle = CK_INVALID_HANDLE;
	}
}

/* Called under the PKCS#11 lock. */
static inline void
pkcs11_edo2_invalidate(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	size_t i;

	slot->edo2_pace_generation = 0;
	slot->edo2_pin1_generation = 0;
	slot->edo2_pin2_generation = 0;
	slot->login_user = -1;
	pkcs11_edo2_release_login_lock(slot);
	pkcs11_edo2_clear_private_handles(slot);
	pop_all_login_states(slot);
	for (i = 0; i < list_size(session_list); i++) {
		struct sc_pkcs11_session *session = list_get_at(session_list, i);
		size_t op;

		if (session->slot != slot)
			continue;
		for (op = 0; op < SC_PKCS11_OPERATION_MAX; op++)
			sc_pkcs11_release_operation(&session->operation[op]);
	}
}

static inline void
pkcs11_edo2_invalidate_card(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	size_t i;
	int invalidated = 0;
	struct sc_pkcs11_card *card;

	if (!slot || !slot->p11card)
		return;
	card = slot->p11card;
	for (i = 0; i < list_size(&virtual_slots); i++) {
		struct sc_pkcs11_slot *other = list_get_at(&virtual_slots, i);
		if (other && other->p11card == card) {
			pkcs11_edo2_invalidate(other, session_list);
			invalidated++;
		}
	}
	if (!invalidated)
		pkcs11_edo2_invalidate(slot, session_list);
}

static inline void
pkcs11_edo2_sync_generation(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	uint64_t generation;

	if (!pkcs11_edo2_slot(slot) || !slot->edo2_pace_generation)
		return;
	generation = sc_edo2_pace_generation(slot->p11card->card);
	if (slot->edo2_pace_generation == generation)
		return;
	if (!generation) {
		sc_edo2_end_pace(slot->p11card->card);
		pkcs11_edo2_invalidate_card(slot, session_list);
	} else {
		size_t i;

		/* A stale slot can be queried after a different slot has already
		 * logged in on the replacement channel. Preserve the new login. */
		for (i = 0; i < list_size(&virtual_slots); i++) {
			struct sc_pkcs11_slot *other = list_get_at(&virtual_slots, i);

			if (other && other != slot && other->p11card == slot->p11card &&
					other->edo2_pace_generation &&
					other->edo2_pace_generation != generation)
				pkcs11_edo2_invalidate(other, session_list);
		}
		pkcs11_edo2_invalidate(slot, session_list);
	}
}

static inline CK_RV
pkcs11_edo2_record_login(struct sc_pkcs11_slot *slot)
{
	slot->edo2_pace_generation = sc_edo2_pace_generation(slot->p11card->card);
	if (!slot->edo2_pace_generation)
		return CKR_USER_NOT_LOGGED_IN;
	if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN1) {
		if (!sc_edo2_pin1_is_authenticated(slot->p11card->card)) {
			slot->edo2_pace_generation = 0;
			return CKR_USER_NOT_LOGGED_IN;
		}
		slot->edo2_pin1_generation = slot->edo2_pace_generation;
		slot->edo2_pin2_generation = 0;
	} else if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN2) {
		if (!sc_edo2_pin2_is_authenticated(slot->p11card->card)) {
			slot->edo2_pace_generation = 0;
			return CKR_USER_NOT_LOGGED_IN;
		}
		slot->edo2_pin2_generation = slot->edo2_pace_generation;
		slot->edo2_pin1_generation = 0;
	} else {
		slot->edo2_pin1_generation = 0;
		slot->edo2_pin2_generation = 0;
	}
	return CKR_OK;
}

static inline void
pkcs11_edo2_logout(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	size_t i;
	if (slot && (slot->edo2_role == PKCS11_EDO2_ROLE_PIN1 ||
			slot->edo2_role == PKCS11_EDO2_ROLE_PIN2)) {
		/* PIN1 logout is separate from CAN/PACE. Clear PKCS#11 authorization
		 * and active operations while keeping the current protected channel so
		 * applications can authenticate PIN1 again without restarting. */
		int is_pin1 = slot->edo2_role == PKCS11_EDO2_ROLE_PIN1;
		if (is_pin1)
			slot->edo2_pin1_generation = 0;
		else
			slot->edo2_pin2_generation = 0;
		slot->login_user = -1;
		pkcs11_edo2_clear_private_handles(slot);
		if (is_pin1)
			sc_edo2_clear_pin1_authentication(slot->p11card->card);
		else
			sc_edo2_clear_pin2_authentication(slot->p11card->card);
		pkcs11_edo2_release_login_lock(slot);
		pop_all_login_states(slot);
		for (i = 0; i < list_size(session_list); i++) {
			struct sc_pkcs11_session *session = list_get_at(session_list, i);
			size_t op;
			if (session->slot != slot)
				continue;
			for (op = 0; op < SC_PKCS11_OPERATION_MAX; op++)
				sc_pkcs11_release_operation(&session->operation[op]);
		}
		return;
	}
	slot->p11card->edo2_published_generation = 0;
	sc_edo2_end_pace(slot->p11card->card);
	pkcs11_edo2_invalidate_card(slot, session_list);
}

static inline void
pkcs11_edo2_failed_pin1(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	size_t i;

	if (!slot || slot->edo2_role != PKCS11_EDO2_ROLE_PIN1)
		return;
	slot->edo2_pin1_generation = 0;
	if (slot->p11card && slot->p11card->card)
		sc_edo2_clear_pin1_authentication(slot->p11card->card);
	slot->login_user = -1;
	pkcs11_edo2_release_login_lock(slot);
	pkcs11_edo2_clear_private_handles(slot);
	pop_all_login_states(slot);
	for (i = 0; i < list_size(session_list); i++) {
		struct sc_pkcs11_session *session = list_get_at(session_list, i);
		size_t op;
		if (session->slot != slot)
			continue;
		for (op = 0; op < SC_PKCS11_OPERATION_MAX; op++)
			sc_pkcs11_release_operation(&session->operation[op]);
	}
}

static inline void
pkcs11_edo2_failed_pin2(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	size_t i;

	if (!slot || slot->edo2_role != PKCS11_EDO2_ROLE_PIN2)
		return;
	slot->edo2_pin2_generation = 0;
	if (slot->p11card && slot->p11card->card)
		sc_edo2_clear_pin2_authentication(slot->p11card->card);
	slot->login_user = -1;
	pkcs11_edo2_release_login_lock(slot);
	pkcs11_edo2_clear_private_handles(slot);
	pop_all_login_states(slot);
	for (i = 0; i < list_size(session_list); i++) {
		struct sc_pkcs11_session *session = list_get_at(session_list, i);
		size_t op;
		if (session->slot != slot)
			continue;
		for (op = 0; op < SC_PKCS11_OPERATION_MAX; op++)
			sc_pkcs11_release_operation(&session->operation[op]);
	}
}

static inline int
pkcs11_edo2_authenticated(const struct sc_pkcs11_slot *slot)
{
	uint64_t current;

	if (!pkcs11_edo2_slot(slot) || !slot->p11card || !slot->p11card->card)
		return 0;
	current = sc_edo2_pace_generation(slot->p11card->card);
	if (!current || slot->edo2_pace_generation != current)
		return 0;
	if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN1)
		return slot->edo2_pin1_generation == current &&
			sc_edo2_pin1_is_authenticated(slot->p11card->card);
	if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN2)
		return slot->edo2_pin2_generation == current &&
			sc_edo2_pin2_is_authenticated(slot->p11card->card);
	return 1;
}

static inline void
pkcs11_edo2_sync_role(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	if (slot->login_user != CKU_USER || pkcs11_edo2_authenticated(slot))
		return;
	if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN1)
		pkcs11_edo2_failed_pin1(slot, session_list);
	else if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN2)
		pkcs11_edo2_failed_pin2(slot, session_list);
}

/* Reconcile all roles of this card under the PKCS#11 lock. A SELECT during
 * another role's login can clear an older permission without ending PACE. */
static inline void
pkcs11_edo2_sync(struct sc_pkcs11_slot *slot, list_t *session_list)
{
	size_t i;

	if (!pkcs11_edo2_slot(slot))
		return;
	pkcs11_edo2_sync_generation(slot, session_list);
	pkcs11_edo2_sync_role(slot, session_list);
	for (i = 0; i < list_size(&virtual_slots); i++) {
		struct sc_pkcs11_slot *other = list_get_at(&virtual_slots, i);

		if (other && other != slot && other->p11card == slot->p11card)
			pkcs11_edo2_sync_role(other, session_list);
	}
}

static inline int
pkcs11_edo2_can_discover(const struct sc_pkcs11_slot *slot,
		const struct sc_pkcs15_object *object)
{
	/* CAN grants transport access only. Private keys are exposed only through
	 * the role-matched PIN token; they are never discoverable through CAN. */
	unsigned int type = object->type & SC_PKCS15_TYPE_CLASS_MASK;

	if (!pkcs11_edo2_slot(slot))
		return 1;
	if (type == SC_PKCS15_TYPE_SKEY)
		return 0;
	if (type == SC_PKCS15_TYPE_PRKEY)
		return (slot->edo2_role == PKCS11_EDO2_ROLE_PIN1 ||
			slot->edo2_role == PKCS11_EDO2_ROLE_PIN2) &&
			(object->flags & SC_PKCS15_CO_FLAG_PRIVATE) != 0;
	return (object->flags & SC_PKCS15_CO_FLAG_PRIVATE) == 0;
}

static inline int
pkcs11_edo2_object_visible(const struct sc_pkcs11_slot *slot,
		const struct sc_pkcs11_object *object)
{
	if (pkcs11_edo2_slot(slot) && (object->flags & SC_PKCS11_OBJECT_EDO2_PRIVATE))
		return object->handle != CK_INVALID_HANDLE && pkcs11_edo2_authenticated(slot);
	return !pkcs11_edo2_slot(slot) || (const void *)object == (const void *)slot->profile ||
		(slot->edo2_pace_generation &&
		 slot->edo2_pace_generation == sc_edo2_pace_generation(slot->p11card->card));
}

#endif
