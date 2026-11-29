/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Exercise PKCS#11 entry points with an in-process eDO2 transport fixture. */
#include <assert.h>
#include <stdbool.h>
#include <string.h>

#include "pkcs11/edo2-session.h"

list_t sessions;
list_t virtual_slots;
struct sc_context *context;
struct sc_pkcs11_config sc_pkcs11_conf;

static struct sc_pkcs11_slot slot;
static struct sc_pkcs11_slot pin1_slot;
static uint64_t generation;
static bool requires_reset;
static int next_pace_error;
static CK_RV next_post_pace_error;
static unsigned int pace_attempts;
static unsigned int login_calls, new_channels, ended_channels;
static unsigned int pin1_login_calls;
static unsigned int logout_calls;
static int pin1_authenticated;
static int next_pin1_error;
static bool locked;

uint64_t __wrap_sc_edo2_pace_generation(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	return requires_reset ? 0 : generation;
}

int __wrap_sc_edo2_pin1_is_authenticated(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	return pin1_authenticated;
}

void __wrap_sc_edo2_end_pace(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	pin1_authenticated = 0;
	if (generation && !requires_reset) {
		requires_reset = true;
		ended_channels++;
	}
}

void __wrap_sc_edo2_clear_pin1_authentication(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	pin1_authenticated = 0;
}

CK_RV sc_pkcs11_lock(void)
{
	assert(!locked);
	locked = true;
	return CKR_OK;
}

void sc_pkcs11_unlock(void)
{
	assert(locked);
	locked = false;
}

CK_RV slot_get_token(CK_SLOT_ID id, struct sc_pkcs11_slot **out)
{
	if (id == slot.id)
		*out = &slot;
	else if (id == pin1_slot.id)
		*out = &pin1_slot;
	else
		return CKR_SLOT_ID_INVALID;
	return CKR_OK;
}

int slot_get_card_state(struct sc_pkcs11_slot *candidate)
{
	assert(candidate == &slot || candidate == &pin1_slot);
	return SC_READER_CARD_PRESENT;
}

int slot_get_logged_in_state(struct sc_pkcs11_slot *candidate)
{
	(void)candidate;
	assert(!"eDO2 session info must use the transport generation");
	return SC_PIN_STATE_UNKNOWN;
}

static CK_RV transport_login(struct sc_pkcs11_slot *candidate, CK_USER_TYPE user,
		CK_CHAR_PTR input, CK_ULONG length)
{
	assert(user == CKU_USER);
	if (candidate == &pin1_slot) {
		pin1_login_calls++;
		assert(input != NULL && length > 0);
		assert(generation && !requires_reset);
		if (next_pin1_error) {
			int error = next_pin1_error;
			next_pin1_error = 0;
			pin1_authenticated = 0;
			return pkcs11_login_error(candidate, error);
		}
		pin1_authenticated = 1;
		return CKR_OK;
	}
	assert(candidate == &slot);
	assert(input == NULL && length == 0);
	login_calls++;
	if (requires_reset)
		return pkcs11_login_error(candidate, SC_ERROR_CARD_RESET_REQUIRED);
	pace_attempts++;
	if (next_pace_error) {
		int error = next_pace_error;

		next_pace_error = 0;
		requires_reset = true;
		return pkcs11_login_error(candidate, error);
	}
	generation = ++new_channels;
	if (next_post_pace_error != CKR_OK) {
		CK_RV error = next_post_pace_error;
		next_post_pace_error = CKR_OK;
		return error; /* e.g. production PIN1-slot publication after PACE */
	}
	return CKR_OK;
}

static CK_RV transport_logout(struct sc_pkcs11_slot *candidate)
{
	assert(candidate == &slot || candidate == &pin1_slot);
	logout_calls++;
	return CKR_OK;
}

static CK_RV object_attribute(struct sc_pkcs11_session *session, void *ptr,
		CK_ATTRIBUTE_PTR attr)
{
	struct sc_pkcs11_object *obj = ptr;
	CK_OBJECT_CLASS type = obj->handle == 1 ? CKO_PROFILE :
		obj->handle <= 4 ? CKO_CERTIFICATE : CKO_PUBLIC_KEY;

	assert(session->slot == &slot);
	if (attr->type == CKA_PRIVATE) {
		CK_BBOOL is_private = CK_FALSE;

		assert(attr->ulValueLen == sizeof(is_private));
		memcpy(attr->pValue, &is_private, sizeof(is_private));
		return CKR_OK;
	}
	assert(attr->type == CKA_CLASS && attr->ulValueLen == sizeof(type));
	memcpy(attr->pValue, &type, sizeof(type));
	return CKR_OK;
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

static void expect_state(CK_SESSION_HANDLE session, CK_STATE state)
{
	CK_SESSION_INFO info;

	assert(C_GetSessionInfo(session, &info) == CKR_OK);
	assert(info.state == state);
}

static void expect_public_objects(CK_SESSION_HANDLE session, bool logged_in)
{
	CK_OBJECT_HANDLE handles[8];
	CK_ULONG count, i, certs = 0, keys = 0, profiles = 0;

	assert(C_FindObjectsInit(session, NULL, 0) == CKR_OK);
	assert(C_FindObjects(session, handles, 8, &count) == CKR_OK);
	assert(C_FindObjectsFinal(session) == CKR_OK);
	for (i = 0; i < count; i++) {
		CK_OBJECT_CLASS type;
		CK_ATTRIBUTE attr = { CKA_CLASS, &type, sizeof(type) };

		assert(C_GetAttributeValue(session, handles[i], &attr, 1) == CKR_OK);
		certs += type == CKO_CERTIFICATE;
		keys += type == CKO_PUBLIC_KEY;
		profiles += type == CKO_PROFILE;
	}
	assert(count == (logged_in ? 7 : 1));
	assert(certs == (logged_in ? 3 : 0) && keys == certs && profiles == 1);
}

int main(int argc, char **argv)
{
	struct sc_context ctx = { 0 };
	struct sc_card card = { .type = SC_CARD_TYPE_EDO2, .ctx = &ctx };
	struct sc_pkcs11_framework_ops framework = {
		.login = transport_login, .logout = transport_logout
	};
	struct sc_pkcs11_card p11 = { .card = &card, .framework = &framework };
	struct sc_pkcs11_object_ops object_ops = { .get_attribute = object_attribute };
	struct sc_pkcs11_object objects[7] = { 0 };
	void *profile = &objects[0];
	CK_SESSION_HANDLE first, second;
	CK_OBJECT_HANDLE handle;
	CK_ULONG count;
	CK_OBJECT_CLASS type;
	CK_ATTRIBUTE attr = { CKA_CLASS, &type, sizeof(type) };
	size_t i;

	if (argc > 2 || (argc == 2 && strcmp(argv[1], "--atomic") != 0))
		return 2;
	context = &ctx;
	sc_pkcs11_conf.atomic = argc == 2;
	slot.p11card = &p11;
	slot.login_user = -1;
	slot.edo2_role = PKCS11_EDO2_ROLE_CAN;
	pin1_slot.p11card = &p11;
	pin1_slot.id = slot.id + 1;
	pin1_slot.login_user = -1;
	pin1_slot.edo2_role = PKCS11_EDO2_ROLE_PIN1;
	pin1_slot.token_info.flags = CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED;
	slot.token_info.flags = CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED |
		CKF_PROTECTED_AUTHENTICATION_PATH;
	slot.profile = profile;
	assert(list_init(&sessions) == 0);
	assert(pkcs11_edo2_pin_cache_allowed(&slot));
	assert(!pkcs11_edo2_pin_cache_allowed(&pin1_slot));
	assert(pkcs11_edo2_retry_flags(0, 3) == CKF_USER_PIN_LOCKED);
	assert(pkcs11_edo2_retry_flags(1, 3) == CKF_USER_PIN_FINAL_TRY);
	assert(pkcs11_edo2_retry_flags(2, 3) == CKF_USER_PIN_COUNT_LOW);
	assert(pkcs11_edo2_retry_flags(-1, 3) == 0);
	assert(pkcs11_edo2_retry_flags(-1, 1) == 0);
	assert(list_attributes_seeker(&sessions, session_seeker) == 0);
	assert(list_init(&virtual_slots) == 0);
	assert(list_append(&virtual_slots, &slot) > 0);
	assert(list_append(&virtual_slots, &pin1_slot) > 0);
	assert(list_init(&slot.objects) == 0);
	assert(list_attributes_seeker(&slot.objects, object_seeker) == 0);
	assert(list_init(&slot.logins) == 0);
	assert(list_init(&pin1_slot.objects) == 0);
	assert(list_attributes_seeker(&pin1_slot.objects, object_seeker) == 0);
	assert(list_init(&pin1_slot.logins) == 0);
	for (i = 0; i < sizeof(objects) / sizeof(objects[0]); i++) {
		objects[i].handle = i + 1;
		objects[i].ops = &object_ops;
		assert(list_append(&slot.objects, &objects[i]) > 0);
	}

	assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &first) == CKR_OK);
	assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &second) == CKR_OK);
	expect_state(first, CKS_RO_PUBLIC_SESSION);
	expect_public_objects(first, false);
	assert(C_Login(first, CKU_USER, NULL, 0) == CKR_OK);
	assert(C_Login(second, CKU_USER, NULL, 0) == CKR_USER_ALREADY_LOGGED_IN);
	expect_state(second, CKS_RO_USER_FUNCTIONS);
	expect_public_objects(second, true);
	assert(C_FindObjectsInit(second, NULL, 0) == CKR_OK);
	assert(C_Logout(first) == CKR_OK);
	expect_state(second, CKS_RO_PUBLIC_SESSION);
	assert(C_FindObjects(second, &handle, 1, &count) == CKR_OPERATION_NOT_INITIALIZED);
	assert(C_GetAttributeValue(second, objects[1].handle, &attr, 1) == CKR_OBJECT_HANDLE_INVALID);
	expect_public_objects(first, false);
	assert(C_Logout(second) == CKR_USER_NOT_LOGGED_IN);
	assert(login_calls == 1 && new_channels == 1 && ended_channels == 1);
	assert(list_size(&slot.logins) == 0);

	/* No implicit reset or fallback to the former protected channel. */
	assert(C_Login(second, CKU_USER, NULL, 0) == CKR_DEVICE_ERROR);
	expect_state(first, CKS_RO_PUBLIC_SESSION);
	expect_state(second, CKS_RO_PUBLIC_SESSION);
	assert(new_channels == 1 && login_calls == 2 && pace_attempts == 1 && requires_reset);

	/* Policy failures, incorrect CAN, blocked authentication and removal
	 * keep their original return values. The generic mapper is untouched. */
	assert(pkcs11_login_error(&slot, SC_ERROR_SECURITY_STATUS_NOT_SATISFIED)
			== CKR_USER_NOT_LOGGED_IN);
	assert(pkcs11_login_error(&slot, SC_ERROR_AUTH_METHOD_BLOCKED) == CKR_PIN_LOCKED);
	assert(pkcs11_login_error(&slot, SC_ERROR_CARD_REMOVED) == CKR_DEVICE_REMOVED);
	card.type = SC_CARD_TYPE_ESTEID_2018;
	assert(pkcs11_login_error(&slot, SC_ERROR_CARD_RESET_REQUIRED)
			== sc_to_cryptoki_error(SC_ERROR_CARD_RESET_REQUIRED, "C_Login"));
	card.type = SC_CARD_TYPE_EDO2;

	requires_reset = false;
	generation = 0;
	next_pace_error = SC_ERROR_PIN_CODE_INCORRECT;
	assert(C_Login(second, CKU_USER, NULL, 0) == CKR_PIN_INCORRECT);
	assert(requires_reset && pace_attempts == 2);
	assert(C_Login(second, CKU_USER, NULL, 0) == CKR_DEVICE_ERROR);
	assert(pace_attempts == 2);

	/* Deliver a reset in the fixture, retaining the process and sessions. */
	requires_reset = false;
	generation = 0;
	expect_public_objects(second, false);
	assert(C_Login(second, CKU_USER, NULL, 0) == CKR_OK);
	expect_state(first, CKS_RO_USER_FUNCTIONS);
	expect_public_objects(first, true);
	assert(login_calls == 5 && new_channels == 2 && list_size(&slot.logins) == 0);

	/* Abrupt SM loss also invalidates the logged-in view. */
	requires_reset = true;
	assert(C_Login(first, CKU_USER, NULL, 0) == CKR_DEVICE_ERROR);
	expect_state(second, CKS_RO_PUBLIC_SESSION);
	expect_public_objects(second, false);
	assert(pace_attempts == 3 && requires_reset);
	requires_reset = false;
	generation = 0;
	assert(C_Login(second, CKU_USER, NULL, 0) == CKR_OK);
	assert(pace_attempts == 4 && new_channels == 3);
	assert(C_CloseSession(first) == CKR_OK);
	assert(C_Login(first, CKU_USER, NULL, 0) == CKR_SESSION_HANDLE_INVALID);
	expect_state(second, CKS_RO_USER_FUNCTIONS);
	assert(ended_channels == 1);
	assert(C_CloseSession(second) == CKR_OK);
	assert(ended_channels == 2 && list_size(&sessions) == 0);

	/* Independent logical PIN1 token: failed PIN preserves PACE; PIN1 logout
	 * clears only PIN1 authorization and allows another PIN1 login on the same
	 * channel. CAN logout remains responsible for ending the shared channel. */
	{
		CK_SESSION_HANDLE can_session, pin_session;
		unsigned int logout_calls_before;
		/* The preceding card-wide logout ended its channel; the fixture's reset
		 * notification is explicit, as it is for the physical-card lifecycle. */
		requires_reset = false;
		generation = 0;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&can_session) == CKR_OK);
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin_session) == CKR_OK);
		assert(C_Login(can_session, CKU_USER, NULL, 0) == CKR_OK);
		next_pin1_error = SC_ERROR_PIN_CODE_INCORRECT;
		assert(C_Login(pin_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_PIN_INCORRECT);
		assert(pin1_login_calls == 1 && !pin1_authenticated);
		assert(generation != 0 && !requires_reset && ended_channels == 2);
		expect_state(can_session, CKS_RO_USER_FUNCTIONS);
		expect_state(pin_session, CKS_RO_PUBLIC_SESSION);
		assert(C_Login(pin_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(pin1_login_calls == 2 && pin1_authenticated);
		expect_state(pin_session, CKS_RO_USER_FUNCTIONS);
		logout_calls_before = logout_calls;
		assert(C_Logout(pin_session) == CKR_OK);
		assert(!pin1_authenticated && ended_channels == 2 &&
				logout_calls == logout_calls_before + 1);
		assert(generation != 0 && !requires_reset);
		expect_state(can_session, CKS_RO_USER_FUNCTIONS);
		expect_state(pin_session, CKS_RO_PUBLIC_SESSION);
		assert(C_Login(pin_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(pin1_login_calls == 3 && pin1_authenticated);
		expect_state(pin_session, CKS_RO_USER_FUNCTIONS);
		assert(C_Logout(pin_session) == CKR_OK);
		assert(!pin1_authenticated && ended_channels == 2 && generation != 0);
		assert(C_Logout(can_session) == CKR_OK);
		assert(ended_channels == 3 && requires_reset);
		expect_state(can_session, CKS_RO_PUBLIC_SESSION);
		expect_state(pin_session, CKS_RO_PUBLIC_SESSION);
		assert(C_CloseSession(can_session) == CKR_OK);
		assert(C_CloseSession(pin_session) == CKR_OK);
	}
	/* A production post-PACE publication failure is a failed C_Login. The
	 * PKCS#11 lifecycle must tear down the just-created CAN/SM channel and leave
	 * the session public, rather than reporting a logged-in CAN session. */
	{
		CK_SESSION_HANDLE failed_publication_session;
		unsigned int ended_before = ended_channels;
		unsigned int logout_before = logout_calls;
		requires_reset = false;
		generation = 0;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&failed_publication_session) == CKR_OK);
		next_post_pace_error = CKR_FUNCTION_FAILED;
		assert(C_Login(failed_publication_session, CKU_USER, NULL, 0)
				== CKR_FUNCTION_FAILED);
		expect_state(failed_publication_session, CKS_RO_PUBLIC_SESSION);
		assert(requires_reset && ended_channels == ended_before + 1);
		assert(logout_calls == logout_before + 1);
		assert(!pkcs11_edo2_authenticated(&slot) && slot.login_user == -1);
		assert(C_CloseSession(failed_publication_session) == CKR_OK);
	}
	list_destroy(&slot.logins);
	list_destroy(&slot.objects);
	list_destroy(&pin1_slot.logins);
	list_destroy(&pin1_slot.objects);
	list_destroy(&virtual_slots);
	list_destroy(&sessions);
	return 0;
}
