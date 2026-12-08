/* Exercise PKCS#11 entry points with an in-process eDO2 transport fixture. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "pkcs11/edo2-session.h"

list_t sessions;
list_t virtual_slots;
struct sc_context *context;
struct sc_pkcs11_config sc_pkcs11_conf;

static struct sc_pkcs11_slot slot;
static struct sc_pkcs11_slot pin1_slot;
static struct sc_pkcs11_slot pin2_slot;
static uint64_t generation;
static bool requires_reset;
static int next_pace_error;
static CK_RV next_post_pace_error;
static unsigned int pace_attempts;
static unsigned int login_calls, new_channels, ended_channels;
static unsigned int pin1_login_calls;
static unsigned int pin2_login_calls;
static unsigned int logout_calls;
static int pin1_authenticated;
static int pin2_authenticated;
static int next_pin1_error;
static int next_pin2_error;
static bool select_before_pin2;
static unsigned int sign_dispatches;
static bool sign_success;
static bool locked;
static bool enforce_pin_slot_lengths;
static int card_status = SC_READER_CARD_PRESENT;

static bool fail_session_append;
static bool fail_session_allocation;

int __real_list_append(list_t *, const void *);
int __wrap_list_append(list_t *list, const void *value)
{
	if (list == &sessions && fail_session_append)
		return -1;
	return __real_list_append(list, value);
}

void *__real_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size)
{
	if (fail_session_allocation && count == 1 && size == sizeof(struct sc_pkcs11_session))
		return NULL;
	return __real_calloc(count, size);
}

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

int __wrap_sc_edo2_pin2_is_authenticated(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	return pin2_authenticated;
}

void __wrap_sc_edo2_end_pace(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	pin1_authenticated = 0;
	pin2_authenticated = 0;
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

void __wrap_sc_edo2_clear_pin2_authentication(struct sc_card *card)
{
	assert(card == slot.p11card->card);
	pin2_authenticated = 0;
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
	else if (id == pin2_slot.id)
		*out = &pin2_slot;
	else
		return CKR_SLOT_ID_INVALID;
	return CKR_OK;
}

int slot_get_card_state(struct sc_pkcs11_slot *candidate)
{
	assert(candidate == &slot || candidate == &pin1_slot || candidate == &pin2_slot);
	return card_status;
}

static unsigned int confirmed_absences;

void sc_pkcs11_edo2_pace_confirm_absence(sc_reader_t *reader)
{
	assert(reader == slot.p11card->reader);
	confirmed_absences++;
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
	assert(user == CKU_USER || (user == CKU_CONTEXT_SPECIFIC && candidate == &pin2_slot));
	/* NSS-style token enumeration may authenticate more than one logical
	 * token. Mirror the production token length constraints before counting a
	 * mock VERIFY dispatch, so a wrong-role credential cannot reach transport. */
	if (enforce_pin_slot_lengths && candidate == &pin1_slot &&
			(length < pin1_slot.token_info.ulMinPinLen ||
			 length > pin1_slot.token_info.ulMaxPinLen))
		return CKR_PIN_LEN_RANGE;
	if (enforce_pin_slot_lengths && candidate == &pin2_slot &&
			(length < pin2_slot.token_info.ulMinPinLen ||
			 length > pin2_slot.token_info.ulMaxPinLen))
		return CKR_PIN_LEN_RANGE;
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
	if (candidate == &pin2_slot) {
		if (select_before_pin2) {
			pin1_authenticated = 0;
			pin2_authenticated = 0;
		}
		pin2_login_calls++;
		assert(input != NULL && length > 0);
		assert(generation && !requires_reset);
		if (next_pin2_error) {
			int error = next_pin2_error;
			next_pin2_error = 0;
			pin2_authenticated = 0;
			return pkcs11_login_error(candidate, error);
		}
		pin2_authenticated = 1;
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
	assert(candidate == &slot || candidate == &pin1_slot || candidate == &pin2_slot);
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

static CK_RV test_key_attribute(struct sc_pkcs11_session *session, void *ptr,
		CK_ATTRIBUTE_PTR attr)
{
	CK_BBOOL can_sign = CK_TRUE;
	CK_BBOOL is_private = CK_TRUE;
	CK_KEY_TYPE key_type = CKK_EC;
	CK_ULONG modulus_bits = 384;
	CK_OBJECT_CLASS object_class = CKO_PRIVATE_KEY;
	const void *value;
	size_t value_len;

	(void)session;
	(void)ptr;
	switch (attr->type) {
	case CKA_PRIVATE:
		value = &is_private;
		value_len = sizeof(is_private);
		break;
	case CKA_SIGN:
		value = &can_sign;
		value_len = sizeof(can_sign);
		break;
	case CKA_MODULUS_BITS:
		value = &modulus_bits;
		value_len = sizeof(modulus_bits);
		break;
	case CKA_KEY_TYPE:
		value = &key_type;
		value_len = sizeof(key_type);
		break;
	case CKA_CLASS:
		value = &object_class;
		value_len = sizeof(object_class);
		break;
	default:
		return CKR_ATTRIBUTE_TYPE_INVALID;
	}
	if (attr->ulValueLen < value_len)
		return CKR_BUFFER_TOO_SMALL;
	memcpy(attr->pValue, value, value_len);
	attr->ulValueLen = (CK_ULONG)value_len;
	return CKR_OK;
}

static CK_RV test_key_sign(struct sc_pkcs11_session *session, void *ptr,
		CK_MECHANISM_PTR mechanism, CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signature, CK_ULONG_PTR signature_len)
{
	(void)session;
	(void)ptr;
	(void)mechanism;
	(void)data;
	(void)data_len;
	(void)signature;
	(void)signature_len;
	sign_dispatches++;
	if (!sign_success)
		return CKR_FUNCTION_FAILED;
	assert(signature != NULL && *signature_len >= 96);
	memset(signature, 0x11, 96);
	*signature_len = 96;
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

static void expect_state_at(CK_SESSION_HANDLE session, CK_STATE state, int line)
{
	CK_SESSION_INFO info;

	assert(C_GetSessionInfo(session, &info) == CKR_OK);
	if (info.state != state)
		fprintf(stderr, "line %d: session state %lu, expected %lu\n",
				line, (unsigned long)info.state, (unsigned long)state);
	assert(info.state == state);
}

#define expect_state(session, state) expect_state_at(session, state, __LINE__)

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

static void expect_find_count(CK_SESSION_HANDLE session, CK_ULONG expected)
{
	CK_OBJECT_HANDLE handles[8];
	CK_ULONG count = 0;

	assert(C_FindObjectsInit(session, NULL_PTR, 0) == CKR_OK);
	assert(C_FindObjects(session, handles, 8, &count) == CKR_OK);
	assert(C_FindObjectsFinal(session) == CKR_OK);
	assert(count == expected);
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
	struct sc_pkcs11_object pin2_key = { .handle = 100 };
	struct sc_pkcs11_object_ops pin2_key_ops = {
		.get_attribute = test_key_attribute, .sign = test_key_sign
	};
	CK_MECHANISM sign_mechanism = { CKM_ECDSA_SHA384, NULL_PTR, 0 };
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
	pin1_slot.token_info.ulMinPinLen = 4;
	pin1_slot.token_info.ulMaxPinLen = 4;
	memcpy(pin1_slot.token_info.label, "PWPW", 4);
	pin2_slot.p11card = &p11;
	pin2_slot.id = slot.id + 2;
	pin2_slot.login_user = -1;
	pin2_slot.edo2_role = PKCS11_EDO2_ROLE_PIN2;
	pin2_slot.token_info.flags = CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED;
	pin2_slot.token_info.ulMinPinLen = 6;
	pin2_slot.token_info.ulMaxPinLen = 6;
	memcpy(pin2_slot.token_info.label, "eDO2-PIN2", 9);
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
	assert(list_append(&virtual_slots, &pin2_slot) > 0);
	assert(list_init(&slot.objects) == 0);
	assert(list_attributes_seeker(&slot.objects, object_seeker) == 0);
	assert(list_init(&slot.logins) == 0);
	assert(list_init(&pin1_slot.objects) == 0);
	assert(list_attributes_seeker(&pin1_slot.objects, object_seeker) == 0);
	assert(list_init(&pin1_slot.logins) == 0);
	assert(list_init(&pin2_slot.objects) == 0);
	assert(list_attributes_seeker(&pin2_slot.objects, object_seeker) == 0);
	assert(list_init(&pin2_slot.logins) == 0);
	{
		CK_SESSION_HANDLE untouched = 777;

		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, NULL)
				== CKR_ARGUMENTS_BAD);
		fail_session_allocation = true;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &untouched)
				== CKR_HOST_MEMORY);
		fail_session_allocation = false;
		fail_session_append = true;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &untouched)
				== CKR_HOST_MEMORY);
		fail_session_append = false;
		assert(!list_size(&sessions) && slot.nsessions == 0 && untouched == 777);
	}
	pin2_key.ops = &pin2_key_ops;
	assert(list_append(&pin2_slot.objects, &pin2_key) > 0);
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
	/* PIN1 and PIN2 remain independently logged in on the same PACE channel.
	 * A failed PIN2 attempt preserves a valid PIN1 authorization; logging out
	 * either role clears only that role. CAN logout ends the shared channel and
	 * invalidates both. */
	{
		CK_SESSION_HANDLE can_session, pin1_session, pin2_session;
		unsigned int ended_before;
		requires_reset = false;
		generation = 0;
		pin1_authenticated = 0;
		pin2_authenticated = 0;
		ended_before = ended_channels;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&can_session) == CKR_OK);
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin1_session) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin2_session) == CKR_OK);
		assert(C_Login(can_session, CKU_USER, NULL, 0) == CKR_OK);
		assert(C_Login(pin1_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(pkcs11_edo2_authenticated(&pin1_slot));
		next_pin2_error = SC_ERROR_PIN_CODE_INCORRECT;
		assert(C_Login(pin2_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_PIN_INCORRECT);
		assert(!pin2_authenticated && pkcs11_edo2_authenticated(&pin1_slot));
		assert(C_Login(pin2_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(pin1_authenticated && pin2_authenticated);
		assert(pkcs11_edo2_authenticated(&pin1_slot));
		assert(pkcs11_edo2_authenticated(&pin2_slot));
		expect_find_count(pin2_session, 1);
		assert(C_Logout(pin2_session) == CKR_OK);
		assert(pin1_authenticated && !pin2_authenticated);
		assert(pkcs11_edo2_authenticated(&pin1_slot));
		assert(!pkcs11_edo2_authenticated(&pin2_slot));
		/* PIN2 logout is role-scoped: its open session remains valid/public,
		 * while CAN/PACE and PIN1 remain authenticated. The real C_SignInit
		 * entry point must reject the PIN2 key before starting an operation. */
		expect_state(pin2_session, CKS_RO_PUBLIC_SESSION);
		expect_state(can_session, CKS_RO_USER_FUNCTIONS);
		expect_find_count(pin2_session, 0);
		assert(C_SignInit(pin2_session, &sign_mechanism, pin2_key.handle) ==
				CKR_USER_NOT_LOGGED_IN);
		assert(pin1_authenticated && !pin2_authenticated &&
				!requires_reset && ended_channels == ended_before);
		assert(C_Login(pin2_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(C_Logout(pin1_session) == CKR_OK);
		assert(!pin1_authenticated && pin2_authenticated);
		assert(!pkcs11_edo2_authenticated(&pin1_slot));
		assert(pkcs11_edo2_authenticated(&pin2_slot));
		assert(C_Logout(can_session) == CKR_OK);
		assert(!pin1_authenticated && !pin2_authenticated && requires_reset);
		assert(!pkcs11_edo2_authenticated(&pin1_slot));
		assert(!pkcs11_edo2_authenticated(&pin2_slot));
		assert(C_CloseSession(pin2_session) == CKR_OK);
		assert(C_CloseSession(pin1_session) == CKR_OK);
		assert(C_CloseSession(can_session) == CKR_OK);
	}
	/* Role login order must not alter local role separation. Exercise the
	 * reverse order through production C_Login/C_GetSessionInfo entry points. */
	{
		CK_SESSION_HANDLE can_session, pin1_session, pin2_session;
		requires_reset = false;
		generation = 0;
		pin1_authenticated = 0;
		pin2_authenticated = 0;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&can_session) == CKR_OK);
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin1_session) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin2_session) == CKR_OK);
		assert(C_Login(can_session, CKU_USER, NULL, 0) == CKR_OK);
		assert(C_Login(pin2_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(C_Login(pin1_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(pin1_authenticated && pin2_authenticated);
		assert(pkcs11_edo2_authenticated(&pin1_slot));
		assert(pkcs11_edo2_authenticated(&pin2_slot));
		expect_state(pin1_session, CKS_RO_USER_FUNCTIONS);
		expect_state(pin2_session, CKS_RO_USER_FUNCTIONS);

		/* A driver notification without a PACE generation change must
		 * retire all operations of the affected token before another API
		 * call can expose the old authorization. */
		{
			CK_SESSION_HANDLE sibling;
			unsigned int before = pin1_login_calls + pin2_login_calls;
			assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
					&sibling) == CKR_OK);
			assert(C_FindObjectsInit(pin2_session, NULL, 0) == CKR_OK);
			assert(C_FindObjectsInit(sibling, NULL, 0) == CKR_OK);
			pin2_authenticated = 0;
			expect_state(pin1_session, CKS_RO_USER_FUNCTIONS);
			expect_state(pin2_session, CKS_RO_PUBLIC_SESSION);
			expect_state(sibling, CKS_RO_PUBLIC_SESSION);
			assert(C_FindObjects(pin2_session, &handle, 1, &count) ==
					CKR_OPERATION_NOT_INITIALIZED);
			assert(C_FindObjects(sibling, &handle, 1, &count) ==
					CKR_OPERATION_NOT_INITIALIZED);
			assert(pin1_login_calls + pin2_login_calls == before);
			assert(!requires_reset && generation != 0);

			assert(C_Login(sibling, CKU_USER, (CK_CHAR_PTR)"synthetic", 9) == CKR_OK);
			expect_state(pin2_session, CKS_RO_USER_FUNCTIONS);
			assert(C_CloseSession(sibling) == CKR_OK);
		}

		/* A rejected PIN2 private operation must clear only PIN2's reported
		 * authorization, while retaining PIN1 and the shared PACE channel. */
		assert(reset_login_state(&pin2_slot, CKR_USER_NOT_LOGGED_IN) ==
				CKR_USER_NOT_LOGGED_IN);
		assert(!pin2_authenticated && pin1_authenticated);
		assert(!pkcs11_edo2_authenticated(&pin2_slot));
		assert(pkcs11_edo2_authenticated(&pin1_slot));
		expect_state(pin2_session, CKS_RO_PUBLIC_SESSION);
		expect_state(pin1_session, CKS_RO_USER_FUNCTIONS);
		assert(!requires_reset && generation != 0);
		assert(C_Login(pin2_session, CKU_USER, (CK_CHAR_PTR)"synthetic", 9)
				== CKR_OK);
		assert(pin1_authenticated && pin2_authenticated);
		assert(reset_login_state(&pin1_slot, CKR_USER_NOT_LOGGED_IN) ==
				CKR_USER_NOT_LOGGED_IN);
		assert(!pin1_authenticated && pin2_authenticated);
		assert(!pkcs11_edo2_authenticated(&pin1_slot));
		assert(pkcs11_edo2_authenticated(&pin2_slot));
		expect_state(pin1_session, CKS_RO_PUBLIC_SESSION);
		expect_state(pin2_session, CKS_RO_USER_FUNCTIONS);
		assert(!requires_reset && generation != 0);
		assert(C_Logout(pin1_session) == CKR_USER_NOT_LOGGED_IN);
		assert(C_Logout(pin2_session) == CKR_OK);
		assert(C_Logout(can_session) == CKR_OK);
		assert(C_CloseSession(pin2_session) == CKR_OK);
		assert(C_CloseSession(pin1_session) == CKR_OK);
		assert(C_CloseSession(can_session) == CKR_OK);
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
	/* Reproduce the observed NSS/Poppler scan over three logical slots after
	 * PIN2 has authenticated: it may separately try a six-character credential
	 * against the PIN1 token, whose advertised range is four. That failure is
	 * local to slot 1 and must not clear PIN2 authorization or dispatch VERIFY. */
	{
		CK_SESSION_HANDLE pin1_scan, pin2_scan;
		unsigned int pin1_dispatches_before = pin1_login_calls;
		unsigned int pin2_dispatches_before = pin2_login_calls;
		generation = 23;
		requires_reset = false;
		pin1_authenticated = 0;
		pin2_authenticated = 0;
		enforce_pin_slot_lengths = true;
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin1_scan) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL,
				&pin2_scan) == CKR_OK);
		assert(C_Login(pin2_scan, CKU_USER, (CK_CHAR_PTR)"xxxxxx", 6) == CKR_OK);
		assert(pin2_login_calls == pin2_dispatches_before + 1);
		assert(C_Login(pin1_scan, CKU_USER, (CK_CHAR_PTR)"xxxxxx", 6) ==
				CKR_PIN_LEN_RANGE);
		assert(C_Login(pin1_scan, CKU_USER, (CK_CHAR_PTR)"xxxxxx", 6) ==
				CKR_PIN_LEN_RANGE);
		assert(pin1_login_calls == pin1_dispatches_before);
		assert(pin2_authenticated && pkcs11_edo2_authenticated(&pin2_slot));
		assert(!pin1_authenticated && !pkcs11_edo2_authenticated(&pin1_slot));
		assert(C_Logout(pin2_scan) == CKR_OK);
		assert(C_CloseSession(pin1_scan) == CKR_OK);
		assert(C_CloseSession(pin2_scan) == CKR_OK);
		enforce_pin_slot_lengths = false;
	}
	/* CloseAllSessions is per token. On the mock card, closing PIN2
	 * must not itself close another token's sessions or end PACE. */
	{
		CK_SESSION_HANDLE a, b, other;
		CK_SESSION_INFO info;

		generation = 24;
		requires_reset = false;
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &a) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &b) == CKR_OK);
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &other) == CKR_OK);
		assert(C_Login(a, CKU_USER, (CK_CHAR_PTR)"xxxxxx", 6) == CKR_OK);
		expect_state(b, CKS_RO_USER_FUNCTIONS);
		assert(C_CloseAllSessions(pin2_slot.id) == CKR_OK);
		assert(pin2_slot.nsessions == 0 && !pin2_authenticated && !requires_reset);
		assert(C_GetSessionInfo(a, &info) == CKR_SESSION_HANDLE_INVALID);
		assert(C_GetSessionInfo(b, &info) == CKR_SESSION_HANDLE_INVALID);
		expect_state(other, CKS_RO_PUBLIC_SESSION);
		assert(C_CloseSession(other) == CKR_OK);
	}
	/* Detection through a PIN token retires every handle for the old
	 * physical generation, including adjacent sessions of the same slot. */
	{
		CK_SESSION_HANDLE old[4], fresh;
		CK_SESSION_INFO info;
		unsigned int i;
		const CK_SLOT_ID ids[] = { slot.id, pin1_slot.id, pin1_slot.id, pin2_slot.id };

		requires_reset = false;
		generation = 0;
		for (i = 0; i < 4; i++)
			assert(C_OpenSession(ids[i], CKF_SERIAL_SESSION, NULL, NULL, &old[i]) == CKR_OK);
		assert(C_Login(old[0], CKU_USER, NULL, 0) == CKR_OK);
		assert(C_Login(old[1], CKU_USER, (CK_CHAR_PTR)"synthetic", 9) == CKR_OK);
		/* The sibling token can retain its previous generation until it is
		 * first queried on the replacement channel. */
		pin2_slot.edo2_pace_generation = UINT64_MAX;
		assert(C_Login(old[3], CKU_USER, (CK_CHAR_PTR)"synthetic", 9) == CKR_OK);
		expect_state(old[0], CKS_RO_USER_FUNCTIONS);
		expect_state(old[2], CKS_RO_USER_FUNCTIONS);
		card_status = 0;
		assert(C_GetSessionInfo(old[3], &info) == CKR_SESSION_HANDLE_INVALID);
		assert(confirmed_absences == 1);
		assert(requires_reset && !pin1_authenticated && !pin2_authenticated);
		card_status = SC_READER_CARD_PRESENT;
		for (i = 0; i < 4; i++)
			assert(C_GetSessionInfo(old[i], &info) == CKR_SESSION_HANDLE_INVALID);
		requires_reset = false;
		generation = 0;
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &fresh) == CKR_OK);
		for (i = 0; i < 4; i++)
			assert(fresh != old[i]);
		expect_state(fresh, CKS_RO_PUBLIC_SESSION);
		card_status = SC_ERROR_READER_DETACHED;
		assert(C_GetSessionInfo(fresh, &info) == CKR_SESSION_HANDLE_INVALID);
		assert(confirmed_absences == 1);
		card_status = SC_READER_CARD_PRESENT;
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &fresh) == CKR_OK);
		card_status |= SC_READER_CARD_GENERATION_CHANGED;
		assert(C_GetSessionInfo(fresh, &info) == CKR_SESSION_HANDLE_INVALID);
		assert(confirmed_absences == 1);
	}
	/* Reset/PCSC loss already observed by another call must also
	 * retire sessions on a non-enumeration API, like C_FindObjects. */
	{
		struct sc_reader reader = { 0 };
		CK_SESSION_HANDLE old, sibling;
		CK_SESSION_INFO info;

		pin1_slot.reader = pin2_slot.reader = &reader;
		assert(C_OpenSession(pin1_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &old) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &sibling) == CKR_OK);
		reader.flags = SC_READER_TRANSPORT_LOST;
		assert(C_FindObjectsInit(old, NULL, 0) == CKR_SESSION_HANDLE_INVALID);
		assert(C_GetSessionInfo(sibling, &info) == CKR_SESSION_HANDLE_INVALID);
		assert(reader.flags == SC_READER_TRANSPORT_LOST);
		pin1_slot.reader = pin2_slot.reader = NULL;
	}
	/* PIN2 authorization is tied to one initialized operation. A missing
	 * grant does not alter ordinary token state or reach the signer. */
	{
		CK_SESSION_HANDLE can_session, primary, sibling;
		CK_MECHANISM_INFO caps = { 384, 384, CKF_SIGN };
		CK_MECHANISM raw_sign = { CKM_ECDSA, NULL_PTR, 0 };
		CK_BYTE input[32] = { 0 }, output[96];
		CK_ULONG size;
		CK_OBJECT_HANDLE key;
		unsigned int verified, signed_before;
		const CK_CHAR_PTR fixture = (CK_CHAR_PTR)"synthetic";
		sc_pkcs11_mechanism_type_t *mt = sc_pkcs11_new_fw_mechanism(
			CKM_ECDSA, &caps, CKK_EC, NULL, NULL, NULL);

		assert(mt && sc_pkcs11_register_mechanism(&p11, mt, NULL) == CKR_OK);
		sc_pkcs11_free_mechanism(&mt);
		requires_reset = false;
		generation = 0;
		card_status = SC_READER_CARD_PRESENT;
		assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &can_session) == CKR_OK);
		assert(C_Login(can_session, CKU_USER, NULL, 0) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &primary) == CKR_OK);
		assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &sibling) == CKR_OK);
		assert(C_Login(primary, CKU_USER, fixture, 9) == CKR_OK);
		key = pin2_key.handle;
		verified = pin2_login_calls;
		signed_before = sign_dispatches;
		assert(C_Login(primary, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_OPERATION_NOT_INITIALIZED);
		assert(C_SignInit(primary, &raw_sign, key) == CKR_OK);
		size = sizeof(output);
		assert(C_Sign(primary, input, sizeof(input), output, &size) == CKR_USER_NOT_LOGGED_IN);
		expect_state(primary, CKS_RO_USER_FUNCTIONS);
		assert(pin2_login_calls == verified && sign_dispatches == signed_before);

		assert(C_SignInit(primary, &raw_sign, key) == CKR_OK);
		assert(C_Login(primary, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_OK);
		assert(C_SignInit(sibling, &raw_sign, key) == CKR_OK);
		assert(C_Login(sibling, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_FUNCTION_FAILED);
		size = sizeof(output);
		assert(C_Sign(sibling, input, sizeof(input), output, &size) == CKR_USER_NOT_LOGGED_IN);
		assert(C_Sign(primary, input, sizeof(input), NULL, &size) == CKR_OK && size == 96);
		size = 1;
		assert(C_Sign(primary, input, sizeof(input), output, &size) == CKR_BUFFER_TOO_SMALL);
		assert(size == 96 && sign_dispatches == signed_before && pin2_login_calls == verified + 1);
		sign_success = true;
		assert(C_Sign(primary, input, sizeof(input), output, &size) == CKR_OK);
		sign_success = false;
		assert(sign_dispatches == signed_before + 1);
		assert(C_SignInit(primary, &raw_sign, key) == CKR_OK);
		assert(C_Sign(primary, input, sizeof(input), output, &size) == CKR_USER_NOT_LOGGED_IN);

		assert(C_SignInit(primary, &raw_sign, key) == CKR_OK);
		assert(C_Login(primary, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_OK);
		assert(C_SessionCancel(primary, CKF_SIGN) == CKR_OK);
		assert(C_SignInit(primary, &raw_sign, key) == CKR_OK);
		assert(C_Login(primary, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_OK);
		assert(C_SignUpdate(primary, input, sizeof(input)) == CKR_OK);
		assert(C_SignFinal(primary, NULL, &size) == CKR_OK && size == 96);
		assert(C_SignFinal(primary, output, &size) == CKR_FUNCTION_FAILED);
		assert(C_SignFinal(primary, output, &size) == CKR_OPERATION_NOT_INITIALIZED);

		assert(C_SignInit(primary, &raw_sign, key) == CKR_OK);
		assert(C_Login(primary, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_OK);
		assert(C_Logout(primary) == CKR_OK);
		assert(C_SignFinal(primary, output, &size) == CKR_OPERATION_NOT_INITIALIZED);
		assert(C_Login(primary, CKU_USER, fixture, 9) == CKR_OK);
		assert(C_SignInit(primary, &raw_sign, pin2_key.handle) == CKR_OK);
		assert(C_Login(primary, CKU_CONTEXT_SPECIFIC, fixture, 9) == CKR_OK);
		requires_reset = true;
		assert(C_SignFinal(primary, output, &size) == CKR_OPERATION_NOT_INITIALIZED);
		assert(sign_dispatches == signed_before + 2);
		assert(C_CloseSession(sibling) == CKR_OK);
		assert(C_CloseSession(primary) == CKR_OK);
		assert(C_CloseSession(can_session) == CKR_OK);
		sc_pkcs11_free_mechanism(&p11.mechanisms[0]);
		free(p11.mechanisms);
		p11.mechanisms = NULL;
		p11.nmechanisms = 0;
	}
	/* D/F/G local-denial contract. The driver-facing SELECT tests cover
	 * actual mock transport. Here inject its authorization result and
	 * exercise the public APIs, including an already known key handle. */
	{
		struct sc_pkcs11_object pin1_key = { .handle = 101, .ops = &pin2_key_ops };
		const CK_SLOT_ID affected[] = { pin2_slot.id, pin1_slot.id, pin1_slot.id };
		const CK_OBJECT_HANDLE keys[] = { pin2_key.handle, pin1_key.handle, pin1_key.handle };
		const CK_CHAR_PTR fixture = (CK_CHAR_PTR)"synthetic";
		assert(list_append(&pin1_slot.objects, &pin1_key) > 0);
		for (size_t scenario = 0; scenario < 3; scenario++) {
			CK_SESSION_HANDLE can_session, other, first_role, second_role;
			unsigned int before_verify, before_sign = sign_dispatches;
			CK_BYTE dummy = 0;
			CK_ULONG output_length = sizeof(dummy);
			CK_RV sign_init;

			requires_reset = false;
			generation = 0;
			card_status = SC_READER_CARD_PRESENT;
			assert(C_OpenSession(slot.id, CKF_SERIAL_SESSION, NULL, NULL, &can_session) == CKR_OK);
			assert(C_OpenSession(affected[scenario], CKF_SERIAL_SESSION, NULL, NULL, &first_role) == CKR_OK);
			assert(C_OpenSession(affected[scenario], CKF_SERIAL_SESSION, NULL, NULL, &second_role) == CKR_OK);
			assert(C_Login(can_session, CKU_USER, NULL, 0) == CKR_OK);
			assert(C_Login(first_role, CKU_USER, fixture, 9) == CKR_OK);
			expect_state(second_role, CKS_RO_USER_FUNCTIONS);
			assert(C_FindObjectsInit(first_role, NULL, 0) == CKR_OK);
			assert(C_FindObjects(first_role, &handle, 1, &count) == CKR_OK &&
					count == 1 && handle == keys[scenario]);
			assert(C_FindObjectsFinal(first_role) == CKR_OK);
			assert(C_FindObjectsInit(first_role, NULL, 0) == CKR_OK);
			assert(C_FindObjectsInit(second_role, NULL, 0) == CKR_OK);
			before_verify = pin1_login_calls + pin2_login_calls;
			if (scenario == 2) {
				assert(C_OpenSession(pin2_slot.id, CKF_SERIAL_SESSION, NULL, NULL, &other) == CKR_OK);
				select_before_pin2 = true;
				assert(C_Login(other, CKU_USER, fixture, 9) == CKR_OK);
				select_before_pin2 = false;
				expect_state(other, CKS_RO_USER_FUNCTIONS);
				before_verify++;
			} else {
				pin1_authenticated = 0;
				pin2_authenticated = 0;
			}
			expect_state(first_role, CKS_RO_PUBLIC_SESSION);
			expect_state(second_role, CKS_RO_PUBLIC_SESSION);
			expect_state(can_session, CKS_RO_USER_FUNCTIONS);
			assert(C_FindObjects(first_role, &handle, 1, &count) == CKR_OPERATION_NOT_INITIALIZED);
			assert(C_FindObjects(second_role, &handle, 1, &count) == CKR_OPERATION_NOT_INITIALIZED);
			expect_find_count(first_role, 0);
			sign_init = C_SignInit(first_role, &sign_mechanism, keys[scenario]);
			assert(sign_init == CKR_KEY_HANDLE_INVALID || sign_init == CKR_USER_NOT_LOGGED_IN);
			assert(C_Sign(first_role, &dummy, sizeof(dummy), &dummy, &output_length) ==
					CKR_OPERATION_NOT_INITIALIZED);
			assert(sign_dispatches == before_sign);
			assert(pin1_login_calls + pin2_login_calls == before_verify);
			if (scenario == 2)
				assert(C_CloseSession(other) == CKR_OK);
			assert(C_CloseSession(second_role) == CKR_OK);
			assert(C_CloseSession(first_role) == CKR_OK);
			assert(C_CloseSession(can_session) == CKR_OK);
		}
		list_extract_at(&pin1_slot.objects, 0);
	}
	list_destroy(&slot.logins);
	list_destroy(&slot.objects);
	list_destroy(&pin1_slot.logins);
	list_destroy(&pin1_slot.objects);
	list_destroy(&pin2_slot.logins);
	list_destroy(&pin2_slot.objects);
	list_destroy(&virtual_slots);
	list_destroy(&sessions);
	return 0;
}
