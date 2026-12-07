/* Offline regression for production eDO2 PIN1 token publication. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef HAVE_PTHREAD
#include <pthread.h>
#endif

#include "pkcs11/sc-pkcs11.h"
#include "pkcs11/edo2-session.h"
#include "libopensc/cards.h"
#include "libopensc/pcsc-event-counter.h"

CK_RV sc_pkcs11_test_edo2_publish_pin1_after_can(
		struct sc_pkcs11_slot *bootstrap_slot, struct sc_pkcs15_card *p15card);
CK_RV sc_pkcs11_test_edo2_publish_pin2_after_can(
		struct sc_pkcs11_slot *bootstrap_slot, struct sc_pkcs15_card *p15card);
int sc_pkcs11_test_edo2_personal_key_cache_valid(
		struct sc_pkcs15_card *p15card, struct sc_pkcs15_object *p15_obj);
void sc_pkcs11_test_edo2_release_pin1_fixture(void);
int sc_pkcs11_test_edo2_create_identity_private_key(
		struct sc_pkcs15_card *p15card, struct sc_pkcs15_object *p15_obj);
int sc_pkcs11_test_edo2_identity_key_cache_valid(
		struct sc_pkcs15_card *p15card, struct sc_pkcs15_object *p15_obj);
int sc_pkcs11_test_edo2_slot_has_p15_object(struct sc_pkcs11_slot *slot,
		const struct sc_pkcs15_object *p15_obj);
int sc_pkcs11_test_pkcs15_login_has_discovery_work(
		const struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_object *last_object);
unsigned int sc_pkcs11_test_pkcs15_login_discovery_class_mask(
		const struct sc_pkcs15_card *p15card);
CK_RV sc_pkcs11_test_ec_private_modulus_bits(
		const struct sc_pkcs15_prkey_info *prv_info,
		const struct sc_pkcs15_pubkey *pubkey, CK_ULONG *field_bits);
CK_RV sc_pkcs11_test_private_ec_params_by_id(CK_ATTRIBUTE_PTR attr,
		int ambiguous);

static int lifecycle_presence_samples[4];
static unsigned int lifecycle_presence_count;
static unsigned int lifecycle_presence_index;
static unsigned int lifecycle_connect_count;
static bool slotinfo_detect_mock;

static void test_pcsc_event_counter(void)
{
	struct sc_pcsc_event_counter_state state = { 0 };

	/* A normal PC/SC absence/insert cycle missed by OpenSC polling. */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 29));
	assert(sc_pcsc_event_counter_update(&state, 1, 1, 31));
	/* Repeated enumeration of the same sample must not signal again. */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 31));

	/* Multiple complete card generations are coalesced into one retry signal. */
	assert(sc_pcsc_event_counter_update(&state, 1, 1, 35));

	/* 16-bit wraparound: 65534 -> 0 is a delta of two. */
	state.valid = 0;
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 65534));
	assert(sc_pcsc_event_counter_update(&state, 1, 1, 0));

	/* An unchanged counter and a CHANGED-only sample are not a generation. */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 0));
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 0));

	/* An odd delta cannot describe a complete PRESENT -> PRESENT cycle. */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 1));

	/* Context loss, UNKNOWN, unavailable reader and transport errors all
	 * invalidate the counter baseline; a new epoch cannot be compared. */
	sc_pcsc_event_counter_invalidate(&state); /* PC/SC context lost */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 31));
	sc_pcsc_event_counter_invalidate(&state); /* SCARD_STATE_UNKNOWN */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 33));
	sc_pcsc_event_counter_invalidate(&state); /* reader unavailable */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 35));
	assert(!sc_pcsc_event_counter_update(&state, 0, 1, 37)); /* transport error */
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 39));

	/* Observing EMPTY establishes a new baseline; the subsequent PRESENT is
	 * handled by the ordinary absence/insertion path, not a missed-edge signal. */
	assert(!sc_pcsc_event_counter_update(&state, 1, 0, 40));
	assert(!sc_pcsc_event_counter_update(&state, 1, 1, 41));
}

/* Keep desktop/D-Bus workers out of the in-process lifecycle fixture. */
void __wrap_sc_notify_init(void) {}
void __wrap_sc_notify_close(void) {}

static bool fixture_pin1_authenticated;
static bool mock_login_transport;
static int mock_verify_rc;

static bool mock_publication_failure;
static unsigned int auto_pace_calls, ended_pace_calls;

int __real_sc_edo2_auto_pace_from_config_after_app(sc_card_t *, const struct sc_app_info *, int *);
int __wrap_sc_edo2_auto_pace_from_config_after_app(sc_card_t *card,
		const struct sc_app_info *app, int *configured)
{
	if (!mock_publication_failure)
		return __real_sc_edo2_auto_pace_from_config_after_app(card, app, configured);
	auto_pace_calls++;
	*configured = 1;
	return SC_SUCCESS;
}

void __real_sc_edo2_end_pace(sc_card_t *);
void __wrap_sc_edo2_end_pace(sc_card_t *card)
{
	if (mock_publication_failure)
		ended_pace_calls++;
	else
		__real_sc_edo2_end_pace(card);
}

int __real_sc_pkcs15_search_objects(sc_pkcs15_card_t *, sc_pkcs15_search_key_t *,
		sc_pkcs15_object_t **, size_t);
int __wrap_sc_pkcs15_search_objects(sc_pkcs15_card_t *p15, sc_pkcs15_search_key_t *key,
		sc_pkcs15_object_t **objects, size_t count)
{
	if (mock_publication_failure)
		return SC_ERROR_TRANSMIT_FAILED;
	return __real_sc_pkcs15_search_objects(p15, key, objects, count);
}

int __real_sc_lock(sc_card_t *);
int __real_sc_unlock(sc_card_t *);
int __real_sc_edo2_pace_is_established(sc_card_t *);
int __real_sc_pkcs15_verify_pin(sc_pkcs15_card_t *, sc_pkcs15_object_t *,
		const unsigned char *, size_t);

int __wrap_sc_lock(sc_card_t *card)
{
	if (!mock_login_transport)
		return __real_sc_lock(card);
	card->lock_count++;
	return SC_SUCCESS;
}

int __wrap_sc_unlock(sc_card_t *card)
{
	if (!mock_login_transport)
		return __real_sc_unlock(card);
	assert(card->lock_count > 0);
	card->lock_count--;
	return SC_SUCCESS;
}

int __wrap_sc_edo2_pace_is_established(sc_card_t *card)
{
	return mock_login_transport ? 1 : __real_sc_edo2_pace_is_established(card);
}

int __wrap_sc_pkcs15_verify_pin(sc_pkcs15_card_t *p15, sc_pkcs15_object_t *obj,
		const unsigned char *pin, size_t length)
{
	if (!mock_login_transport)
		return __real_sc_pkcs15_verify_pin(p15, obj, pin, length);
	fixture_pin1_authenticated = mock_verify_rc == SC_SUCCESS;
	return mock_verify_rc;
}


int __wrap_sc_edo2_pin1_is_authenticated(struct sc_card *card)
{
	(void)card;
	return fixture_pin1_authenticated;
}

int __wrap_sc_detect_card_presence(sc_reader_t *reader)
{
	(void)reader;
	assert(lifecycle_presence_index < lifecycle_presence_count);
	return lifecycle_presence_samples[lifecycle_presence_index++];
}

int __wrap_sc_connect_card(sc_reader_t *reader, struct sc_card **card)
{
	(void)reader;
	(void)card;
	lifecycle_connect_count++;
	return SC_ERROR_CARD_RESET;
}

CK_RV __real_card_detect(sc_reader_t *reader);

CK_RV __wrap_card_detect(sc_reader_t *reader)
{
	if (slotinfo_detect_mock)
		return CKR_OK;
	return __real_card_detect(reader);
}

static struct sc_pkcs15_object *fixture_identity_pin;
static struct sc_pkcs15_object *fixture_personal_pin;
static struct sc_pkcs15_object *fixture_personal_key;
static struct sc_pkcs15_object *fixture_identity_key;
static int fixture_identity_rc;
static int fixture_personal_rc;
static int fixture_set_reference_rc;
static uint64_t fixture_pace_generation;
static unsigned int fixture_identity_key_checks;

struct fixture_certificate {
	struct sc_pkcs11_object base;
	CK_OBJECT_CLASS object_class;
	CK_BBOOL is_private;
	CK_BYTE id[2];
};

static CK_RV fixture_certificate_get_attribute(struct sc_pkcs11_session *session,
		void *object, CK_ATTRIBUTE_PTR attribute)
{
	struct fixture_certificate *cert = object;
	const void *value;
	size_t length;
	(void)session;
	switch (attribute->type) {
	case CKA_CLASS:
		value = &cert->object_class;
		length = sizeof(cert->object_class);
		break;
	case CKA_PRIVATE:
		value = &cert->is_private;
		length = sizeof(cert->is_private);
		break;
	case CKA_ID:
		value = cert->id;
		length = sizeof(cert->id);
		break;
	default:
		attribute->ulValueLen = CK_UNAVAILABLE_INFORMATION;
		return CKR_ATTRIBUTE_TYPE_INVALID;
	}
	if (!attribute->pValue) {
		attribute->ulValueLen = (CK_ULONG)length;
		return CKR_OK;
	}
	if (attribute->ulValueLen < length) {
		attribute->ulValueLen = (CK_ULONG)length;
		return CKR_BUFFER_TOO_SMALL;
	}
	memcpy(attribute->pValue, value, length);
	attribute->ulValueLen = (CK_ULONG)length;
	return CKR_OK;
}

static CK_RV fixture_certificate_cmp_attribute(struct sc_pkcs11_session *session,
		void *object, CK_ATTRIBUTE_PTR attribute)
{
	struct fixture_certificate *cert = object;
	(void)session;
	if (attribute->type != CKA_CLASS || !attribute->pValue ||
			attribute->ulValueLen != sizeof(cert->object_class))
		return CKR_OK;
	return memcmp(attribute->pValue, &cert->object_class,
			sizeof(cert->object_class)) == 0 ? 1 : 0;
}

static struct sc_pkcs11_object_ops fixture_certificate_ops = {
	.get_attribute = fixture_certificate_get_attribute,
	.cmp_attribute = fixture_certificate_cmp_attribute
};

int __wrap_sc_pkcs15_edo2_find_identity_auth(struct sc_pkcs15_card *p15card,
		struct sc_pkcs15_object **pin_obj)
{
	(void)p15card;
	*pin_obj = fixture_identity_pin;
	return fixture_identity_rc;
}

int __wrap_sc_pkcs15_edo2_find_personal_signature_pin(
		struct sc_pkcs15_card *p15card, struct sc_pkcs15_object **pin_obj)
{
	(void)p15card;
	*pin_obj = fixture_personal_pin;
	return fixture_personal_rc;
}

int __wrap_sc_pkcs15_edo2_find_personal_signature_objects(
		struct sc_pkcs15_card *p15card, struct sc_pkcs15_object **pin_obj,
		struct sc_pkcs15_object **private_key_obj)
{
	(void)p15card;
	*pin_obj = fixture_personal_pin;
	*private_key_obj = fixture_personal_key;
	return fixture_personal_rc;
}

int __wrap_sc_edo2_set_pin1_reference(struct sc_card *card,
		unsigned int reference)
{
	(void)card;
	(void)reference;
	return fixture_set_reference_rc;
}

int __wrap_sc_edo2_set_pin2_reference(struct sc_card *card,
		unsigned int reference)
{
	(void)card;
	(void)reference;
	return fixture_set_reference_rc;
}

int __wrap_sc_edo2_set_identity_key_reference(struct sc_card *card,
		unsigned int reference)
{
	(void)card;
	(void)reference;
	return fixture_set_reference_rc;
}

int __wrap_sc_edo2_set_personal_key_reference(struct sc_card *card,
		unsigned int reference)
{
	(void)card;
	assert(reference != 0);
	return fixture_set_reference_rc;
}

int __wrap_sc_pkcs15_edo2_is_identity_auth_key(struct sc_pkcs15_card *p15card,
		const struct sc_pkcs15_object *key_obj)
{
	(void)p15card;
	fixture_identity_key_checks++;
	return key_obj == fixture_identity_key;
}

uint64_t __wrap_sc_edo2_pace_generation(struct sc_card *card)
{
	(void)card;
	return fixture_pace_generation;
}

static int slot_seeker(const void *element, const void *key)
{
	const struct sc_pkcs11_slot *slot = element;
	return slot && slot->id == *(const CK_SLOT_ID *)key;
}

static int session_seeker(const void *element, const void *key)
{
	const struct sc_pkcs11_session *session = element;
	return session && session->handle == *(const CK_SESSION_HANDLE *)key;
}

static int object_seeker(const void *element, const void *key)
{
	const struct sc_pkcs11_object *object = element;
	return object && object->handle == *(const CK_OBJECT_HANDLE *)key;
}

static void cleanup_slots(struct sc_pkcs11_slot *bootstrap)
{
	size_t i;
	struct sc_pkcs11_slot *slot;
	for (i = 0; i < list_size(&virtual_slots); i++) {
		size_t j;
		slot = list_get_at(&virtual_slots, i);
		if (!slot)
			continue;
		for (j = 0; j < list_size(&slot->objects); j++) {
			struct sc_pkcs11_object *obj = list_get_at(&slot->objects, j);
			if (obj && obj->ops && obj->ops->release)
				obj->ops->release(obj);
		}
	}
	sc_pkcs11_test_edo2_release_pin1_fixture();
	for (i = 0; i < list_size(&virtual_slots); i++) {
		struct sc_pkcs11_slot *slot = list_get_at(&virtual_slots, i);
		if (!slot || slot == bootstrap)
			continue;
		free(slot->fw_data);
		list_destroy(&slot->objects);
		list_destroy(&slot->logins);
		free(slot);
	}
	list_destroy(&bootstrap->objects);
	list_destroy(&bootstrap->logins);
	list_destroy(&virtual_slots);
}

static void setup_slots(struct sc_pkcs11_slot *bootstrap,
		struct sc_pkcs11_card *p11card, sc_reader_t *reader,
		int make_spare_slot)
{
	memset(bootstrap, 0, sizeof(*bootstrap));
	assert(list_init(&virtual_slots) == 0);
	assert(list_attributes_seeker(&virtual_slots, slot_seeker) == 0);
	assert(list_init(&bootstrap->objects) == 0);
	assert(list_attributes_seeker(&bootstrap->objects, object_seeker) == 0);
	assert(list_init(&bootstrap->logins) == 0);
	bootstrap->id = 0;
	bootstrap->reader = reader;
	bootstrap->p11card = p11card;
	p11card->num_slots = 1;
	bootstrap->edo2_role = PKCS11_EDO2_ROLE_CAN;
	bootstrap->slot_info.flags = CKF_TOKEN_PRESENT;
	bootstrap->fw_data_idx = 0;
	assert(list_append(&virtual_slots, bootstrap) > 0);
	if (make_spare_slot) {
		CK_RV rv = create_slot(reader);
		if (rv != CKR_OK)
			fprintf(stderr, "fixture spare slot creation failed: rv=0x%lx slots=%u max=%u\n",
				rv, list_size(&virtual_slots), sc_pkcs11_conf.max_virtual_slots);
		assert(rv == CKR_OK);
	}
}

static void expect_slot_count(CK_ULONG expected)
{
	CK_SLOT_ID ids[8];
	CK_ULONG count = sizeof(ids) / sizeof(ids[0]);
	assert(C_GetSlotList(CK_TRUE, ids, &count) == CKR_OK);
	assert(count == expected);
}

#ifdef HAVE_PTHREAD
static sc_reader_t *pace_claim_reader;
static unsigned int pace_claim_winners;

static void *pace_claim_thread(void *arg)
{
	(void)arg;
	assert(sc_pkcs11_lock() == CKR_OK);
	if (sc_pkcs11_edo2_pace_try_begin(pace_claim_reader))
		pace_claim_winners++;
	sc_pkcs11_unlock();
	return NULL;
}
#endif

#if defined(HAVE_PTHREAD) && defined(PKCS11_THREAD_LOCKING) && defined(PCSCLITE_GOOD)
static pthread_mutex_t event_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t event_cond = PTHREAD_COND_INITIALIZER;
static bool event_entered, event_continue;
static unsigned int event_cleanups;

static int fixture_wait(struct sc_context *ctx, unsigned int mask, sc_reader_t **reader,
		unsigned int *event, int timeout, void **states)
{
	(void)ctx;
	(void)reader;
	(void)event;
	if (!mask) {
		assert(*states != NULL);
		free(*states);
		*states = NULL;
		event_cleanups++;
		return SC_SUCCESS;
	}
	assert(timeout > 0);
	*states = malloc(1);
	assert(*states);
	assert(pthread_mutex_lock(&event_mutex) == 0);
	event_entered = true;
	assert(pthread_cond_signal(&event_cond) == 0);
	while (!event_continue)
		assert(pthread_cond_wait(&event_cond, &event_mutex) == 0);
	assert(pthread_mutex_unlock(&event_mutex) == 0);
	return SC_ERROR_EVENT_TIMEOUT;
}

static void *fixture_waiter(void *arg)
{
	CK_SLOT_ID untouched = 123;
	*(CK_RV *)arg = C_WaitForSlotEvent(0, &untouched, NULL);
	assert(untouched == 123);
	return NULL;
}

static void *fixture_finalizer(void *arg)
{
	*(CK_RV *)arg = C_Finalize(NULL);
	return NULL;
}

static void check_wait_finalize(void)
{
	struct sc_reader_operations ops = { .wait_for_event = fixture_wait };
	struct sc_reader_driver driver = { .ops = &ops };
	CK_C_INITIALIZE_ARGS args = { .flags = CKF_OS_LOCKING_OK };
	pthread_t waiter, finalizer;
	CK_RV wait_rv, finalize_rv, rv;
	CK_SLOT_ID untouched = 321;

	context = calloc(1, sizeof(*context));
	assert(context && list_init(&context->readers) == 0);
	context->reader_driver = &driver;
	assert(list_init(&sessions) == 0 && list_init(&virtual_slots) == 0);
	assert(sc_pkcs11_init_lock(&args) == CKR_OK);
	assert(C_WaitForSlotEvent(CKF_DONT_BLOCK, &untouched, NULL) == CKR_NO_EVENT);
	assert(untouched == 321);
	assert(pthread_mutex_lock(&event_mutex) == 0);
	assert(pthread_create(&waiter, NULL, fixture_waiter, &wait_rv) == 0);
	while (!event_entered)
		assert(pthread_cond_wait(&event_cond, &event_mutex) == 0);
	assert(C_WaitForSlotEvent(0, &untouched, NULL) == CKR_FUNCTION_FAILED);
	assert(pthread_create(&finalizer, NULL, fixture_finalizer, &finalize_rv) == 0);
	/* The second-wait rejection changes only after finalization starts. */
	do {
		rv = C_WaitForSlotEvent(0, &untouched, NULL);
		assert(rv == CKR_FUNCTION_FAILED || rv == CKR_CRYPTOKI_NOT_INITIALIZED);
	} while (rv == CKR_FUNCTION_FAILED);
	assert(untouched == 321 && event_cleanups == 0);
	event_continue = true;
	assert(pthread_cond_signal(&event_cond) == 0);
	assert(pthread_mutex_unlock(&event_mutex) == 0);
	assert(pthread_join(waiter, NULL) == 0);
	assert(pthread_join(finalizer, NULL) == 0);
	assert(wait_rv == CKR_CRYPTOKI_NOT_INITIALIZED && finalize_rv == CKR_OK);
	assert(context == NULL && event_cleanups == 1);
}
#endif

int main(void)
{
	struct sc_context ctx = { 0 };
	sc_reader_t reader = { 0 };
	struct sc_card_operations card_ops = { 0 };
	struct sc_card card = { .ops = &card_ops };
	struct sc_pkcs11_card p11card = { 0 };
	struct sc_pkcs11_slot bootstrap;
	struct sc_pkcs15_card p15card = { 0 };
	struct sc_pkcs15_tokeninfo tokeninfo = { 0 };
	struct sc_pkcs15_df aodf = { .type = SC_PKCS15_AODF };
	struct sc_pkcs15_auth_info auth = { 0 };
	struct sc_pkcs15_object pin = { 0 };
	struct sc_pkcs15_auth_info personal_auth = { 0 };
	struct sc_pkcs15_object personal_pin = { 0 };
	struct sc_pkcs15_df prkdf = { .type = SC_PKCS15_PRKDF };
	struct sc_pkcs15_prkey_info private_key_info = { 0 };
	struct sc_pkcs15_object private_key = { 0 };
	struct sc_pkcs15_prkey_info personal_key_info = { 0 };
	struct sc_pkcs15_prkey_info ec_size_info = { 0 };
	struct sc_pkcs15_pubkey ec_size_pubkey = { 0 };
	struct sc_pkcs15_object personal_key = { 0 };
	struct sc_pkcs15_object public_certificate = { 0 };
	struct sc_pkcs11_object public_certificate_wrapper = { 0 };
	struct sc_pkcs15_object other_private_key = { 0 };
	struct sc_pkcs15_prkey_info other_private_key_info = { 0 };
	CK_SLOT_ID ids[8], pin_slot_id = (CK_SLOT_ID)-1;
	CK_ULONG count, i, found;
	CK_SESSION_HANDLE find_session;
	CK_OBJECT_HANDLE found_handle;
	CK_OBJECT_CLASS private_key_class = CKO_PRIVATE_KEY;
	CK_OBJECT_CLASS cert_search_class = CKO_CERTIFICATE;
	CK_KEY_TYPE ec_key_type = CKK_EC;
	CK_BBOOL private_value = CK_FALSE, sign_value = CK_FALSE;
	CK_BYTE key_id[4] = { 0 };
	CK_ATTRIBUTE find_private_key = {
		CKA_CLASS, &private_key_class, sizeof(private_key_class)
	};
	CK_ATTRIBUTE find_certificate = {
		CKA_CLASS, &cert_search_class, sizeof(cert_search_class)
	};
	CK_ATTRIBUTE key_attributes[] = {
		{ CKA_PRIVATE, &private_value, sizeof(private_value) },
		{ CKA_KEY_TYPE, &ec_key_type, sizeof(ec_key_type) },
		{ CKA_SIGN, &sign_value, sizeof(sign_value) },
		{ CKA_ID, key_id, sizeof(key_id) }
	};
	int pin_slot_visible = 0;
	CK_ULONG ec_field_bits = 0;
	CK_TOKEN_INFO token_info;
	CK_SLOT_INFO slot_info;
	CK_MECHANISM_INFO mechanism_info;
	struct sc_pkcs11_slot *slot;
	struct sc_pkcs11_slot *pin_slot = NULL;
	struct fixture_certificate fixture_cert = {
		.base = { .ops = &fixture_certificate_ops },
		.object_class = CKO_CERTIFICATE,
		.is_private = CK_FALSE,
		.id = { 0x10, 0x20 }
	};
	CK_SESSION_HANDLE can_find_session;
	CK_OBJECT_CLASS certificate_class = CKO_CERTIFICATE;
	CK_BBOOL certificate_private = CK_TRUE;
	CK_BYTE certificate_id[sizeof(fixture_cert.id)] = { 0 };
	CK_ATTRIBUTE certificate_attributes[] = {
		{ CKA_CLASS, &certificate_class, sizeof(certificate_class) },
		{ CKA_PRIVATE, &certificate_private, sizeof(certificate_private) },
		{ CKA_ID, certificate_id, sizeof(certificate_id) }
	};
	CK_OBJECT_HANDLE certificate_handle;
	CK_RV rv;

	test_pcsc_event_counter();

	/* Exercise the production EC private-key size helper for a token where the
	 * PrKDF has fieldLength but no local public-key wrapper is available. */
	ec_size_info.field_length = 384;
	assert(sc_pkcs11_test_ec_private_modulus_bits(&ec_size_info, NULL,
			&ec_field_bits) == CKR_OK);
	assert(ec_field_bits == 384 && ((ec_field_bits + 7) / 8) * 2 == 96);

	/* Existing PKCS#15 cards can still obtain the size from linked public-key
	 * metadata when PrKDF does not carry fieldLength. */
	ec_size_info.field_length = 0;
	ec_size_pubkey.u.ec.params.field_length = 384;
	assert(sc_pkcs11_test_ec_private_modulus_bits(&ec_size_info,
			&ec_size_pubkey, &ec_field_bits) == CKR_OK);
	assert(ec_field_bits == 384);
	ec_size_pubkey.u.ec.params.field_length = 0;
	ec_size_pubkey.u.ec.ecpointQ.len = 97;
	assert(sc_pkcs11_test_ec_private_modulus_bits(&ec_size_info,
			&ec_size_pubkey, &ec_field_bits) == CKR_OK);
	assert(ec_field_bits == 384);
	/* Incomplete metadata must not report success while leaving the output
	 * untouched (the previous behavior exposed an uninitialized stack value). */
	ec_size_pubkey.u.ec.ecpointQ.len = 1;
	assert(sc_pkcs11_test_ec_private_modulus_bits(&ec_size_info,
			&ec_size_pubkey, &ec_field_bits) == CKR_ATTRIBUTE_TYPE_INVALID);
	assert(sc_pkcs11_test_ec_private_modulus_bits(&ec_size_info, NULL,
			&ec_field_bits) == CKR_ATTRIBUTE_TYPE_INVALID);

	/* Do not initialize OpenSC's reader backends in this test: a PKCS#11
	 * context created via sc_context_create() may detect real PC/SC readers. */
	context = &ctx;
#ifdef HAVE_PTHREAD
	{
		CK_C_INITIALIZE_ARGS lock_args;
		memset(&lock_args, 0, sizeof(lock_args));
		lock_args.flags = CKF_OS_LOCKING_OK;
		assert(sc_pkcs11_init_lock(&lock_args) == CKR_OK);
	}
#endif
	reader.name = "offline eDO2 reader";
	reader.vendor = "test";
	card.ctx = &ctx;
	card.reader = &reader;
	card.type = SC_CARD_TYPE_EDO2;
	p11card.reader = &reader;
	p11card.card = &card;
	p15card.card = &card;
	p15card.tokeninfo = &tokeninfo;
	assert(sc_pkcs11_test_pkcs15_login_has_discovery_work(&p15card, NULL));
	assert(sc_pkcs11_test_pkcs15_login_discovery_class_mask(&p15card) &
			SC_PKCS15_SEARCH_CLASS_AUTH);
	card.type = SC_CARD_TYPE_GENERIC;
	assert(!sc_pkcs11_test_pkcs15_login_has_discovery_work(&p15card, NULL));
	assert(!(sc_pkcs11_test_pkcs15_login_discovery_class_mask(&p15card) &
			SC_PKCS15_SEARCH_CLASS_AUTH));
	assert(sc_pkcs11_test_pkcs15_login_has_discovery_work(&p15card, &pin));
	card.type = SC_CARD_TYPE_EDO2;
	tokeninfo.label = "e-Dowod SSCD";
	strcpy(pin.label, "Identity authentication");
	pin.type = SC_PKCS15_TYPE_AUTH_PIN;
	pin.data = &auth;
	pin.df = &aodf;
	auth.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	auth.attrs.pin.reference = 0x04;
	auth.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	auth.attrs.pin.min_length = 4;
	auth.attrs.pin.max_length = 4;
	auth.attrs.pin.stored_length = 4;
	auth.attrs.pin.pad_char = 0xFF;
	auth.auth_id.len = 1;
	auth.auth_id.value[0] = 0x21;
	private_key.type = SC_PKCS15_TYPE_PRKEY_EC;
	private_key.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	private_key.df = &prkdf;
	private_key.data = &private_key_info;
	private_key.auth_id = auth.auth_id;
	private_key_info.id.len = 1;
	private_key_info.id.value[0] = 0x42;
	private_key_info.key_reference = 0x02;
	private_key_info.native = 1;
	private_key_info.field_length = 384;
	private_key_info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
	public_certificate.type = SC_PKCS15_TYPE_CERT_X509;
	public_certificate.flags = 0;
	other_private_key = private_key;
	other_private_key.data = &other_private_key_info;
	other_private_key_info = private_key_info;
	other_private_key_info.id.value[0] = 0x43;
	sc_pkcs11_conf.max_virtual_slots = 8;
	sc_pkcs11_conf.init_sloppy = 0;

	/* A resolver failure must be visible to C_Login and must not publish a
	 * phantom token. */
	setup_slots(&bootstrap, &p11card, &reader, 1);
	fixture_identity_pin = NULL;
	fixture_identity_rc = SC_ERROR_OBJECT_NOT_FOUND;
	fixture_set_reference_rc = SC_SUCCESS;
	rv = sc_pkcs11_test_edo2_publish_pin1_after_can(&bootstrap, &p15card);
	assert(rv != CKR_OK);
	expect_slot_count(1);
	cleanup_slots(&bootstrap);

	/* A registration failure (one-slot limit and no free virtual slot) must
	 * propagate and leave the public slot list unchanged. */
	setup_slots(&bootstrap, &p11card, &reader, 0);
	sc_pkcs11_conf.max_virtual_slots = 1;
	fixture_identity_pin = &pin;
	fixture_identity_rc = SC_SUCCESS;
	fixture_set_reference_rc = SC_SUCCESS;
	rv = sc_pkcs11_test_edo2_publish_pin1_after_can(&bootstrap, &p15card);
	assert(rv == CKR_FUNCTION_FAILED);
	expect_slot_count(1);
	cleanup_slots(&bootstrap);

	/* Success publishes a second token through the real framework slot path;
	 * the public API must expose it and report the AODF PIN bounds. */
	sc_pkcs11_conf.max_virtual_slots = 8;
	setup_slots(&bootstrap, &p11card, &reader, 1);
	fixture_identity_key = &private_key;
	fixture_pace_generation = 7;
	assert(sc_pkcs11_test_edo2_create_identity_private_key(&p15card,
			&other_private_key) == SC_ERROR_OBJECT_NOT_FOUND);
	assert(sc_pkcs11_test_edo2_create_identity_private_key(&p15card,
			&private_key) == SC_SUCCESS);
	assert(fixture_identity_key_checks == 2);
	assert(sc_pkcs11_test_edo2_identity_key_cache_valid(&p15card,
			&private_key));
	fixture_pace_generation++;
	assert(!sc_pkcs11_test_edo2_identity_key_cache_valid(&p15card,
			&private_key));
	assert(fixture_identity_key_checks == 2); /* cached check performs no resolver I/O */
	fixture_pace_generation--;
	assert(!pkcs11_edo2_can_discover(&bootstrap, &private_key));
	rv = sc_pkcs11_test_edo2_publish_pin1_after_can(&bootstrap, &p15card);
	assert(rv == CKR_OK);
	assert(p11card.num_slots == 2);
	count = sizeof(ids) / sizeof(ids[0]);
	assert(C_GetSlotList(CK_TRUE, ids, &count) == CKR_OK);
	assert(count == 2);
	for (i = 0; i < list_size(&virtual_slots); i++) {
		slot = list_get_at(&virtual_slots, i);
		if (slot && slot->edo2_role == PKCS11_EDO2_ROLE_PIN1) {
			pin_slot_id = slot->id;
			pin_slot = slot;
		}
	}
	assert(pin_slot_id != (CK_SLOT_ID)-1);
	for (i = 0; i < count; i++)
		pin_slot_visible |= ids[i] == pin_slot_id;
	assert(pin_slot_visible);
	assert(C_GetTokenInfo(pin_slot_id, &token_info) == CKR_OK);
	assert(token_info.ulMinPinLen == 4 && token_info.ulMaxPinLen == 4);
	assert(memcmp(token_info.label, "e-Dowod SSCD (PIN1)",
			strlen("e-Dowod SSCD (PIN1)")) == 0);
	assert(pin_slot && pin_slot->edo2_pace_generation == fixture_pace_generation);
	assert(pin_slot->edo2_pin1_generation == 0 && pin_slot->login_user == -1);
	expect_slot_count(2); /* repeated enumeration must not publish a duplicate */
	assert(p11card.num_slots == 2);
	/* Configured PACE consumes the logical CAN token while preserving the
	 * physical reader slot. C_GetSlotInfo must not resurrect it as present. */
	bootstrap.edo2_bootstrap_hidden = 1;
	bootstrap.slot_info.flags &= ~CKF_TOKEN_PRESENT;
	memset(&bootstrap.token_info, 0, sizeof(bootstrap.token_info));
	bootstrap.slot_state_expires = 0;
	slotinfo_detect_mock = true;
	assert(C_GetSlotInfo(bootstrap.id, &slot_info) == CKR_OK);
	slotinfo_detect_mock = false;
	assert(!(slot_info.flags & CKF_TOKEN_PRESENT));
	assert(C_GetTokenInfo(bootstrap.id, &token_info) == CKR_TOKEN_NOT_PRESENT);
	{
		CK_ULONG mechanism_count = 0;
		assert(C_GetMechanismList(bootstrap.id, NULL, &mechanism_count) ==
				CKR_TOKEN_NOT_PRESENT);
		assert(C_GetMechanismInfo(bootstrap.id, CKM_ECDSA, &mechanism_info) ==
				CKR_TOKEN_NOT_PRESENT);
	}
	/* C_GetSlotList(tokenPresent=true) filters through the same TOKEN_PRESENT
	 * slot flag asserted absent above. */
	/* Exercise the production private-key wrapper creation and slot filter:
	 * the uniquely resolved identity key is retained in framework data, never
	 * attached to CAN, and attached to PIN1 only through matching auth_id. */
	for (i = 0; i < list_size(&virtual_slots); i++) {
		slot = list_get_at(&virtual_slots, i);
		if (slot && slot->edo2_role == PKCS11_EDO2_ROLE_PIN1)
			pin_slot_id = slot->id;
	}
	assert(pin_slot_id != (CK_SLOT_ID)-1);
	assert(pkcs11_edo2_can_discover(list_get_at(&virtual_slots, 1),
			&private_key));
	{
		for (i = 0; i < list_size(&virtual_slots); i++) {
			slot = list_get_at(&virtual_slots, i);
			if (slot && slot->edo2_role == PKCS11_EDO2_ROLE_PIN1)
				pin_slot = slot;
		}
		assert(pin_slot);
		/* After automatic or manual PACE, public certificate objects are
		 * available in the unauthenticated PIN1 token. PIN1 login is required
		 * only for private-key visibility and signing. */
		bootstrap.edo2_pace_generation = fixture_pace_generation;
		assert(pkcs11_edo2_can_discover(&bootstrap, &public_certificate));
		assert(pkcs11_edo2_object_visible(&bootstrap,
				&public_certificate_wrapper));
		assert(pkcs11_edo2_can_discover(pin_slot, &public_certificate));
		assert(pkcs11_edo2_object_visible(pin_slot,
				&public_certificate_wrapper));
		/* Exercise the public PKCS#11 finder itself against a synthetic public
		 * certificate wrapper shared by both logical slots. The CAN session is
		 * post-PACE; PIN1 remains public and must not see token objects yet. */
		fixture_cert.base.handle = (CK_OBJECT_HANDLE)(uintptr_t)&fixture_cert;
		assert(list_append(&bootstrap.objects, &fixture_cert.base) > 0);
		assert(list_append(&pin_slot->objects, &fixture_cert.base) > 0);
		bootstrap.edo2_pace_generation = fixture_pace_generation;
		bootstrap.login_user = CKU_USER;
		bootstrap.token_info.flags |= CKF_LOGIN_REQUIRED;
		pin_slot->login_user = -1;
		pin_slot->token_info.flags |= CKF_LOGIN_REQUIRED;
		assert(list_init(&sessions) == 0);
		assert(list_attributes_seeker(&sessions, session_seeker) == 0);
		/* The remaining object-finder assertions exercise the pre-PACE CAN
		 * token scenario; restore that explicit fixture after the post-PACE
		 * hidden-token API checks above. */
		bootstrap.edo2_bootstrap_hidden = 0;
		bootstrap.slot_info.flags |= CKF_TOKEN_PRESENT;
		assert(C_OpenSession(pin_slot_id, CKF_SERIAL_SESSION, NULL, NULL,
				&find_session) == CKR_OK);
		assert(C_OpenSession(bootstrap.id, CKF_SERIAL_SESSION, NULL, NULL,
				&can_find_session) == CKR_OK);
		assert(C_FindObjectsInit(can_find_session, &find_certificate,
				1) == CKR_OK);
		assert(C_FindObjects(can_find_session, &certificate_handle, 1,
				&found) == CKR_OK && found == 1);
		assert(C_FindObjectsFinal(can_find_session) == CKR_OK);
		assert(C_GetAttributeValue(can_find_session, certificate_handle,
				certificate_attributes,
				sizeof(certificate_attributes) / sizeof(certificate_attributes[0])) == CKR_OK);
		assert(certificate_class == CKO_CERTIFICATE &&
				certificate_private == CK_FALSE &&
				memcmp(certificate_id, fixture_cert.id, sizeof(certificate_id)) == 0);
		assert(C_FindObjectsInit(find_session, &find_certificate, 1) == CKR_OK);
		assert(C_FindObjects(find_session, &certificate_handle, 1,
				&found) == CKR_OK && found == 1);
		assert(C_FindObjectsFinal(find_session) == CKR_OK);
		bootstrap.login_user = -1;
		bootstrap.edo2_pace_generation = 0;
		assert(C_CloseSession(can_find_session) == CKR_OK);
		assert(sc_pkcs11_test_edo2_slot_has_p15_object(pin_slot,
				&private_key));
		/* A second post-CAN publication exercises existing-slot refresh and
		 * must not duplicate the private wrapper. */
		assert(sc_pkcs11_test_edo2_publish_pin1_after_can(&bootstrap,
				&p15card) == CKR_OK);
		assert(sc_pkcs11_test_edo2_slot_has_p15_object(pin_slot, &private_key));
		assert(!sc_pkcs11_test_edo2_slot_has_p15_object(&bootstrap,
				&private_key));
	}
	assert(C_FindObjectsInit(find_session, &find_private_key, 1) == CKR_OK);
	assert(C_FindObjects(find_session, &found_handle, 1, &found) == CKR_OK);
	assert(found == 0); /* CKA_PRIVATE is hidden before PIN1 login. */
	assert(C_FindObjectsFinal(find_session) == CKR_OK);
	slot = NULL;
	for (i = 0; i < list_size(&virtual_slots); i++) {
		struct sc_pkcs11_slot *candidate = list_get_at(&virtual_slots, i);
		if (candidate && candidate->id == pin_slot_id)
			slot = candidate;
	}
	assert(slot);
	/* Real framework path, no physical transport. Failed VERIFY must
	 * relinquish the per-role transaction acquired before it. */
	p11card.framework = &framework_pkcs15;
	sc_pkcs11_conf.lock_login = 1;
	mock_login_transport = true;
	mock_verify_rc = SC_ERROR_PIN_CODE_INCORRECT;
	assert(C_Login(find_session, CKU_USER, (CK_UTF8CHAR_PTR)"xxxx", 4)
			== CKR_PIN_INCORRECT);
	assert(card.lock_count == 0 && !slot->edo2_login_lock);
	mock_verify_rc = SC_SUCCESS;
	assert(C_Login(find_session, CKU_USER, (CK_UTF8CHAR_PTR)"xxxx", 4) == CKR_OK);
	assert(card.lock_count == 1 && slot->edo2_login_lock);
	assert(C_FindObjectsInit(find_session, &find_private_key, 1) == CKR_OK);
	assert(C_FindObjects(find_session, &found_handle, 1, &found) == CKR_OK);
	assert(found == 1); /* Same real PKCS#11 object appears after auth. */
	assert(C_FindObjectsFinal(find_session) == CKR_OK);
	private_value = sign_value = CK_FALSE;
	ec_key_type = 0;
	assert(C_GetAttributeValue(find_session, found_handle, key_attributes,
			(sizeof(key_attributes) / sizeof(key_attributes[0]))) == CKR_OK);
	assert(key_attributes[0].ulValueLen == sizeof(CK_BBOOL) && private_value);
	assert(ec_key_type == CKK_EC);
	assert(sign_value); /* CKA_SIGN uses the fixture's PKCS#15 sign usage. */
	assert(key_attributes[3].ulValueLen == private_key_info.id.len);
	assert(key_id[0] == private_key_info.id.value[0]);
	{
		CK_OBJECT_HANDLE old = found_handle;
		CK_SESSION_HANDLE sibling;
		assert(C_OpenSession(pin_slot_id, CKF_SERIAL_SESSION, NULL, NULL, &sibling)
				== CKR_OK);
		assert(C_Login(sibling, CKU_USER, (CK_UTF8CHAR_PTR)"xxxx", 4)
				== CKR_USER_ALREADY_LOGGED_IN);
		assert(card.lock_count == 1);
		assert(C_FindObjectsInit(find_session, &find_private_key, 1) == CKR_OK);
		assert(C_Logout(sibling) == CKR_OK);
		assert(card.lock_count == 0 && !slot->edo2_login_lock);
		assert(C_FindObjects(find_session, &found_handle, 1, &found)
				== CKR_OPERATION_NOT_INITIALIZED);
		assert(C_GetAttributeValue(find_session, old, key_attributes, 1)
				== CKR_OBJECT_HANDLE_INVALID);
		assert(C_Login(sibling, CKU_USER, (CK_UTF8CHAR_PTR)"xxxx", 4) == CKR_OK);
		assert(C_GetAttributeValue(find_session, old, key_attributes, 1)
				== CKR_OBJECT_HANDLE_INVALID);
		assert(C_FindObjectsInit(find_session, &find_private_key, 1) == CKR_OK);
		assert(C_FindObjects(find_session, &found_handle, 1, &found) == CKR_OK);
		assert(found == 1 && found_handle != old);
		assert(C_FindObjectsFinal(find_session) == CKR_OK);
		assert(C_CloseSession(sibling) == CKR_OK && card.lock_count == 1);
	}
	assert(C_CloseSession(find_session) == CKR_OK);
	assert(card.lock_count == 0 && !slot->edo2_login_lock);
	assert(C_OpenSession(pin_slot_id, CKF_SERIAL_SESSION, NULL, NULL, &find_session)
			== CKR_OK);
	assert(C_Login(find_session, CKU_USER, (CK_UTF8CHAR_PTR)"xxxx", 4) == CKR_OK);
	reader.flags |= SC_READER_TRANSPORT_LOST;
	assert(C_FindObjectsInit(find_session, &find_private_key, 1)
			== CKR_SESSION_HANDLE_INVALID);
	assert(card.lock_count == 0 && !slot->edo2_login_lock);
	reader.flags &= ~SC_READER_TRANSPORT_LOST;
	mock_login_transport = false;
	sc_pkcs11_conf.lock_login = 0;
	p11card.framework = NULL;
	fixture_pin1_authenticated = false;
	list_destroy(&sessions);
	fixture_pace_generation = 0;
	cleanup_slots(&bootstrap);

	/* PIN2 receives only the actual personal-signature private key selected by
	 * the unique metadata graph; the key is absent from CAN and PIN1 tokens. */
	setup_slots(&bootstrap, &p11card, &reader, 1);
	fixture_personal_pin = &personal_pin;
	fixture_personal_rc = SC_SUCCESS;
	fixture_set_reference_rc = SC_SUCCESS;
	personal_pin.type = SC_PKCS15_TYPE_AUTH_PIN;
	personal_pin.data = &personal_auth;
	personal_pin.df = &aodf;
	personal_key.type = SC_PKCS15_TYPE_PRKEY_EC;
	personal_key.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	personal_key.data = &personal_key_info;
	personal_key.df = &prkdf;
	personal_key.auth_id.len = 1;
	personal_key.auth_id.value[0] = 0x32;
	personal_key_info.id.len = 1;
	personal_key_info.id.value[0] = 0x62;
	personal_key_info.key_reference = 0x03;
	personal_key_info.native = 1;
	personal_key_info.field_length = 384;
	personal_key_info.usage = SC_PKCS15_PRKEY_USAGE_NONREPUDIATION;
	fixture_personal_key = &personal_key;
	personal_auth.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	personal_auth.attrs.pin.reference = 0x82;
	personal_auth.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	personal_auth.attrs.pin.min_length = 6;
	personal_auth.attrs.pin.max_length = 6;
	personal_auth.attrs.pin.stored_length = 8;
	personal_auth.auth_id.len = 1;
	personal_auth.auth_id.value[0] = 0x32;
	fixture_pace_generation = 19;
	assert(sc_pkcs11_test_edo2_publish_pin2_after_can(&bootstrap, &p15card)
			== CKR_OK);
	assert(p11card.num_slots == 2 && list_size(&virtual_slots) == 2);
	count = sizeof(ids) / sizeof(ids[0]);
	assert(C_GetSlotList(CK_TRUE, ids, &count) == CKR_OK && count == 2);
	pin_slot = NULL;
	for (i = 0; i < list_size(&virtual_slots); i++) {
		struct sc_pkcs11_slot *candidate = list_get_at(&virtual_slots, i);
		if (candidate && candidate->edo2_role == PKCS11_EDO2_ROLE_PIN2)
			pin_slot = candidate;
	}
	assert(pin_slot && pin_slot->edo2_pace_generation == fixture_pace_generation);
	assert(pin_slot->edo2_pin1_generation == 0 &&
			pin_slot->edo2_pin2_generation == 0 && pin_slot->login_user == -1);
	assert(pkcs11_edo2_can_discover(pin_slot, &personal_key));
	assert(!pkcs11_edo2_can_discover(&bootstrap, &personal_key));
	assert(sc_pkcs11_test_edo2_slot_has_p15_object(pin_slot, &personal_key));
	assert(!sc_pkcs11_test_edo2_slot_has_p15_object(&bootstrap, &personal_key));
	assert(sc_pkcs11_test_edo2_personal_key_cache_valid(&p15card,
			&personal_key));
	assert(sc_pkcs11_test_edo2_publish_pin2_after_can(&bootstrap, &p15card)
			== CKR_OK);
	assert(p11card.num_slots == 2 && list_size(&virtual_slots) == 2);
	fixture_personal_rc = SC_ERROR_INVALID_DATA;
	/* An ambiguous graph is not exposed as a PIN2 token and does not break the
	 * already usable CAN/PIN1 path. */
	assert(sc_pkcs11_test_edo2_publish_pin2_after_can(&bootstrap, &p15card)
			== CKR_OK);
	assert(p11card.num_slots == 2);
	fixture_pace_generation = 0;
	cleanup_slots(&bootstrap);

	/* Reader-scoped PACE lifecycle. Concurrent enumerators can claim only one
	 * attempt. Success is retried only after confirmed absence; failure stays
	 * consumed, and a generic changed indication alone does not clear it. */
	setup_slots(&bootstrap, &p11card, &reader, 1);
	init_slot_info(&bootstrap.slot_info, &reader);
	{
		struct sc_pkcs11_slot *spare = list_get_at(&virtual_slots, 1);
		assert(spare != NULL && spare->edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_NOT_ATTEMPTED);
#ifdef HAVE_PTHREAD
		{
			pthread_t threads[8];
			unsigned int t;
			pace_claim_reader = &reader;
			pace_claim_winners = 0;
			for (t = 0; t < sizeof(threads) / sizeof(threads[0]); t++)
				assert(pthread_create(&threads[t], NULL,
						pace_claim_thread, NULL) == 0);
			for (t = 0; t < sizeof(threads) / sizeof(threads[0]); t++)
				assert(pthread_join(threads[t], NULL) == 0);
			assert(pace_claim_winners == 1);
		}
#else
		assert(sc_pkcs11_edo2_pace_try_begin(&reader));
		assert(!sc_pkcs11_edo2_pace_try_begin(&reader));
#endif
		assert(bootstrap.edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_IN_PROGRESS);
		assert(spare->edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_IN_PROGRESS);
		sc_pkcs11_edo2_pace_try_complete(&reader, 1, SC_SUCCESS);
		assert(bootstrap.edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_SUCCEEDED);
		assert(spare->edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_SUCCEEDED);
		assert(!sc_pkcs11_edo2_pace_try_begin(&reader)); /* repeated enumeration */

		/* A reader change without an observed absent state leaves the successful
		 * latch intact. Removal invalidates PIN1 and PACE generations. */
		bootstrap.login_user = CKU_USER;
		bootstrap.edo2_pace_generation = 9;
		bootstrap.edo2_pin1_generation = 9;
		assert(slot_token_removed(bootstrap.id) == CKR_OK);
		assert(bootstrap.edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_SUCCEEDED);
		assert(bootstrap.login_user == -1 &&
				bootstrap.edo2_pace_generation == 0 &&
				bootstrap.edo2_pin1_generation == 0);
		assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

		/* Confirmed card absence unlocks one new lifecycle after successful
		 * PACE. Reallocation on the same reader keeps the stable slot identity. */
		sc_pkcs11_edo2_pace_confirm_absence(&reader);
		assert(bootstrap.edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_NOT_ATTEMPTED);
		assert(spare->edo2_auto_pace_state ==
				SC_PKCS11_EDO2_PACE_NOT_ATTEMPTED);
		assert(slot_allocate(&slot, &p11card) == CKR_OK);
		assert(slot == &bootstrap && slot->id == 0);
		assert(sc_pkcs11_edo2_pace_try_begin(&reader));
		sc_pkcs11_edo2_pace_try_complete(&reader, 1, SC_SUCCESS);

		/* A failed configured attempt remains blocked across confirmed absence
		 * and token teardown; it must not inherit a retry after reinsertion. */
		sc_pkcs11_edo2_pace_confirm_absence(&reader);
		assert(sc_pkcs11_edo2_pace_try_begin(&reader));
		sc_pkcs11_edo2_pace_try_complete(&reader, 1,
				SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
		assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
		sc_pkcs11_edo2_pace_confirm_absence(&reader);
		assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
		assert(slot_token_removed(bootstrap.id) == CKR_OK);
		assert(!sc_pkcs11_edo2_pace_try_begin(&reader));
	}
	cleanup_slots(&bootstrap);

	/* Auto-PACE can succeed while protected discovery fails. This
	 * consumes the attempt and must never publish an authenticated slot. */
	{
		static const unsigned char aid[] = { 0xa0, 0, 0, 2, 0x47, 0x10, 1 };
		struct sc_app_info app = { 0 };
		struct { struct sc_pkcs15_object *auth_obj; } auth_slot = { &pin };

		setup_slots(&bootstrap, &p11card, &reader, 0);
		memcpy(app.aid.value, aid, sizeof(aid));
		app.aid.len = sizeof(aid);
		card.app[0] = &app;
		card.app_count = 1;
		bootstrap.fw_data = &auth_slot;
		bootstrap.login_user = -1;
		fixture_identity_rc = SC_ERROR_OBJECT_NOT_FOUND;
		(void)sc_pkcs11_test_edo2_publish_pin1_after_can(&bootstrap, &p15card);
		mock_publication_failure = true;
		assert(framework_pkcs15.post_detect(&p11card) != CKR_OK);
		assert(auto_pace_calls == 1 && ended_pace_calls == 1);
		assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
		assert(bootstrap.login_user == -1 && list_size(&virtual_slots) == 1);
		assert(framework_pkcs15.post_detect(&p11card) == CKR_OK);
		assert(auto_pace_calls == 1);
		mock_publication_failure = false;
		card.app_count = 0;
		card.app[0] = NULL;
		cleanup_slots(&bootstrap);
	}

	/* Exercise the missed PRESENT -> EMPTY -> PRESENT case through production
	 * card_detect(). The physical EMPTY edge occurs between its samples, so
	 * a generic PRESENT|CHANGED sample alone must not clear the successful PACE
	 * latch. */
	setup_slots(&bootstrap, &p11card, &reader, 0);
	bootstrap.p11card = NULL;
	bootstrap.edo2_auto_pace_state = SC_PKCS11_EDO2_PACE_SUCCEEDED;
	lifecycle_presence_samples[0] = SC_READER_CARD_PRESENT |
		SC_READER_CARD_CHANGED;
	lifecycle_presence_samples[1] = SC_READER_CARD_PRESENT;
	lifecycle_presence_count = 2;
	lifecycle_presence_index = 0;
	lifecycle_connect_count = 0;
	rv = card_detect(&reader);
	assert(rv != CKR_OK);
	assert(lifecycle_presence_index == 2);
	assert(lifecycle_connect_count == 1);
	assert(bootstrap.edo2_auto_pace_state ==
			SC_PKCS11_EDO2_PACE_SUCCEEDED);
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

	/* A distinct generation signal from the PC/SC event counter invalidates the
	 * old card/session and permits exactly one PACE attempt. */
	bootstrap.login_user = CKU_USER;
	bootstrap.edo2_pace_generation = 17;
	bootstrap.edo2_pin1_generation = 17;
	lifecycle_presence_samples[0] = SC_READER_CARD_PRESENT |
		SC_READER_CARD_CHANGED | SC_READER_CARD_GENERATION_CHANGED;
	lifecycle_presence_samples[1] = SC_READER_CARD_PRESENT;
	lifecycle_presence_count = 2;
	lifecycle_presence_index = 0;
	lifecycle_connect_count = 0;
	rv = card_detect(&reader);
	assert(rv != CKR_OK);
	assert(lifecycle_presence_index == 2 && lifecycle_connect_count == 1);
	assert(bootstrap.edo2_auto_pace_state ==
			SC_PKCS11_EDO2_PACE_NOT_ATTEMPTED);
	assert(bootstrap.login_user == -1 &&
			bootstrap.edo2_pace_generation == 0 &&
			bootstrap.edo2_pin1_generation == 0);
	assert(sc_pkcs11_edo2_pace_try_begin(&reader));
	sc_pkcs11_edo2_pace_try_complete(&reader, 1, SC_SUCCESS);
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

#ifdef HAVE_PTHREAD
	/* Competing PKCS#11 calls after the generation reset still claim only one
	 * automatic PACE attempt under the module lock. */
	{
		pthread_t threads[8];
		unsigned int t;
		sc_pkcs11_edo2_pace_confirm_generation(&reader);
		pace_claim_reader = &reader;
		pace_claim_winners = 0;
		for (t = 0; t < sizeof(threads) / sizeof(threads[0]); t++)
			assert(pthread_create(&threads[t], NULL,
					pace_claim_thread, NULL) == 0);
		for (t = 0; t < sizeof(threads) / sizeof(threads[0]); t++)
			assert(pthread_join(threads[t], NULL) == 0);
		assert(pace_claim_winners == 1);
	}
#endif

	/* A generation event never clears a failed PACE latch. */
	sc_pkcs11_edo2_pace_try_complete(&reader, 1,
			SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	lifecycle_presence_samples[0] = SC_READER_CARD_PRESENT |
		SC_READER_CARD_CHANGED | SC_READER_CARD_GENERATION_CHANGED;
	lifecycle_presence_samples[1] = SC_READER_CARD_PRESENT;
	lifecycle_presence_count = 2;
	lifecycle_presence_index = 0;
	lifecycle_connect_count = 0;
	rv = card_detect(&reader);
	assert(rv != CKR_OK);
	assert(lifecycle_presence_index == 2 && lifecycle_connect_count == 1);
	assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

	/* A stale completion and a reset cannot clear FAILED. */
	sc_pkcs11_edo2_pace_try_complete(&reader, 1, SC_SUCCESS);
	reader.flags |= SC_READER_CARD_RESET_CONFIRMED;
	lifecycle_presence_samples[0] = SC_READER_CARD_PRESENT;
	lifecycle_presence_samples[1] = SC_READER_CARD_PRESENT;
	lifecycle_presence_count = 2;
	lifecycle_presence_index = 0;
	assert(card_detect(&reader) != CKR_OK);
	assert(lifecycle_presence_index == 2);
	assert(!(reader.flags & SC_READER_CARD_RESET_CONFIRMED));
	assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

	/* Independent fixture: previous auto-PACE succeeded. Losing the PC/SC
	 * context or seeing an error cannot rearm it, even with the card present. */
	bootstrap.edo2_auto_pace_state = SC_PKCS11_EDO2_PACE_SUCCEEDED;
	reader.flags |= SC_READER_TRANSPORT_LOST | SC_READER_CARD_RESET_CONFIRMED;
	lifecycle_presence_index = 0;
	assert(card_detect(&reader) != CKR_OK);
	assert(lifecycle_presence_index == 2);
	assert(!(reader.flags & SC_READER_TRANSPORT_LOST));
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

	/* A confirmed reset rearms once without a sampled EMPTY. */
	reader.flags |= SC_READER_CARD_RESET_CONFIRMED;
	lifecycle_presence_index = 0;
	assert(card_detect(&reader) != CKR_OK);
	assert(lifecycle_presence_index == 2);
	assert(sc_pkcs11_edo2_pace_try_begin(&reader));
	sc_pkcs11_edo2_pace_try_complete(&reader, 1, SC_SUCCESS);
	assert(!(reader.flags & SC_READER_CARD_RESET_CONFIRMED));
	lifecycle_presence_index = 0;
	lifecycle_presence_count = 1;
	assert(card_detect(&reader) != CKR_OK);
	assert(lifecycle_presence_index == 1);
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

	lifecycle_presence_samples[0] = SC_ERROR_READER_DETACHED;
	lifecycle_presence_count = 1;
	lifecycle_presence_index = 0;
	assert(card_detect(&reader) != CKR_OK);
	assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_SUCCEEDED);

	for (unsigned int pass = 0; pass < 2; pass++) {
		reader.flags |= SC_READER_REMOVAL_CONFIRMED;
		lifecycle_presence_samples[0] = SC_READER_CARD_PRESENT |
			SC_READER_REMOVAL_CONFIRMED;
		lifecycle_presence_samples[1] = SC_READER_CARD_PRESENT;
		lifecycle_presence_count = 2;
		lifecycle_presence_index = 0;
		lifecycle_connect_count = 0;
		assert(card_detect(&reader) != CKR_OK);
		assert(lifecycle_presence_index == 2 && lifecycle_connect_count == 1);
		assert(!(reader.flags & SC_READER_REMOVAL_CONFIRMED));
		if (pass == 0) {
			assert(sc_pkcs11_edo2_pace_try_begin(&reader));
			assert(!sc_pkcs11_edo2_pace_try_begin(&reader));
			sc_pkcs11_edo2_pace_try_complete(&reader, 1,
					SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
		} else {
			assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
			assert(!sc_pkcs11_edo2_pace_try_begin(&reader));
		}
	}

	/* A direct EMPTY observation through card_detect() clears a successful
	 * latch; the same observation must never clear a failed-PACE latch. */
	bootstrap.edo2_auto_pace_state = SC_PKCS11_EDO2_PACE_SUCCEEDED;
	lifecycle_presence_samples[0] = 0;
	lifecycle_presence_count = 1;
	lifecycle_presence_index = 0;
	assert(card_detect(&reader) == CKR_TOKEN_NOT_PRESENT);
	assert(bootstrap.edo2_auto_pace_state ==
			SC_PKCS11_EDO2_PACE_NOT_ATTEMPTED);
	assert(sc_pkcs11_edo2_pace_try_begin(&reader));
	sc_pkcs11_edo2_pace_try_complete(&reader, 1,
			SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	lifecycle_presence_index = 0;
	assert(card_detect(&reader) == CKR_TOKEN_NOT_PRESENT);
	assert(bootstrap.edo2_auto_pace_state == SC_PKCS11_EDO2_PACE_FAILED);
	assert(!sc_pkcs11_edo2_pace_try_begin(&reader));

	/* NSS/Okular needs CKA_EC_PARAMS to resolve an EC private key by its
	 * selected certificate nickname. Reproduce the post-PACE PIN2 wrapper,
	 * where the certificate is linked by PKCS#15 ID but the cached pointer
	 * association was absent when the key was dynamically published. */
	{
		static const unsigned char expected_p384_params[] = {
			0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22
		};
		unsigned char params[sizeof(expected_p384_params)] = { 0 };
		CK_ATTRIBUTE attr = { CKA_EC_PARAMS, NULL_PTR, 0 };

		rv = sc_pkcs11_test_private_ec_params_by_id(&attr, 0);
		assert(rv == CKR_OK && attr.ulValueLen == sizeof(expected_p384_params));
		attr.pValue = params;
		attr.ulValueLen = sizeof(params);
		rv = sc_pkcs11_test_private_ec_params_by_id(&attr, 0);
		assert(rv == CKR_OK && attr.ulValueLen == sizeof(params));
		assert(memcmp(params, expected_p384_params, sizeof(params)) == 0);
		attr.pValue = params;
		attr.ulValueLen = sizeof(params);
		assert(sc_pkcs11_test_private_ec_params_by_id(&attr, 1) ==
				CKR_ATTRIBUTE_TYPE_INVALID);
	}
	cleanup_slots(&bootstrap);

#ifdef HAVE_PTHREAD
	assert(sc_pkcs11_lock() == CKR_OK);
	sc_pkcs11_free_lock();
#endif
	context = NULL;
#if defined(HAVE_PTHREAD) && defined(PKCS11_THREAD_LOCKING) && defined(PCSCLITE_GOOD)
	check_wait_finalize();
#endif
	puts("production eDO2 PKCS#11 lifecycle: PASS (PIN1 publication, counter generation, missed-edge handling, single retry, concurrent enumeration, FAILED latch)");
	return 0;
}
