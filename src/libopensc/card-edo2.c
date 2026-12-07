/*
 * Experimental driver for Polish e-Dowod 2.1
 * Based on the OpenSC ISO7816 and eDO drivers.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "libopensc/internal.h"
#include "libopensc/opensc.h"
#include "libopensc/card-edo2.h"
#include "libopensc/asn1.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif

#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
#include "libopensc/pace.h"
#include "libopensc/sm.h"
#include "libopensc/log.h"
#include "reader-tr03119.h"
#include "sm/sm-eac.h"

/* Only fixed formats and redacted fields from the event sites enter this
 * channel. Each datagram carries one complete record. */
static void sc_edo2_cache_diag_emit(const char *event, const char *format, ...)
{
#if defined(MSG_DONTWAIT) && defined(MSG_NOSIGNAL)
	const char *value = getenv("OPENSC_EDO2_CACHE_DIAG_FD");
	char detail[160], record[256], *end;
	int saved_errno, length;
	long fd;
	va_list args;

	if (!value || *value < '0' || *value > '9')
		return;
	saved_errno = errno;
	errno = 0;
	fd = strtol(value, &end, 10);
	if (!errno && !*end && fd >= 0 && fd <= INT_MAX) {
		va_start(args, format);
		length = vsnprintf(detail, sizeof(detail), format, args);
		va_end(args);
		if (length >= 0 && (size_t)length < sizeof(detail)) {
			length = snprintf(record, sizeof(record),
					"eDO2 cache event=%s %s\n", event, detail);
			if (length > 0 && (size_t)length < sizeof(record))
				(void)send((int)fd, record, (size_t)length,
						MSG_DONTWAIT | MSG_NOSIGNAL);
		}
	}
	errno = saved_errno;
#else
	(void)event;
	(void)format;
#endif
}

struct edo2_drv_data {
	uint64_t pace_generation;
	sc_reader_t *pace_reader;
	uint64_t pin1_authenticated_generation;
	uint64_t pin2_authenticated_generation;
	uint64_t selected_app_generation;
	sc_reader_t *selected_app_reader;
	u8 selected_app_aid[SC_MAX_AID_SIZE];
	size_t selected_app_aid_len;
	int pin1_reference;
	int pin2_reference;
	int identity_key_reference;
	int personal_key_reference;
	int pin1_tries_left;
	int pin2_tries_left;
	uint64_t pending_sign_pace_generation;
	sc_reader_t *pending_sign_reader;
	u8 pending_sign_key_reference;
	unsigned long pending_sign_algorithm_flags;
	int pending_sign_pin2;
	int pending_sign_valid;
	int pace_established;
	int pace_state_unknown;
	int pace_reader_managed;
	/* A configured-CAN failure is latched for this card handle. Rescanning or
	 * resetting the transport must not silently spend another CAN attempt. */
	int auto_pace_failed;
	int auto_pace_error;
	u8 last_select_sw1;
	u8 last_select_sw2;
	int last_select_status_valid;
};

static void edo2_clear_pending_sign(struct edo2_drv_data *drv_data)
{
	if (!drv_data)
		return;
	drv_data->pending_sign_pace_generation = 0;
	drv_data->pending_sign_reader = NULL;
	drv_data->pending_sign_key_reference = 0;
	drv_data->pending_sign_algorithm_flags = 0;
	drv_data->pending_sign_pin2 = 0;
	drv_data->pending_sign_valid = 0;
}

static void edo2_invalidate_selected_app(struct edo2_drv_data *drv_data,
		struct sc_context *ctx, const char *caller, const char *reason)
{
	int valid_before;

	if (!drv_data)
		return;
	valid_before = drv_data->selected_app_generation != 0 &&
			drv_data->selected_app_reader != NULL &&
			drv_data->selected_app_aid_len != 0;
	sc_log(ctx,
		"eDO2 SELECT cache: INVALIDATE valid_before=%d caller=%s reason=%s",
		valid_before, caller ? caller : "unknown",
		reason ? reason : "unspecified");
	sc_edo2_cache_diag_emit("INVALIDATE", "valid_before=%d caller=%s reason=%s",
			valid_before, caller ? caller : "unknown",
			reason ? reason : "unspecified");
	edo2_clear_pending_sign(drv_data);
	sc_mem_clear(drv_data->selected_app_aid,
		sizeof(drv_data->selected_app_aid));
	drv_data->selected_app_aid_len = 0;
	drv_data->selected_app_generation = 0;
	drv_data->selected_app_reader = NULL;
}

static void edo2_save_select_status(sc_card_t *card, const sc_apdu_t *apdu,
		int transport_result)
{
	struct edo2_drv_data *data = card ? card->drv_data : NULL;
	if (!data)
		return;
	/* A physical SELECT by name (including the current AID), SELECT MF,
	 * or an uncertain SELECT exchange invalidates both SSCD permissions.
	 * A cache hit never reaches this transport completion hook. */
	if (transport_result != SC_SUCCESS || (apdu &&
			(apdu->p1 == 0x04 || (apdu->p1 == 0x00 && apdu->datalen == 0)))) {
		data->pin1_authenticated_generation = 0;
		data->pin2_authenticated_generation = 0;
	}
	data->last_select_status_valid = transport_result == SC_SUCCESS &&
			apdu && apdu->sw1 != 0;
	if (data->last_select_status_valid) {
		data->last_select_sw1 = apdu->sw1;
		data->last_select_sw2 = apdu->sw2;
	}
}

/* sc_pin_cmd() suppresses callback logging while secret input is live.
 * Temporarily enable only for constant, redacted stage markers; OpenPACE and
 * APDU internals remain suppressed throughout the callback. */
#define EDO2_SAFE_DIAG(card, ...) do { \
	int edo2_saved_debug = (card)->ctx->debug; \
	if (edo2_saved_debug < SC_LOG_DEBUG_NORMAL) \
		(card)->ctx->debug = SC_LOG_DEBUG_NORMAL; \
	sc_log((card)->ctx, __VA_ARGS__); \
	(card)->ctx->debug = edo2_saved_debug; \
} while (0)

/* Historical software-PACE path, preserved from the successful source
 * snapshot. EF.CardAccess belongs to MF; do not replace this with SFI READ. */
#define EDO2_MAX_CARDACCESS_SIZE 0x8000u

static int edo2_read_cardaccess(sc_card_t *card, u8 **data, size_t *data_len)
{
	static const u8 cardaccess_fid[] = { 0x01, 0x1C };
	sc_path_t path;
	sc_file_t *file = NULL;
	u8 *buf = NULL;
	size_t read_size;
	int r;

	if (!card || !data || !data_len)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (!card->drv_data)
		return SC_ERROR_INVALID_ARGUMENTS;

	*data = NULL;
	*data_len = 0;
	r = sc_path_set(&path, SC_PATH_TYPE_FILE_ID, cardaccess_fid,
			sizeof(cardaccess_fid), 0, 0);
	if (r != SC_SUCCESS)
		return r;

	EDO2_SAFE_DIAG(card, "eDO2 automatic PACE stage=select-mf begin");
	((struct edo2_drv_data *)card->drv_data)->last_select_sw1 = 0;
	((struct edo2_drv_data *)card->drv_data)->last_select_sw2 = 0;
	r = sc_select_file(card, sc_get_mf_path(), NULL);
	EDO2_SAFE_DIAG(card,
		"eDO2 automatic PACE stage=select-mf result=%d sw=%02x%02x",
		r, ((struct edo2_drv_data *)card->drv_data)->last_select_sw1,
		((struct edo2_drv_data *)card->drv_data)->last_select_sw2);
	if (r != SC_SUCCESS)
		goto out;

	EDO2_SAFE_DIAG(card, "eDO2 automatic PACE stage=select-cardaccess begin");
	((struct edo2_drv_data *)card->drv_data)->last_select_sw1 = 0;
	((struct edo2_drv_data *)card->drv_data)->last_select_sw2 = 0;
	r = sc_select_file(card, &path, &file);
	EDO2_SAFE_DIAG(card,
		"eDO2 automatic PACE stage=select-cardaccess result=%d sw=%02x%02x",
		r, ((struct edo2_drv_data *)card->drv_data)->last_select_sw1,
		((struct edo2_drv_data *)card->drv_data)->last_select_sw2);
	if (r != SC_SUCCESS)
		goto out;

	read_size = file->size ? file->size : EDO2_MAX_CARDACCESS_SIZE;
	if (read_size > EDO2_MAX_CARDACCESS_SIZE) {
		r = SC_ERROR_WRONG_LENGTH;
		goto out;
	}
	buf = malloc(read_size);
	if (!buf) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	EDO2_SAFE_DIAG(card, "eDO2 PACE stage: reading EF.CardAccess from offset zero");
	r = sc_read_binary(card, 0, buf, read_size, NULL);
	if (r < 0)
		goto out;
	if (r == 0 || (file->size && (size_t)r != file->size)) {
		r = SC_ERROR_INVALID_DATA;
		goto out;
	}

	*data = buf;
	*data_len = (size_t)r;
	buf = NULL;
	r = SC_SUCCESS;
out:
	free(buf);
	if (file)
		sc_file_free(file);
	EDO2_SAFE_DIAG(card, "eDO2 PACE stage: EF.CardAccess helper returned %d", r);
	return r;
}

static void edo2_clear_pace_state(sc_card_t *card)
{
	struct edo2_drv_data *drv_data;

	if (!card)
		return;
	drv_data = card->drv_data;
	if (drv_data) {
		sc_edo2_clear_pace_state(&drv_data->pace_established,
				&drv_data->pace_state_unknown,
				&drv_data->pace_reader_managed, NULL);
		drv_data->pace_reader = NULL;
		drv_data->pin1_authenticated_generation = 0;
		drv_data->pin2_authenticated_generation = 0;
		drv_data->pin1_reference = 0;
		drv_data->pin2_reference = 0;
		drv_data->identity_key_reference = 0;
		drv_data->personal_key_reference = 0;
		drv_data->pin1_tries_left = -1;
		drv_data->pin2_tries_left = -1;
		edo2_invalidate_selected_app(drv_data, card->ctx,
				"sc_edo2_clear_pace_state", "card-reset-or-state-clear");
	}
	sc_edo2_clear_pace_state(NULL, NULL, NULL, &card->sm_ctx.sm_flags);
}

#endif

int sc_edo2_pace_is_established(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *drv_data;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->drv_data)
		return 0;
	drv_data = card->drv_data;
	if (!drv_data->pace_established || drv_data->pace_state_unknown ||
			!card->reader || drv_data->pace_reader != card->reader ||
			(card->sm_ctx.sm_flags & SC_SM_FLAGS_FAILED))
		return 0;
	if (drv_data->pace_reader_managed)
		return 1;
	return card->sm_ctx.sm_mode == SM_MODE_TRANSMIT &&
			(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED)) ==
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED);
#else
	(void)card;
	return 0;
#endif
}

int sc_edo2_selected_aid_is_current(struct sc_card *card,
		const unsigned char *aid, size_t aid_len)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	const struct edo2_drv_data *data;
	uint64_t generation;
	int cache_valid, aid_matches, reader_matches, generation_matches;
	int cache_hit;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || !aid || !aid_len ||
			aid_len > SC_MAX_AID_SIZE || !sc_edo2_pace_is_established(card))
		return 0;
	/* eDO2 signing and PIN1 require software PACE with mandatory fail-closed
	 * SM. Do not let a reader-managed or stale channel make a selection cache
	 * eligible for the signing path. */
	if (card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
			(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return 0;
	data = card->drv_data;
	generation = sc_edo2_pace_generation(card);
	cache_valid = data && generation && data->selected_app_generation != 0 &&
			data->selected_app_aid_len != 0 && data->selected_app_reader != NULL;
	aid_matches = cache_valid && data->selected_app_aid_len == aid_len &&
			memcmp(data->selected_app_aid, aid, aid_len) == 0;
	reader_matches = cache_valid && data->selected_app_reader == card->reader;
	generation_matches = cache_valid &&
			data->selected_app_generation == generation;
	cache_hit = data && generation &&
			data->selected_app_generation == generation &&
			data->selected_app_reader == card->reader &&
			data->selected_app_aid_len == aid_len &&
			memcmp(data->selected_app_aid, aid, aid_len) == 0;
	sc_log(card->ctx,
		"eDO2 SELECT cache: valid=%d aid_match=%d reader_match=%d pace_generation_match=%d result=%s",
		cache_valid, aid_matches, reader_matches, generation_matches,
		cache_hit ? "HIT" : "MISS");
	sc_edo2_cache_diag_emit(cache_hit ? "HIT" : "MISS",
			"valid=%d aid_match=%d reader_match=%d pace_generation_match=%d",
			cache_valid, aid_matches, reader_matches, generation_matches);
	return cache_hit;
#else
	(void)card;
	(void)aid;
	(void)aid_len;
	return 0;
#endif
}

int sc_edo2_select_sdo_application_if_needed(struct sc_card *card,
		const sc_path_t *path)
{
	struct edo2_drv_data *data;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || !path ||
			path->type != SC_PATH_TYPE_PATH || path->len != 0 ||
			path->aid.len == 0 || path->aid.len > SC_MAX_AID_SIZE)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (!sc_edo2_pace_is_established(card) || !card->drv_data)
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	data = card->drv_data;
	if (data->pace_reader_managed || card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
			(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	if (sc_edo2_selected_aid_is_current(card, path->aid.value,
			path->aid.len))
		return SC_SUCCESS;
	sc_log(card->ctx, "eDO2 SELECT transport: BEGIN caller=sc_edo2_select_sdo_application_if_needed");
	{
		data->last_select_status_valid = 0;
		int r = sc_select_file(card, path, NULL);
		if (data->last_select_status_valid)
			sc_log(card->ctx,
				"eDO2 SELECT transport: END result=%d sw=%02X%02X",
				r, data->last_select_sw1, data->last_select_sw2);
		else
			sc_log(card->ctx,
				"eDO2 SELECT transport: END result=%d sw=unavailable", r);
		return r;
	}
}

uint64_t sc_edo2_pace_generation(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	if (sc_edo2_pace_is_established(card) &&
			!(card->sm_ctx.sm_flags & SC_SM_FLAGS_FAILED)) {
		const struct edo2_drv_data *data = card->drv_data;
		return data->pace_generation;
	}
#else
	(void)card;
#endif
	return 0;
}

int sc_edo2_set_pin1_reference(struct sc_card *card, unsigned int reference)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *data;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || reference == 0 ||
		reference > 0xff || reference == PACE_PIN_ID_CAN ||
		!sc_edo2_pace_is_established(card))
		return SC_ERROR_INVALID_ARGUMENTS;
	data = card->drv_data;
	if (!data || data->pace_reader_managed ||
		card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
		(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
			SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	if ((data->pin1_reference && data->pin1_reference != (int)reference) ||
		(data->pin2_reference && data->pin2_reference == (int)reference))
		return SC_ERROR_INVALID_DATA;
	data->pin1_reference = (int)reference;
	data->pin1_tries_left = -1;
	return SC_SUCCESS;
#else
	(void)card;
	(void)reference;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

int sc_edo2_set_pin2_reference(struct sc_card *card, unsigned int reference)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *data;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || reference == 0 ||
		reference > 0xff || reference == PACE_PIN_ID_CAN ||
		!sc_edo2_pace_is_established(card))
		return SC_ERROR_INVALID_ARGUMENTS;
	data = card->drv_data;
	if (!data || data->pace_reader_managed ||
		card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
		(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
			SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	if ((data->pin2_reference && data->pin2_reference != (int)reference) ||
		(data->pin1_reference && data->pin1_reference == (int)reference))
		return SC_ERROR_INVALID_DATA;
	data->pin2_reference = (int)reference;
	data->pin2_tries_left = -1;
	return SC_SUCCESS;
#else
	(void)card;
	(void)reference;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

static int edo2_set_signing_key_reference(struct sc_card *card,
		unsigned int reference, int personal)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *data;
	int *target, *other;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || reference == 0 ||
		reference > 0x7f || !sc_edo2_pace_is_established(card))
		return SC_ERROR_INVALID_ARGUMENTS;
	data = card->drv_data;
	if (!data || data->pace_reader_managed ||
		card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
		(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
			SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
		(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	target = personal ? &data->personal_key_reference :
		&data->identity_key_reference;
	other = personal ? &data->identity_key_reference :
		&data->personal_key_reference;
	if ((*target && *target != (int)reference) ||
		(*other && *other == (int)reference))
		return SC_ERROR_INVALID_DATA;
	*target = (int)reference;
	return SC_SUCCESS;
#else
	(void)card;
	(void)reference;
	(void)personal;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

int sc_edo2_set_identity_key_reference(struct sc_card *card,
		unsigned int reference)
{
	return edo2_set_signing_key_reference(card, reference, 0);
}

int sc_edo2_set_personal_key_reference(struct sc_card *card,
		unsigned int reference)
{
	return edo2_set_signing_key_reference(card, reference, 1);
}

int sc_edo2_pin1_is_authenticated(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	const struct edo2_drv_data *data;
	uint64_t generation = sc_edo2_pace_generation(card);

	if (!generation || !card || !card->drv_data)
		return 0;
	data = card->drv_data;
	return data->pin1_authenticated_generation == generation;
#else
	(void)card;
	return 0;
#endif
}

void sc_edo2_clear_pin1_authentication(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *data;
	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->drv_data)
		return;
	data = card->drv_data;
	data->pin1_authenticated_generation = 0;
	data->pin1_tries_left = -1;
#else
	(void)card;
#endif
}

int sc_edo2_pin2_is_authenticated(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	const struct edo2_drv_data *data;
	uint64_t generation = sc_edo2_pace_generation(card);

	if (!generation || !card || !card->drv_data)
		return 0;
	data = card->drv_data;
	return data->pin2_authenticated_generation == generation;
#else
	(void)card;
	return 0;
#endif
}

void sc_edo2_clear_pin2_authentication(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *data;
	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->drv_data)
		return;
	data = card->drv_data;
	data->pin2_authenticated_generation = 0;
	data->pin2_tries_left = -1;
#else
	(void)card;
#endif
}

void sc_edo2_end_pace(struct sc_card *card)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	struct edo2_drv_data *data;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->drv_data)
		return;
	data = card->drv_data;
	if (!data->pace_established)
		return;
	edo2_invalidate_selected_app(data, card->ctx, "sc_edo2_end_pace",
			"pace-ended");
	data->pace_established = 0;
	data->pace_reader = NULL;
	data->pace_state_unknown = 1;
	data->pace_reader_managed = 0;
	data->pin1_authenticated_generation = 0;
	data->pin2_authenticated_generation = 0;
	data->pin1_reference = 0;
	data->pin2_reference = 0;
	data->identity_key_reference = 0;
	data->personal_key_reference = 0;
	card->sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED |
		SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAILED;
	/* Clear local keys. Only a card reset can establish a fresh context. */
	sc_sm_stop(card);
#else
	(void)card;
#endif
}

static int edo2_auto_pace_from_config(struct sc_card *card, int *configured,
		const struct sc_app_info *app_info)
{
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	scconf_block *block;
	const char *configured_can;
	const char *configured_reader;
	unsigned char *can = NULL;
	size_t can_len;
	struct sc_pin_cmd_data pin_data;
	struct edo2_drv_data *drv_data;
	int r, locked = 0;
	sc_path_t select_path;

	if (configured)
		*configured = 0;
	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->ctx)
		return SC_ERROR_INVALID_ARGUMENTS;
	block = sc_get_conf_block(card->ctx, "card_driver", "edo2", 1);
	configured_can = block ? scconf_get_str(block, "can", NULL) : NULL;
	if (!configured_can)
		return SC_SUCCESS;
	/* CAN is a credential, not a card selector. Require an exact reader name
	 * so a global eDO2 CAN is never tried against every connected card. */
	configured_reader = block ? scconf_get_str(block, "reader", NULL) : NULL;
	if (!configured_reader || !card->reader || !card->reader->name ||
			strcmp(configured_reader, card->reader->name) != 0)
		return SC_SUCCESS;
	if (configured)
		*configured = 1;

	if (!card->drv_data)
		return SC_ERROR_INVALID_ARGUMENTS;
	drv_data = card->drv_data;
	/* Keep the original helper's idempotent manual behavior unchanged. */
	if (!app_info && sc_edo2_pace_is_established(card))
		return SC_SUCCESS;
	if (drv_data->auto_pace_failed)
		return drv_data->auto_pace_error ? drv_data->auto_pace_error :
			SC_ERROR_CARD_RESET_REQUIRED;

	can_len = strlen(configured_can);
	if (can_len != 6 || sc_edo2_validate_can(
			(const unsigned char *)configured_can, can_len) != SC_SUCCESS) {
		drv_data->auto_pace_failed = 1;
		drv_data->auto_pace_error = SC_ERROR_INVALID_ARGUMENTS;
		return drv_data->auto_pace_error;
	}
	if (app_info) {
		static const u8 emrtd_aid[] = {
			0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01
		};
		if (app_info->aid.len != sizeof(emrtd_aid) ||
				memcmp(app_info->aid.value, emrtd_aid,
					sizeof(emrtd_aid)) != 0 ||
				app_info->path.type != SC_PATH_TYPE_DF_NAME ||
				app_info->path.len != sizeof(emrtd_aid) ||
				memcmp(app_info->path.value, emrtd_aid,
					sizeof(emrtd_aid)) != 0) {
			drv_data->auto_pace_failed = 1;
			drv_data->auto_pace_error = SC_ERROR_INVALID_DATA;
			return drv_data->auto_pace_error;
		}
	}
	if (sc_edo2_pace_is_established(card))
		return SC_SUCCESS;
	can = sc_mem_secure_alloc(can_len);
	if (!can)
		return SC_ERROR_OUT_OF_MEMORY;
	memcpy(can, configured_can, can_len);
	memset(&pin_data, 0, sizeof(pin_data));
	pin_data.cmd = SC_PIN_CMD_VERIFY;
	pin_data.pin_type = SC_AC_CHV;
	pin_data.pin_reference = PACE_PIN_ID_CAN;
	pin_data.pin1.data = can;
	pin_data.pin1.len = can_len;
	pin_data.pin1.min_length = can_len;
	pin_data.pin1.max_length = can_len;
	if (app_info) {
		/* Keep one reader transaction from application selection through the
		 * callback's MF/CardAccess selection, read and PACE exchange. The
		 * nested APDU locks only adjust card->lock_count. */
		r = sc_lock(card);
		if (r != SC_SUCCESS)
			goto out;
		locked = 1;
		select_path = app_info->path;
		EDO2_SAFE_DIAG(card,
			"eDO2 automatic PACE stage=select-emrtd begin");
		drv_data->last_select_sw1 = drv_data->last_select_sw2 = 0;
		r = sc_select_file(card, &select_path, NULL);
		EDO2_SAFE_DIAG(card,
			"eDO2 automatic PACE stage=select-emrtd result=%d sw=%02x%02x",
			r, drv_data->last_select_sw1, drv_data->last_select_sw2);
		if (r != SC_SUCCESS) {
			drv_data->auto_pace_failed = 1;
			drv_data->auto_pace_error = r;
			goto out;
		}
	}
	/* No secret bytes, configuration values, or APDU payloads are logged here. */
	EDO2_SAFE_DIAG(card, "eDO2 automatic PACE begin (configured CAN)");
	r = sc_pin_cmd(card, &pin_data, NULL);
	EDO2_SAFE_DIAG(card, "eDO2 automatic PACE end result=%d", r);
	if (locked) {
		int unlock_rc = sc_unlock(card);
		locked = 0;
		if (r == SC_SUCCESS && unlock_rc != SC_SUCCESS)
			r = unlock_rc;
	}
	sc_mem_secure_clear_free(can, can_len);
	sc_mem_clear(&pin_data, sizeof(pin_data));
	if (r != SC_SUCCESS) {
		drv_data->auto_pace_failed = 1;
		drv_data->auto_pace_error = r;
	}
	return r;
out:
	if (locked)
		(void)sc_unlock(card);
	sc_mem_secure_clear_free(can, can_len);
	sc_mem_clear(&pin_data, sizeof(pin_data));
	if (r != SC_SUCCESS) {
		drv_data->auto_pace_failed = 1;
		drv_data->auto_pace_error = r;
	}
	return r;
#else
	(void)card;
	(void)app_info;
	if (configured)
		*configured = 0;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

int sc_edo2_auto_pace_from_config(struct sc_card *card, int *configured)
{
	return edo2_auto_pace_from_config(card, configured, NULL);
}

int sc_edo2_auto_pace_from_config_after_app(struct sc_card *card,
		const struct sc_app_info *app_info, int *configured)
{
	if (!app_info)
		return SC_ERROR_INVALID_ARGUMENTS;
	return edo2_auto_pace_from_config(card, configured, app_info);
}

static struct sc_card_operations edo2_ops;
static int edo2_list_files(sc_card_t *card, u8 *buf, size_t buflen);

#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
static void edo2_card_reset(sc_card_t *card);

static int edo2_init(sc_card_t *card)
{
	static struct sc_object_id secp384r1_oid = {{1, 3, 132, 0, 34, -1}};
	int r;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	r = sc_get_iso7816_driver()->ops->init(card);
	if (r != SC_SUCCESS)
		LOG_FUNC_RETURN(card->ctx, r);
	r = _sc_card_add_ec_alg(card, 384,
			SC_ALGORITHM_ECDSA_HASH_NONE |
			SC_ALGORITHM_ECDSA_HASH_SHA256 |
			SC_ALGORITHM_ECDSA_HASH_SHA384,
			0, &secp384r1_oid);
	if (r != SC_SUCCESS)
		LOG_FUNC_RETURN(card->ctx, r);

	/* Keep PACE state explicitly initialized for the whole card handle. */
	if (!card->drv_data) {
		card->drv_data = calloc(1, sizeof(struct edo2_drv_data));
		if (!card->drv_data)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
	} else {
		/* A driver init starts a new card-handle security context. */
		memset(card->drv_data, 0, sizeof(struct edo2_drv_data));
	}
	edo2_clear_pace_state(card);

	card->reset_callback = edo2_card_reset;
	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int edo2_finish(sc_card_t *card)
{
	int r;

	if (!card)
		return SC_ERROR_INVALID_ARGUMENTS;

	r = sc_sm_stop(card);
	free(card->drv_data);
	card->drv_data = NULL;

	return r;
}

static int edo2_card_reader_lock_obtained(sc_card_t *card, int was_reset)
{
	if (!card)
		return SC_ERROR_INVALID_ARGUMENTS;

	/* A normal lock is not a reset notification. */
	if (was_reset <= 0)
		return SC_SUCCESS;

	if (card->reader && !(card->reader->flags & SC_READER_CARD_RESET_CONFIRMED)) {
		/* Reattaching a PC/SC handle is not proof of an on-card reset. */
		sc_edo2_end_pace(card);
		return SC_SUCCESS;
	}
	edo2_clear_pace_state(card);

	/* Discard software SM keys and state after the reader reported a reset. */
	return sc_sm_stop(card);
}

static void edo2_card_reset(sc_card_t *card)
{
	int r;

	if (!card)
		return;

	edo2_clear_pace_state(card);

	/* sc_reset() calls this while holding the card mutex; do not send APDUs. */
	r = sc_sm_stop(card);
	if (r != SC_SUCCESS)
		sc_log(card->ctx, "Unable to clear SM after card reset: %s",
			sc_strerror(r));
}

static int edo2_verify_pin(struct sc_card *card, struct sc_pin_cmd_data *data,
		int *tries_left, struct edo2_drv_data *drv_data, int reference,
		uint64_t *authenticated_generation, int *pin_tries_left, int pin2)
{
	struct sc_apdu apdu;
	u8 encoded[SC_MAX_APDU_BUFFER_SIZE];
	int r;

	if (tries_left)
		*tries_left = -1;
	if (!drv_data || !data || !authenticated_generation || !pin_tries_left ||
		data->cmd != SC_PIN_CMD_VERIFY || data->pin_type != SC_AC_CHV ||
		!reference || data->pin_reference != reference ||
		(data->flags & SC_PIN_CMD_USE_PINPAD) || !data->pin1.data ||
		data->pin1.len == 0)
		return SC_ERROR_NOT_SUPPORTED;
	/* PIN2 metadata observed on eDO2 declares a six-digit ASCII PIN stored
	 * in an eight-byte padded field. Refuse any different shape before sending
	 * VERIFY: no format is inferred from the reference alone. */
	if (pin2 && (data->pin1.encoding != SC_PIN_ENCODING_ASCII ||
		data->pin1.min_length != 6 || data->pin1.max_length != 6 ||
		data->pin1.pad_length != 8 || data->pin1.pad_char != 0x00 ||
		!(data->flags & SC_PIN_CMD_NEED_PADDING) || data->pin1.len != 6))
		return SC_ERROR_INVALID_DATA;
	if (!sc_edo2_pace_is_established(card) || drv_data->pace_reader_managed ||
		card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
		(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
			SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;

	memset(&apdu, 0, sizeof(apdu));
	memset(encoded, 0, sizeof(encoded));
	*authenticated_generation = 0;
	*pin_tries_left = -1;
	data->pin1.logged_in = SC_PIN_STATE_LOGGED_OUT;
	r = iso7816_build_pin_apdu(card, &apdu, data, encoded, sizeof(encoded));
	if (r < 0)
		goto out;
	/* One VERIFY means one protected transport attempt: suppress ISO 6C and 61
	 * follow-ups. SM's own wrapped exchange also forbids 6C retries. */
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	data->apdu = &apdu;
	r = sc_transmit_apdu(card, &apdu);
	data->apdu = NULL;
	if (r == SC_SUCCESS)
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);

	if (apdu.sw1 == 0x63 && (apdu.sw2 & 0xc0) == 0xc0)
		*pin_tries_left = apdu.sw2 & 0x0f;
	else if (r == SC_ERROR_AUTH_METHOD_BLOCKED)
		*pin_tries_left = 0;
	if (tries_left)
		*tries_left = *pin_tries_left;
	data->pin1.tries_left = *pin_tries_left;
	if (r == SC_SUCCESS) {
		*authenticated_generation = drv_data->pace_generation;
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_IN;
	} else if (card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
			(card->sm_ctx.sm_flags & SC_SM_FLAGS_FAILED)) {
		sc_edo2_end_pace(card);
	}

out:
	data->apdu = NULL;
	sc_mem_clear(encoded, sizeof(encoded));
	sc_mem_clear(&apdu, sizeof(apdu));
	return r;
}

static int edo2_verify_pin1(struct sc_card *card, struct sc_pin_cmd_data *data,
		int *tries_left, struct edo2_drv_data *drv_data)
{
	return edo2_verify_pin(card, data, tries_left, drv_data,
		drv_data ? drv_data->pin1_reference : 0,
		drv_data ? &drv_data->pin1_authenticated_generation : NULL,
		drv_data ? &drv_data->pin1_tries_left : NULL, 0);
}

static int edo2_verify_pin2(struct sc_card *card, struct sc_pin_cmd_data *data,
		int *tries_left, struct edo2_drv_data *drv_data)
{
	return edo2_verify_pin(card, data, tries_left, drv_data,
		drv_data ? drv_data->pin2_reference : 0,
		drv_data ? &drv_data->pin2_authenticated_generation : NULL,
		drv_data ? &drv_data->pin2_tries_left : NULL, 1);
}

/* eDO2.1 uses a role-bound ECDSA command path. Keep identity and personal
 * keys tied to their respective PIN authorization and required fail-closed SM.
 * PIN2 signing is covered offline here; its separate hardware test is pending. */
static int edo2_crypto_channel_ready(struct sc_card *card,
		unsigned int key_reference, int *sign_role,
		struct edo2_drv_data **drv_data_out)
{
	struct edo2_drv_data *drv_data;

	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->drv_data)
		return SC_ERROR_INVALID_ARGUMENTS;
	drv_data = card->drv_data;
	if (!sc_edo2_pace_is_established(card) || drv_data->pace_reader_managed ||
			card->sm_ctx.sm_mode != SM_MODE_TRANSMIT ||
			(card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) !=
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	{
		int role = sc_edo2_sign_role_for_key(key_reference,
			(unsigned int)drv_data->identity_key_reference,
			(unsigned int)drv_data->personal_key_reference,
			drv_data->pin1_authenticated_generation == drv_data->pace_generation,
			drv_data->pin2_authenticated_generation == drv_data->pace_generation);
		if (role == SC_EDO2_SIGN_ROLE_NONE)
			return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
		if (sign_role)
			*sign_role = role;
	}
	if (drv_data_out)
		*drv_data_out = drv_data;
	return SC_SUCCESS;
}

static int edo2_set_security_env(struct sc_card *card,
		const struct sc_security_env *env, int se_num)
{
	struct edo2_drv_data *drv_data;
	int file_ref_present;
	int sign_role = SC_EDO2_SIGN_ROLE_NONE;
	int r;

	(void)se_num;
	if (!card || card->type != SC_CARD_TYPE_EDO2 || !card->drv_data)
		return SC_ERROR_INVALID_ARGUMENTS;
	drv_data = card->drv_data;
	edo2_clear_pending_sign(drv_data);
	if (!env)
		return SC_ERROR_NOT_SUPPORTED;
	file_ref_present = !!(env->flags & SC_SEC_ENV_FILE_REF_PRESENT);
	if (env->algorithm != SC_ALGORITHM_EC ||
		env->operation != SC_SEC_OPERATION_SIGN ||
		!(env->flags & SC_SEC_ENV_KEY_REF_PRESENT) || env->key_ref_len != 1 ||
		env->key_ref[0] > 0x7F ||
		!(env->algorithm_flags & (SC_ALGORITHM_ECDSA_HASH_NONE |
			SC_ALGORITHM_ECDSA_HASH_SHA256 |
			SC_ALGORITHM_ECDSA_HASH_SHA384)) ||
		(env->algorithm_flags & ~(SC_ALGORITHM_ECDSA_HASH_NONE |
			SC_ALGORITHM_ECDSA_HASH_SHA256 |
			SC_ALGORITHM_ECDSA_HASH_SHA384)) ||
		(file_ref_present && env->file_ref.len != 2) ||
		(!file_ref_present && env->file_ref.len != 0))
		return SC_ERROR_NOT_SUPPORTED;
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=security-environment validation result=0");
	r = edo2_crypto_channel_ready(card, env->key_ref[0], &sign_role, NULL);
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=channel-guard result=%d", r);
	LOG_TEST_RET(card->ctx, r,
			"eDO2 signing requires role-matched PIN authorization and fail-closed Secure Messaging");

	if (file_ref_present) {
		EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=select-key-file begin");
		r = sc_select_file(card, &env->file_ref, NULL);
		EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=select-key-file result=%d", r);
		LOG_TEST_RET(card->ctx, r, "Select signing key file failed");
	} else {
		/* PKCS#15 represents a key allocated in the selected application DF
		 * with an AID-only Path. select_key_file() has already selected that
		 * application; do not reinterpret the key reference as a file ID. */
		EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=select-key-file skipped=application-sdo");
	}
	/* The hash length arrives only in compute_signature(). Defer MSE until
	 * then, retaining only the selected PrKDF reference and algorithm profile. */
	drv_data->pending_sign_key_reference = env->key_ref[0];
	drv_data->pending_sign_algorithm_flags = env->algorithm_flags;
	drv_data->pending_sign_pin2 = sign_role == SC_EDO2_SIGN_ROLE_PIN2;
	drv_data->pending_sign_pace_generation = drv_data->pace_generation;
	drv_data->pending_sign_reader = card->reader;
	drv_data->pending_sign_valid = 1;
	return SC_SUCCESS;
}

static int edo2_mse_algorithm_reference(unsigned long algorithm_flags,
		size_t digest_len, u8 *algorithm_reference)
{
	if (!algorithm_reference)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (algorithm_flags == SC_ALGORITHM_ECDSA_HASH_NONE) {
		if (digest_len == 32)
			*algorithm_reference = 0x44;
		else if (digest_len == 48)
			*algorithm_reference = 0x54;
		else
			return SC_ERROR_NOT_SUPPORTED;
		return SC_SUCCESS;
	}
	if (algorithm_flags == SC_ALGORITHM_ECDSA_HASH_SHA256 && digest_len == 32) {
		*algorithm_reference = 0x44;
		return SC_SUCCESS;
	}
	if (algorithm_flags == SC_ALGORITHM_ECDSA_HASH_SHA384 && digest_len == 48) {
		*algorithm_reference = 0x54;
		return SC_SUCCESS;
	}
	return SC_ERROR_NOT_SUPPORTED;
}

/* ECDSA signatures returned by the eDO2 PSO CDS operation are the fixed-width
 * concatenation r || s.  Keep this independent of an optional crypto backend:
 * scalars are public signature data and a bytewise comparison is sufficient. */
static int edo2_p384_scalar_is_valid(const u8 scalar[48])
{
	static const u8 p384_order[48] = {
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
		0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
		0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73
	};
	u8 nonzero = 0;
	size_t i;

	for (i = 0; i < 48; i++)
		nonzero |= scalar[i];
	if (nonzero == 0)
		return 0;
	for (i = 0; i < 48; i++) {
		if (scalar[i] < p384_order[i])
			return 1;
		if (scalar[i] > p384_order[i])
			return 0;
	}
	return 0; /* ECDSA scalars must be strictly less than the group order. */
}

static int edo2_compute_signature(struct sc_card *card, const u8 *data,
		size_t datalen, u8 *out, size_t outlen)
{
	struct sc_apdu apdu;
	struct edo2_drv_data *drv_data = NULL;
	u8 mse_payload[] = { 0x80, 0x01, 0x00, 0x84, 0x01, 0x00 };
	u8 hash_do[2 + 48];
	/* Reserve a full response block beyond SHA-384 so EAC SM can receive the
	 * protected PWPW HASH response envelope (the returned clear value is still
	 * accepted only when empty or exactly datalen bytes). */
	u8 hash_response[64];
	u8 signature[SC_MAX_APDU_RESP_SIZE];
	u8 algorithm_reference = 0;
	u8 key_reference = 0;
	unsigned long algorithm_flags = 0;
	int sign_role = SC_EDO2_SIGN_ROLE_NONE;
	int r;

	if (!data || !datalen || datalen > 48 || !out || outlen != 96) {
		if (card && card->type == SC_CARD_TYPE_EDO2 && card->drv_data)
			edo2_clear_pending_sign(card->drv_data);
		EDO2_SAFE_DIAG(card,
			"eDO2 SIGN stage=input-validation result=%d input_len=%lu output_len=%lu",
			SC_ERROR_INVALID_ARGUMENTS, (unsigned long)datalen,
			(unsigned long)outlen);
		return SC_ERROR_INVALID_ARGUMENTS;
	}
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=input-validation result=0 input_len=%lu output_len=%lu",
		(unsigned long)datalen, (unsigned long)outlen);
	memset(out, 0, outlen);
	r = edo2_crypto_channel_ready(card,
		card && card->drv_data ?
			((struct edo2_drv_data *)card->drv_data)->pending_sign_key_reference : 0,
		&sign_role,
		&drv_data);
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=channel-guard result=%d", r);
	if (r != SC_SUCCESS) {
		if (card && card->type == SC_CARD_TYPE_EDO2 && card->drv_data)
			edo2_clear_pending_sign(card->drv_data);
		return r;
	}
	if (!drv_data->pending_sign_valid ||
		drv_data->pending_sign_pace_generation != drv_data->pace_generation ||
		drv_data->pending_sign_reader != card->reader ||
		drv_data->pending_sign_pin2 !=
			(sign_role == SC_EDO2_SIGN_ROLE_PIN2)) {
		edo2_clear_pending_sign(drv_data);
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	}
	algorithm_flags = drv_data->pending_sign_algorithm_flags;
	key_reference = drv_data->pending_sign_key_reference;
	/* Consume the security environment before any transmission: a failed MSE,
	 * HASH or CDS must not permit an implicit retry through this callback. */
	edo2_clear_pending_sign(drv_data);
	r = edo2_mse_algorithm_reference(algorithm_flags, datalen,
			&algorithm_reference);
	if (r != SC_SUCCESS) {
		EDO2_SAFE_DIAG(card,
			"eDO2 SIGN stage=algorithm-profile result=%d input_len=%lu",
			r, (unsigned long)datalen);
		return r;
	}
	/* PWPW's reference implementation chooses the MSE algorithm reference
	 * from the actual final digest size: SHA-256 -> 0x44, SHA-384 -> 0x54.
	 * The key reference remains the raw PrKDF value in DO84. */
	mse_payload[2] = algorithm_reference;
	mse_payload[5] = key_reference;
	sc_format_apdu_ex(&apdu, 0x00, 0x22, 0x41, 0xB6, mse_payload,
			sizeof(mse_payload), NULL, 0);
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=mse-references DO80=0x%02X DO84=0x%02X",
		algorithm_reference, key_reference);
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=mse-set-signing-environment begin");
	r = sc_transmit_apdu(card, &apdu);
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=mse-set-signing-environment transport=%d sw=%02X%02X",
		r, apdu.sw1, apdu.sw2);
	if (r == SC_SUCCESS)
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=mse-status result=%d", r);
	sc_mem_clear(&apdu, sizeof(apdu));
	sc_mem_clear(mse_payload, sizeof(mse_payload));
	if (r != SC_SUCCESS)
		return r;

	/* ISO/IEC 7816-8 PSO: HASH, P1=90/P2=A0: pass the final hash as
	 * data object 90. The OpenSC IDPrime path uses this same representation
	 * and checks the returned hash before the card-side signature operation.
	 * The observed PWPW trace confirms the two-command order, but SM hides its
	 * data objects, so no plaintext is inferred from protected APDU lengths. */
	hash_do[0] = 0x90;
	hash_do[1] = (u8)datalen;
	memcpy(hash_do + 2, data, datalen);
	memset(hash_response, 0, sizeof(hash_response));
	memset(&apdu, 0, sizeof(apdu));
	/* The PWPW reference trace has no protected Le (Lc=77), while the outer
	 * protected APDU still requests a response. Case 3 omits DO97; SM wraps it
	 * as an outer Case 4 and retains the response buffer below. */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x2A, 0x90, 0xA0);
	apdu.data = hash_do;
	apdu.lc = datalen + 2;
	apdu.datalen = datalen + 2;
	apdu.resp = hash_response;
	apdu.resplen = sizeof(hash_response);
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=pso-hash begin input_len=%lu",
		(unsigned long)datalen);
	r = sc_transmit_apdu(card, &apdu);
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=pso-hash transport=%d sw=%02X%02X response_len=%lu",
		r, apdu.sw1, apdu.sw2, (unsigned long)apdu.resplen);
	if (r == SC_SUCCESS)
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	if (r != SC_SUCCESS) {
		EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=pso-hash-status result=%d", r);
		sc_mem_clear(hash_do, sizeof(hash_do));
		sc_mem_clear(hash_response, sizeof(hash_response));
		sc_mem_clear(&apdu, sizeof(apdu));
		return r;
	}
	/* ISO permits the computed hash to be returned or retained by the card.
	 * If returned, require an exact echo of the supplied final hash before
	 * proceeding; reject any other response without issuing a signature APDU. */
	if (apdu.resplen != 0 && (apdu.resplen != datalen ||
			memcmp(hash_response, data, datalen) != 0)) {
		EDO2_SAFE_DIAG(card,
			"eDO2 SIGN stage=pso-hash-response validation=failed response_len=%lu",
			(unsigned long)apdu.resplen);
		sc_mem_clear(hash_do, sizeof(hash_do));
		sc_mem_clear(hash_response, sizeof(hash_response));
		sc_mem_clear(&apdu, sizeof(apdu));
		return SC_ERROR_INVALID_DATA;
	}
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=pso-hash-response validation=%s",
		apdu.resplen ? "matching-final-hash" : "card-retained-hash");
	sc_mem_clear(hash_do, sizeof(hash_do));
	sc_mem_clear(hash_response, sizeof(hash_response));
	sc_mem_clear(&apdu, sizeof(apdu));

	memset(signature, 0, sizeof(signature));
	sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0x2A, 0x9E, 0x9A);
	apdu.resp = signature;
	apdu.resplen = sizeof(signature);
	apdu.le = sizeof(signature);
	/* A signing command must never be replayed by ISO warning handling. */
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=card-sign-command begin");
	r = sc_transmit_apdu(card, &apdu);
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=card-sign-command transport=%d sw=%02X%02X response_len=%lu",
		r, apdu.sw1, apdu.sw2, (unsigned long)apdu.resplen);
	if (r == SC_SUCCESS)
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	if (r != SC_SUCCESS) {
		EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=card-sign-status result=%d", r);
		sc_mem_clear(signature, sizeof(signature));
		sc_mem_clear(&apdu, sizeof(apdu));
		return r;
	}
	EDO2_SAFE_DIAG(card, "eDO2 SIGN stage=raw-rs-validation begin response_len=%lu",
		(unsigned long)apdu.resplen);
	if (apdu.resplen != outlen) {
		r = SC_ERROR_INVALID_DATA;
	} else if (!edo2_p384_scalar_is_valid(signature) ||
			!edo2_p384_scalar_is_valid(signature + 48)) {
		r = SC_ERROR_INVALID_DATA;
	} else {
		memcpy(out, signature, outlen);
		r = SC_SUCCESS;
	}
	EDO2_SAFE_DIAG(card,
		"eDO2 SIGN stage=raw-rs-validation result=%d response_len=%lu output_len=%lu",
		r, (unsigned long)apdu.resplen,
		r == SC_SUCCESS ? (unsigned long)outlen : 0UL);
	if (r != SC_SUCCESS)
		sc_mem_clear(out, outlen);
	sc_mem_clear(signature, sizeof(signature));
	sc_mem_clear(&apdu, sizeof(apdu));
	if (r != SC_SUCCESS)
		return r;
	return (int)outlen;
}

static int edo2_pin_cmd(struct sc_card *card,
		struct sc_pin_cmd_data *data, int *tries_left)
{
	struct edo2_drv_data *drv_data;
	struct establish_pace_channel_input pace_input;
	struct establish_pace_channel_output pace_output;
	int reader_pace;
	int r;

	if (!card || !data)
		return SC_ERROR_INVALID_ARGUMENTS;

	EDO2_SAFE_DIAG(card,
		"eDO2 PIN callback entered: cmd=%d type=%u ref=%d flags=0x%x input_length=%lu",
		data->cmd, data->pin_type, data->pin_reference, data->flags,
		(unsigned long)data->pin1.len);

	if (data->pin_type != SC_AC_CHV || data->cmd != SC_PIN_CMD_VERIFY)
		return SC_ERROR_NOT_SUPPORTED;

	drv_data = card->drv_data;
	if (data->pin_reference == PACE_PIN_ID_CAN)
		goto can_login;
	if (drv_data && data->pin_reference == drv_data->pin1_reference)
		return edo2_verify_pin1(card, data, tries_left, drv_data);
	if (drv_data && data->pin_reference == drv_data->pin2_reference)
		return edo2_verify_pin2(card, data, tries_left, drv_data);
	return SC_ERROR_NOT_SUPPORTED;

can_login:

	if (data->flags & SC_PIN_CMD_USE_PINPAD) {
		if (!card->reader
				|| !(card->reader->capabilities & SC_READER_CAP_PACE_GENERIC)
				|| !card->reader->ops
				|| !card->reader->ops->perform_pace)
			return SC_ERROR_NOT_SUPPORTED;
	} else {
		r = sc_edo2_validate_can(data->pin1.data, data->pin1.len);
		if (r != SC_SUCCESS)
			return r;
	}

	reader_pace = card->reader
			&& (card->reader->capabilities & SC_READER_CAP_PACE_GENERIC)
			&& card->reader->ops
			&& card->reader->ops->perform_pace;
	if ((data->flags & SC_PIN_CMD_USE_PINPAD) && !reader_pace)
		return SC_ERROR_NOT_SUPPORTED;

	/* Allocate only after the command and its input path have been validated. */
	drv_data = card->drv_data;
	if (!drv_data) {
		drv_data = calloc(1, sizeof(*drv_data));
		if (!drv_data)
			return SC_ERROR_OUT_OF_MEMORY;
		card->drv_data = drv_data;
		drv_data->pin1_tries_left = -1;
	}

	if (tries_left)
		*tries_left = -1;

	data->pin1.logged_in = SC_PIN_STATE_LOGGED_OUT;
	if (drv_data->pace_state_unknown) {
		EDO2_SAFE_DIAG(card,
			"PACE rejected: prior authentication state is unknown (established=%d reader_managed=%d sm_mode=%d)",
			drv_data->pace_established, drv_data->pace_reader_managed,
			card->sm_ctx.sm_mode);
		return SC_ERROR_CARD_RESET_REQUIRED;
	}

	if (drv_data->pace_established) {
		if (!sc_edo2_pace_is_established(card)) {
			/* A cached CAN login requires the same reader and live SM policy. */
			sc_edo2_end_pace(card);
			EDO2_SAFE_DIAG(card,
				"PACE rejected: established=%d reader_managed=%d sm_mode=%d",
				drv_data->pace_established,
				drv_data->pace_reader_managed, card->sm_ctx.sm_mode);
			return SC_ERROR_CARD_RESET_REQUIRED;
		}
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_IN;
		return SC_SUCCESS;
	}
	EDO2_SAFE_DIAG(card, "eDO2 PACE state accepted; route=%s",
		reader_pace ? "reader" : "software");

	memset(&pace_input, 0, sizeof(pace_input));
	memset(&pace_output, 0, sizeof(pace_output));
	pace_input.pin_id = PACE_PIN_ID_CAN;
	if (data->flags & SC_PIN_CMD_USE_PINPAD) {
		/* The reader's PACE function must obtain the CAN. */
		pace_input.pin = NULL;
		pace_input.pin_length = 0;
	} else {
		pace_input.pin = data->pin1.data;
		pace_input.pin_length = data->pin1.len;
	}
	/* perform_pace() uses the reader callback iff this predicate is true.
	 * Software PACE gets CardAccess from the historical MF/EF read above. */
	if (!reader_pace) {
		r = edo2_read_cardaccess(card, &pace_output.ef_cardaccess,
				&pace_output.ef_cardaccess_length);
		if (r != SC_SUCCESS) {
			EDO2_SAFE_DIAG(card,
				"eDO2 PACE stopped before perform_pace: CardAccess read returned %d",
				r);
			return r;
		}
	}
	EDO2_SAFE_DIAG(card, "eDO2 PACE stage: perform_pace entered");
	r = perform_pace(card, pace_input, &pace_output, EAC_TR_VERSION_2_02);
	EDO2_SAFE_DIAG(card,
		"eDO2 PACE stage: perform_pace returned %d (reader_result=%d)",
		r, pace_output.result);
	if (r != SC_SUCCESS || (reader_pace
			&& pace_output.result != EAC_SUCCESS)) {
		/*
		 * Any failed PACE attempt may have changed card or reader state, or
		 * consumed a CAN try. Require a reset before another attempt.
		 */
		int stop_r;
		edo2_invalidate_selected_app(drv_data, card->ctx, "edo2_pin_cmd",
				"pace-attempt-failed");
		drv_data->pace_state_unknown = 1;
		card->sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED
				| SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAILED;
		stop_r = sc_sm_stop(card);
		if (stop_r != SC_SUCCESS)
			sc_log(card->ctx, "Unable to clear SM after failed PACE: %s",
				sc_strerror(stop_r));
	}

	/* A generic reader can report protocol failure separately from transport. */
	if (r == SC_SUCCESS && reader_pace
			&& pace_output.result != EAC_SUCCESS) {
		r = SC_ERROR_CARD_CMD_FAILED;

		/* MSE status can refine an MSE failure, but not PACE as a whole. */
		if (pace_output.mse_set_at_sw1 || pace_output.mse_set_at_sw2) {
			int sw_r = sc_check_sw(card, pace_output.mse_set_at_sw1,
					pace_output.mse_set_at_sw2);
			if (sw_r < 0 && sw_r != SC_ERROR_NOT_SUPPORTED)
				r = sw_r;
		}
	}

	if (tries_left && r != SC_SUCCESS
			&& pace_output.mse_set_at_sw1 == 0x63
			&& (pace_output.mse_set_at_sw2 & 0xc0) == 0xc0)
		*tries_left = pace_output.mse_set_at_sw2 & 0x0f;

	if (r == SC_SUCCESS) {
		if (++drv_data->pace_generation == 0)
			drv_data->pace_generation++;
		/* An application selected before PACE belongs to the old security
		 * context; only a post-PACE successful SELECT can populate this cache. */
		edo2_invalidate_selected_app(drv_data, card->ctx, "edo2_pin_cmd",
				"new-pace-generation");
		drv_data->pace_reader = card->reader;
		drv_data->pace_established = 1;
		/* This channel supersedes notifications observed before PACE. */
		card->reader->flags &= ~(SC_READER_CARD_RESET_CONFIRMED |
				SC_READER_TRANSPORT_LOST);
		drv_data->pace_reader_managed = reader_pace;
		if (reader_pace) {
			card->sm_ctx.sm_flags &= ~(SC_SM_FLAGS_FAIL_CLOSED
					| SC_SM_FLAGS_REQUIRED);
		} else {
			card->sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED
					| SC_SM_FLAGS_REQUIRED;
		}
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_IN;
	} else {
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_OUT;
		drv_data->pace_reader_managed = 0;
	}
	EDO2_SAFE_DIAG(card,
		"eDO2 PACE final state: result=%d established=%d unknown=%d reader_managed=%d sm_mode=%d sm_flags=0x%x",
		r, drv_data->pace_established, drv_data->pace_state_unknown,
		drv_data->pace_reader_managed, card->sm_ctx.sm_mode,
		card->sm_ctx.sm_flags);

	free(pace_output.ef_cardaccess);
	free(pace_output.recent_car);
	free(pace_output.previous_car);
	free(pace_output.id_icc);
	free(pace_output.id_pcd);

	return r;
}
#else
static int edo2_pin_cmd(struct sc_card *card, struct sc_pin_cmd_data *data,
		int *tries_left)
{
	(void)card;
	if (tries_left)
		*tries_left = -1;
	if (data)
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_OUT;
	return SC_ERROR_NOT_SUPPORTED;
}
#endif

static struct sc_card_driver edo2_drv = {
        "Polish eID card (e-Dowod 2.1)",
        "edo2",
        &edo2_ops,
        NULL, 0, NULL
};

static const struct sc_atr_table edo2_atrs[] = {
        {
                "3b:8f:80:01:80:31:80:65:b0:85:05:00:11:12:02:68:82:90:00:11",
                NULL, NULL, SC_CARD_TYPE_EDO2, 0, NULL
        },
        { NULL, NULL, NULL, 0, 0, NULL }
};

static int edo2_match_card(sc_card_t *card)
{
        SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

        if (_sc_match_atr(card, edo2_atrs, &card->type) >= 0) {
                sc_log(card->ctx,
                       "ATR recognized as experimental Polish e-Dowod 2.1.");
                LOG_FUNC_RETURN(card->ctx, 1);
        }

        LOG_FUNC_RETURN(card->ctx, 0);
}

struct edo2_buff {
        u8 val[SC_MAX_APDU_RESP_SIZE];
        size_t len;
};




static int edo2_select_df(sc_card_t *card, const u8 path[2],
                          struct edo2_buff *buff)
{
        struct sc_apdu apdu;
	int r;

        sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x01, 0x04,
                          path, 2, buff->val, sizeof buff->val);

        r = sc_transmit_apdu(card, &apdu);
	edo2_save_select_status(card, &apdu, r);
	LOG_TEST_RET(card->ctx, r,
                    "APDU transmit failed");

        LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2),
                    "DF SELECT failed");

        buff->len = apdu.resplen;

        LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int edo2_select_mf(sc_card_t *card, struct edo2_buff *buff)
{
	struct sc_apdu apdu;
	int r;

	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x00, 0x00,
			NULL, 0, buff->val, sizeof buff->val);
	r = sc_transmit_apdu(card, &apdu);
	edo2_save_select_status(card, &apdu, r);
	LOG_TEST_RET(card->ctx, r,
			"APDU transmit failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2),
			"MF SELECT failed");
	buff->len = apdu.resplen;
	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int edo2_select_file_id(sc_card_t *card, const u8 path[2],
		struct edo2_buff *buff)
{
	struct sc_apdu apdu;
	int r;

	/* Preserve the ISO7816 SELECT-by-FID form used by the historical PACE
	 * path. The verified no-response P2=0C form is kept separately below for
	 * the exact standalone EF.DIR/CardAccess paths. */
	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x00, 0x00,
			path, 2, buff->val, sizeof buff->val);
	r = sc_transmit_apdu(card, &apdu);
	edo2_save_select_status(card, &apdu, r);
	LOG_TEST_RET(card->ctx, r,
			"APDU transmit failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2),
			"File SELECT failed");
	buff->len = apdu.resplen;
	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int edo2_select_file_id_direct(sc_card_t *card, const u8 path[2],
		struct edo2_buff *buff)
{
	struct sc_apdu apdu;
	int r;

	/* Standalone eDO 2.1 EF.DIR/CardAccess selection was confirmed as
	 * SELECT by FID, P2=0C, with no response data. */
	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x00, 0x0C,
			path, 2, NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	edo2_save_select_status(card, &apdu, r);
	LOG_TEST_RET(card->ctx, r,
			"APDU transmit failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2),
			"Direct FID SELECT failed");
	buff->len = 0;
	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int edo2_select_name(sc_card_t *card, const u8 *name,
                            size_t namelen, struct edo2_buff *buff)
{
	struct sc_apdu apdu;
	int r;
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	int status_available;
#endif
	LOG_FUNC_CALLED(card->ctx);
	/* Match iso7816_select_aid()'s Case 4 APDU and Le=256 while retaining
	 * response status for redacted automatic-PACE stage diagnostics. */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xA4, 0x04, 0x00);
	apdu.lc = namelen;
	apdu.data = name;
	apdu.datalen = namelen;
	apdu.resp = buff->val;
	apdu.resplen = sizeof(buff->val);
	apdu.le = 256;
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	sc_edo2_cache_diag_emit("SELECT-BEGIN", "caller=edo2_select_name");
#endif
	r = sc_transmit_apdu(card, &apdu);
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	status_available = r == SC_SUCCESS && apdu.sw1 != 0;
#endif
	edo2_save_select_status(card, &apdu, r);
	if (r == SC_SUCCESS)
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	if (status_available)
		sc_edo2_cache_diag_emit("SELECT-END", "result=%d sw=%02X%02X",
				r, (unsigned int)apdu.sw1, (unsigned int)apdu.sw2);
	else
		sc_edo2_cache_diag_emit("SELECT-END", "result=%d sw=unavailable", r);
#endif
	buff->len = apdu.resplen;
	LOG_FUNC_RETURN(card->ctx, r);
}


static int edo2_select_path(sc_card_t *card, const u8 *path,
                            size_t pathlen, struct edo2_buff *buff,
			int application_selected)
{
        LOG_FUNC_CALLED(card->ctx);

	/* The card rejects MF SELECT, but these two absolute FIDs are verified
	 * directly selectable. Restrict this shortcut to the exact known paths;
	 * retain normal MF/AID-relative handling for every other path. */
	if (!application_selected
			&& sc_edo2_is_direct_mf_child(path, pathlen))
		return edo2_select_file_id_direct(card, path + 2, buff);

        while (pathlen >= 2) {

                if (path[0] == 0x3F && path[1] == 0x00) {
				/* An AID path is relative to the selected application. */
				if (application_selected)
					buff->len = 0;
				else
					LOG_TEST_RET(card->ctx,
							edo2_select_mf(card, buff),
							"MF select failed");
                }
				/* In a PKCS#15 path every non-final FID names a directory.
				 * FID bytes do not encode file type in their high byte. */
				else if (pathlen > 2) {
                        LOG_TEST_RET(card->ctx,
                                edo2_select_df(card, path, buff),
                                "DF select failed");
                }
                else {
                        /* The final path component may be either an EF or a
                         * DF. Select by FID (P1=00) rather than asserting
                         * EF (P1=02). */
                        LOG_TEST_RET(card->ctx,
                                edo2_select_file_id(card, path, buff),
                                "Final path component SELECT failed");
                }

                path += 2;
                pathlen -= 2;
        }

        if (pathlen)
                LOG_FUNC_RETURN(card->ctx,
                               SC_ERROR_INCORRECT_PARAMETERS);

        LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}


static int edo2_select_file(sc_card_t *card,
                            const struct sc_path *in_path,
                            struct sc_file **file_out)
{
        int r;

	if (!card || !in_path)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (file_out)
		*file_out = NULL;
	r = sc_edo2_validate_path(in_path);
	if (r != SC_SUCCESS)
		return r;

        LOG_FUNC_CALLED(card->ctx);

        struct edo2_buff buff;
        memset(&buff, 0, sizeof(buff));

        switch (in_path->type) {

                case SC_PATH_TYPE_PATH:

                        if (in_path->aid.len)
                                LOG_TEST_RET(card->ctx,
                                        edo2_select_name(card,
                                                in_path->aid.value,
                                                in_path->aid.len,
                                                &buff),
                                        "Select AID failed");

                        if (in_path->len)
                                LOG_TEST_RET(card->ctx,
                                        edo2_select_path(card,
                                                in_path->value,
                                                in_path->len,
                                                &buff, in_path->aid.len != 0),
                                        "Select path failed");

                        break;

		case SC_PATH_TYPE_FILE_ID:
			if (in_path->aid.len)
				LOG_TEST_RET(card->ctx,
					edo2_select_name(card, in_path->aid.value,
						in_path->aid.len, &buff),
					"Select AID failed");
			LOG_TEST_RET(card->ctx,
				edo2_select_file_id(card, in_path->value, &buff),
				"Select file id failed");
			break;

                case SC_PATH_TYPE_DF_NAME:

                        LOG_TEST_RET(card->ctx,
                                edo2_select_name(card,
                                        in_path->value,
                                        in_path->len,
                                        &buff),
                                "Select AID failed");

                        break;

                default:
                        LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED);
        }


        if (file_out) {
                struct sc_file *file;

                if (buff.len == 1)
                        LOG_FUNC_RETURN(card->ctx, SC_ERROR_UNKNOWN_DATA_RECEIVED);

                file = sc_file_new();
                if (!file)
                        LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);

                file->path = *in_path;

                /* MF is a directory. */
                if (in_path->len == 2 && in_path->value[0] == 0x3F
                                && in_path->value[1] == 0x00) {
                        file->type = SC_FILE_TYPE_DF;
                        file->id = 0x3F00;
                } else if (in_path->len >= 2) {
                        file->type = SC_FILE_TYPE_WORKING_EF;
                        file->id = (in_path->value[in_path->len - 2] << 8)
                                | in_path->value[in_path->len - 1];

                        /* EF.DIR */
                        if (file->id == 0x2F00) {
                                file->ef_structure = SC_FILE_EF_TRANSPARENT;
                        }

                        /* EF.CardAccess */
                        else if (file->id == 0x011C) {
                                file->ef_structure = SC_FILE_EF_TRANSPARENT;
                        }
                }

                if (buff.len >= 2) {
			if (!card->ops || !card->ops->process_fci) {
				sc_file_free(file);
				LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED);
			}
                        r = card->ops->process_fci(card, file, buff.val, buff.len);
                        if (r < 0) {
                                sc_file_free(file);
                                LOG_FUNC_RETURN(card->ctx, r);
                        }
                }

                *file_out = file;
        }




        LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

/* Selection state is learned only from a complete successful driver SELECT.
 * Failed/partial selects invalidate it because the card's current DF is then
 * not safe to infer. Ordinary file selection and VERIFY preserve the
 * application AID; explicit MF selection and resets clear it. The state is
 * scoped to this card handle, reader connection and PACE generation. */
static int edo2_select_file_tracked(sc_card_t *card,
		const struct sc_path *in_path, struct sc_file **file_out)
{
	int r;
	if (card && card->type == SC_CARD_TYPE_EDO2 && card->drv_data)
		edo2_clear_pending_sign(card->drv_data);
	r = edo2_select_file(card, in_path, file_out);

#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	if (card && card->type == SC_CARD_TYPE_EDO2 && card->drv_data) {
		struct edo2_drv_data *data = card->drv_data;
		const u8 *aid = NULL;
		size_t aid_len = 0;
		int selects_mf = 0;

		if (r != SC_SUCCESS) {
			edo2_invalidate_selected_app(data, card->ctx,
					"edo2_select_file_tracked", "select-failed");
			return r;
		}
		switch (in_path->type) {
		case SC_PATH_TYPE_PATH:
			if (in_path->aid.len) {
				aid = in_path->aid.value;
				aid_len = in_path->aid.len;
			} else if (in_path->len >= 2 && in_path->value[0] == 0x3F &&
					in_path->value[1] == 0x00) {
				selects_mf = 1;
			}
			break;
		case SC_PATH_TYPE_FILE_ID:
			if (in_path->aid.len) {
				aid = in_path->aid.value;
				aid_len = in_path->aid.len;
			} else if (in_path->len == 2 && in_path->value[0] == 0x3F &&
					in_path->value[1] == 0x00) {
				selects_mf = 1;
			}
			break;
		case SC_PATH_TYPE_DF_NAME:
			aid = in_path->value;
			aid_len = in_path->len;
			break;
		default:
			break;
		}
		if (selects_mf) {
			edo2_invalidate_selected_app(data, card->ctx,
					"edo2_select_file_tracked", "master-file-selected");
		} else if (aid && aid_len && aid_len <= sizeof(data->selected_app_aid)) {
			edo2_invalidate_selected_app(data, card->ctx,
					"edo2_select_file_tracked", "selected-application-updated");
			memcpy(data->selected_app_aid, aid, aid_len);
			data->selected_app_aid_len = aid_len;
			data->selected_app_reader = card->reader;
			data->selected_app_generation = sc_edo2_pace_generation(card);
			sc_edo2_cache_diag_emit("STORE",
					"aid_len=%lu reader_match=%d pace_generation_match=%d caller=edo2_select_file_tracked",
					(unsigned long)data->selected_app_aid_len,
					data->selected_app_reader == card->reader,
					data->selected_app_generation != 0 &&
					data->selected_app_generation == sc_edo2_pace_generation(card));
			sc_log(card->ctx,
				"eDO2 SELECT cache: STORE aid_len=%lu reader_match=%d pace_generation_match=%d caller=edo2_select_file_tracked",
				(unsigned long)data->selected_app_aid_len,
				data->selected_app_reader == card->reader,
				data->selected_app_generation != 0 &&
				data->selected_app_generation ==
					sc_edo2_pace_generation(card));
		}
	}
#else
	(void)card;
#endif
	return r;
}

struct sc_card_driver *sc_get_edo2_driver(void)
{
        edo2_ops = *sc_get_iso7816_driver()->ops;
        edo2_ops.match_card = edo2_match_card;
        edo2_ops.select_file = edo2_select_file_tracked;
	edo2_ops.list_files = edo2_list_files;
	/* This experimental profile only supports selection, listing and reads.
	 * Do not inherit ISO write, PIN, SM setup or crypto commands accidentally. */
	edo2_ops.write_binary = NULL;
	edo2_ops.update_binary = NULL;
	edo2_ops.erase_binary = NULL;
	edo2_ops.write_record = NULL;
	edo2_ops.append_record = NULL;
	edo2_ops.update_record = NULL;
	edo2_ops.create_file = NULL;
	edo2_ops.delete_file = NULL;
	edo2_ops.delete_record = NULL;
	edo2_ops.change_reference_data = NULL;
	edo2_ops.reset_retry_counter = NULL;
	edo2_ops.verify = NULL;
	edo2_ops.logout = NULL;
	edo2_ops.get_challenge = NULL;
	edo2_ops.restore_security_env = NULL;
	edo2_ops.set_security_env = edo2_set_security_env;
	edo2_ops.decipher = NULL;
	edo2_ops.compute_signature = edo2_compute_signature;
	edo2_ops.get_data = NULL;
	edo2_ops.put_data = NULL;
	edo2_ops.read_public_key = NULL;
	edo2_ops.wrap = NULL;
	edo2_ops.unwrap = NULL;
	edo2_ops.encrypt_sym = NULL;
	edo2_ops.decrypt_sym = NULL;
	edo2_ops.pin_cmd = edo2_pin_cmd;
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	edo2_ops.init = edo2_init;
	edo2_ops.finish = edo2_finish;
	edo2_ops.card_reader_lock_obtained = edo2_card_reader_lock_obtained;
#endif

        return &edo2_drv;
}


static int edo2_list_files(sc_card_t *card, u8 *buf, size_t buflen)
{
    /* These are the two files observed directly under the known MF. This
     * prototype does not track the selected DF, so results outside MF may be
     * incomplete or misleading until directory enumeration is implemented. */
    static const u8 file_ids[] = {
        0x2F, 0x00, /* EF.DIR */
        0x01, 0x1C  /* EF.CardAccess */
    };

    if (!buf)
	return SC_ERROR_INVALID_ARGUMENTS;
    if (buflen < sizeof(file_ids))
        return SC_ERROR_BUFFER_TOO_SMALL;

    memcpy(buf, file_ids, sizeof(file_ids));

    return sizeof(file_ids);
}
