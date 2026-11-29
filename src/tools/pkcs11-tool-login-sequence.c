/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"

#include <errno.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "pkcs11-tool-login-sequence.h"
#include "pkcs11_uri.h"

static void
wipe_free(char *secret, size_t secret_len)
{
	volatile unsigned char *p = (volatile unsigned char *)secret;
	size_t len = secret_len + 1;

	if (!secret)
		return;
	/* The prompt callback contract requires a NUL-terminated allocation. */
	while (len--)
		*p++ = 0;
	free(secret);
}

static CK_RV
refresh_token_slots(const struct pkcs11_tool_login_api *api)
{
	CK_SLOT_ID_PTR slots = NULL;
	CK_ULONG count = 0;
	CK_RV rv = api->get_slot_list(CK_TRUE, NULL, &count);
	if (rv != CKR_OK)
		return rv;
	if (!count)
		return CKR_OK;
	if (count > (CK_ULONG)(SIZE_MAX / sizeof(*slots)))
		return CKR_HOST_MEMORY;
	slots = calloc(count, sizeof(*slots));
	if (!slots)
		return CKR_HOST_MEMORY;
	rv = api->get_slot_list(CK_TRUE, slots, &count);
	free(slots);
	return rv;
}

CK_RV
pkcs11_tool_login_once(CK_RV (*login)(CK_SESSION_HANDLE, CK_USER_TYPE,
		CK_UTF8CHAR_PTR, CK_ULONG), CK_SESSION_HANDLE session,
		CK_USER_TYPE user_type, CK_UTF8CHAR_PTR pin, CK_ULONG pin_len)
{
	if (!login)
		return CKR_ARGUMENTS_BAD;
	return login(session, user_type, pin, pin_len);
}

static int
fixed_field_equals(const CK_UTF8CHAR *field, size_t field_len, const char *value)
{
	size_t value_len, i;
	if (!field || !value)
		return 0;
	value_len = strlen(value);
	while (field_len && field[field_len - 1] == ' ')
		field_len--;
	if (field_len != value_len)
		return 0;
	for (i = 0; i < field_len; i++)
		if (field[i] != (unsigned char)value[i])
			return 0;
	return 1;
}

CK_RV
pkcs11_tool_resolve_token_selector(const struct pkcs11_tool_login_api *api,
		const char *selector, const CK_SLOT_ID *slots, CK_ULONG slot_count,
		CK_SLOT_ID *slot_out)
{
	struct pkcs11_uri *uri = NULL;
	int is_uri = 0, has_matcher = 0;
	unsigned int matches = 0;
	CK_SLOT_ID match = CK_INVALID_HANDLE;
	CK_ULONG i;
	if (!api || !api->get_token_info || !api->get_slot_info || !selector ||
			!slots || !slot_out)
		return CKR_ARGUMENTS_BAD;
	if (strncasecmp(selector, PKCS11_URI_SCHEME, strlen(PKCS11_URI_SCHEME)) == 0) {
		uri = pkcs11_uri_new();
		if (!uri)
			return CKR_HOST_MEMORY;
		if (parse_pkcs11_uri(selector, uri) != 0) {
			pkcs11_uri_free(uri);
			return CKR_ARGUMENTS_BAD;
		}
		is_uri = 1;
		/* A sequence selector identifies a token, never a credential or object. */
		if (uri->pin_value || uri->pin_source || uri->module_name || uri->module_path ||
				uri->object || uri->id || uri->type || uri->library_description ||
				uri->library_manufacturer || uri->library_version) {
			pkcs11_uri_free(uri);
			return CKR_ARGUMENTS_BAD;
		}
		has_matcher = uri->token_label || uri->token_manufacturer || uri->token_model ||
				uri->serial || uri->slot_description || uri->slot_manufacturer || uri->slot_id;
		if (!has_matcher) {
			pkcs11_uri_free(uri);
			return CKR_ARGUMENTS_BAD;
		}
	} else {
		has_matcher = 1;
	}
	for (i = 0; i < slot_count; i++) {
		CK_TOKEN_INFO token;
		int matches_this = 1;
		CK_RV rv = api->get_token_info(slots[i], &token);
		if (rv != CKR_OK) {
			if (uri)
				pkcs11_uri_free(uri);
			return rv;
		}
		if (!is_uri) {
			matches_this = fixed_field_equals(token.label, sizeof(token.label), selector);
		} else {
			if (uri->token_label && !fixed_field_equals(token.label,
						sizeof(token.label), uri->token_label))
				matches_this = 0;
			if (uri->token_manufacturer && !fixed_field_equals(token.manufacturerID,
						sizeof(token.manufacturerID), uri->token_manufacturer))
				matches_this = 0;
			if (uri->token_model && !fixed_field_equals(token.model,
						sizeof(token.model), uri->token_model))
				matches_this = 0;
			if (uri->serial && !fixed_field_equals(token.serialNumber,
						sizeof(token.serialNumber), uri->serial))
				matches_this = 0;
			if (uri->slot_id) {
				char *end = NULL;
				unsigned long id;
				errno = 0;
				id = strtoul(uri->slot_id, &end, 10);
				if (errno || !end || *end || id != (unsigned long)slots[i])
					matches_this = 0;
			}
			if (uri->slot_description || uri->slot_manufacturer) {
				CK_SLOT_INFO slot_info;
				rv = api->get_slot_info(slots[i], &slot_info);
				if (rv != CKR_OK) {
					pkcs11_uri_free(uri);
					return rv;
				}
				if (uri->slot_description && !fixed_field_equals(slot_info.slotDescription,
						sizeof(slot_info.slotDescription), uri->slot_description))
					matches_this = 0;
				if (uri->slot_manufacturer && !fixed_field_equals(slot_info.manufacturerID,
						sizeof(slot_info.manufacturerID), uri->slot_manufacturer))
					matches_this = 0;
			}
		}
		if (matches_this) {
			match = slots[i];
			matches++;
		}
	}
	if (uri)
		pkcs11_uri_free(uri);
	if (matches == 0)
		return CKR_TOKEN_NOT_PRESENT;
	if (matches != 1)
		return CKR_GENERAL_ERROR;
	*slot_out = match;
	return CKR_OK;
}

CK_RV
pkcs11_tool_close_login_sequence(const struct pkcs11_tool_login_api *api,
		struct pkcs11_tool_login_session *sessions, size_t *sessions_opened)
{
	CK_RV first_error = CKR_OK;

	if (!api || !api->close_session || !sessions || !sessions_opened)
		return CKR_ARGUMENTS_BAD;
	while (*sessions_opened) {
		CK_RV rv;
		size_t i = --(*sessions_opened);
		if (sessions[i].session == CK_INVALID_HANDLE)
			continue;
		rv = api->close_session(sessions[i].session);
		sessions[i].session = CK_INVALID_HANDLE;
		if (first_error == CKR_OK && rv != CKR_OK)
			first_error = rv;
	}
	return first_error;
}

CK_RV
pkcs11_tool_login_sequence(const struct pkcs11_tool_login_api *api,
		pkcs11_tool_prompt_fn prompt,
		void *prompt_userdata, pkcs11_tool_missing_token_fn missing_token,
		void *missing_token_userdata, const struct pkcs11_tool_login_step *steps,
		size_t step_count, CK_FLAGS session_flags,
		struct pkcs11_tool_login_session *sessions,
		size_t *sessions_opened, size_t *failed_step)
{
	CK_RV rv = CKR_OK;
	size_t i;

	if (!api || !api->get_slot_list || !api->get_token_info ||
			!api->open_session || !api->login ||
			!api->get_slot_info || !api->close_session || !prompt || !steps ||
			!step_count || step_count > PKCS11_TOOL_LOGIN_SEQUENCE_MAX ||
			!sessions || !sessions_opened)
		return CKR_ARGUMENTS_BAD;
	*sessions_opened = 0;
	if (failed_step)
		*failed_step = 0;
	for (i = 0; i < step_count; i++)	{
		CK_SLOT_ID_PTR slots = NULL;
		CK_SLOT_ID slot = CK_INVALID_HANDLE;
		CK_ULONG slot_count = 0, slot_capacity = 0;
		CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
		CK_TOKEN_INFO token_info;
		char token_label[sizeof(token_info.label) + 1];
		char *secret = NULL;
		size_t secret_len = 0, j;

		if (!steps[i].selector || !steps[i].selector[0]) {
			rv = CKR_ARGUMENTS_BAD;
			goto stage_failed;
		}
		/* Re-enumerate before every stage. A successful login may publish a
		 * further token slot, while existing clients keep their sessions. */
		rv = api->get_slot_list(CK_TRUE, NULL, &slot_count);
		if (rv != CKR_OK) {
			if (rv == CKR_TOKEN_NOT_PRESENT && missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		if (!slot_count) {
			rv = CKR_TOKEN_NOT_PRESENT;
			if (missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		if (slot_count > (CK_ULONG)(SIZE_MAX / sizeof(*slots))) {
			rv = CKR_HOST_MEMORY;
			goto stage_failed;
		}
		slot_capacity = slot_count;
		slots = calloc(slot_count, sizeof(*slots));
		if (!slots) {
			rv = CKR_HOST_MEMORY;
			goto stage_failed;
		}
		rv = api->get_slot_list(CK_TRUE, slots, &slot_count);
		if (rv != CKR_OK) {
			if (rv == CKR_TOKEN_NOT_PRESENT && missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		/* A token can appear while another stage is logging in. Never trust
		 * a provider that reports success with more slots than were allocated. */
		if (slot_count > slot_capacity) {
			rv = CKR_BUFFER_TOO_SMALL;
			goto stage_failed;
		}
		if (slot_count == 0) {
			rv = CKR_TOKEN_NOT_PRESENT;
			if (missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		rv = pkcs11_tool_resolve_token_selector(api, steps[i].selector,
				slots, slot_count, &slot);
		if (rv != CKR_OK) {
			if (rv == CKR_TOKEN_NOT_PRESENT && missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		for (j = 0; j < *sessions_opened; j++) {
			if (sessions[j].slot == slot) {
				rv = CKR_ARGUMENTS_BAD;
				goto stage_failed;
			}
		}
		rv = api->open_session(slot, session_flags, NULL, NULL, &session);
		if (rv != CKR_OK) {
			if (rv == CKR_TOKEN_NOT_PRESENT && missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		sessions[*sessions_opened].slot = slot;
		sessions[*sessions_opened].session = session;
		(*sessions_opened)++;
		free(slots);
		slots = NULL;
		rv = api->get_token_info(slot, &token_info);
		if (rv != CKR_OK) {
			if (rv == CKR_TOKEN_NOT_PRESENT && missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		memcpy(token_label, token_info.label, sizeof(token_info.label));
		token_label[sizeof(token_info.label)] = '\0';
		for (j = sizeof(token_info.label); j > 0 && token_label[j - 1] == ' '; j--)
			token_label[j - 1] = '\0';
		if (prompt(prompt_userdata, steps[i].prompt_label, token_label, &secret,
				&secret_len) != 0 || !secret) {
			rv = CKR_FUNCTION_CANCELED;
			goto stage_failed;
		}
		if (!secret_len) {
			rv = CKR_PIN_INVALID;
			goto stage_failed;
		}
		if (secret_len > (size_t)((CK_ULONG)-1)) {
			rv = CKR_ARGUMENTS_BAD;
			goto stage_failed;
		}
		/* Exactly one authentication call per requested stage. Never retry. */
		rv = api->login(session, CKU_USER, (CK_UTF8CHAR_PTR)secret,
				(CK_ULONG)secret_len);
		wipe_free(secret, secret_len);
		secret = NULL;
		if (rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN)
			goto stage_failed;
		rv = refresh_token_slots(api);
		if (rv != CKR_OK) {
			if (rv == CKR_TOKEN_NOT_PRESENT && missing_token)
				missing_token(missing_token_userdata, steps[i].selector);
			goto stage_failed;
		}
		continue;

stage_failed:
		if (failed_step)
			*failed_step = i;
		free(slots);
		wipe_free(secret, secret_len);
		(void)pkcs11_tool_close_login_sequence(api, sessions, sessions_opened);
		return rv;
	}
	return CKR_OK;
}
