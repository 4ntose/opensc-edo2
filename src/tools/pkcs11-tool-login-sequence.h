/* SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Generic multi-token interactive login support for pkcs11-tool.
 */

#ifndef PKCS11_TOOL_LOGIN_SEQUENCE_H
#define PKCS11_TOOL_LOGIN_SEQUENCE_H

#include <stddef.h>

#include "common/libpkcs11.h"

#define PKCS11_TOOL_LOGIN_SEQUENCE_MAX 16

struct pkcs11_tool_login_step {
	const char *selector;
	const char *prompt_label;
};

struct pkcs11_tool_login_session {
	CK_SLOT_ID slot;
	CK_SESSION_HANDLE session;
};

struct pkcs11_tool_login_api {
	CK_RV (*get_slot_list)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);
	CK_RV (*get_slot_info)(CK_SLOT_ID, CK_SLOT_INFO_PTR);
	CK_RV (*get_token_info)(CK_SLOT_ID, CK_TOKEN_INFO_PTR);
	CK_RV (*open_session)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR,
		CK_NOTIFY, CK_SESSION_HANDLE_PTR);
	CK_RV (*login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR,
		CK_ULONG);
	CK_RV (*close_session)(CK_SESSION_HANDLE);
};

typedef int (*pkcs11_tool_prompt_fn)(void *userdata, const char *prompt_label,
		const char *token_label, char **secret, size_t *secret_len);
typedef void (*pkcs11_tool_missing_token_fn)(void *userdata,
		const char *selector);

CK_RV pkcs11_tool_login_sequence(const struct pkcs11_tool_login_api *api,
		pkcs11_tool_prompt_fn prompt,
		void *prompt_userdata, pkcs11_tool_missing_token_fn missing_token,
		void *missing_token_userdata, const struct pkcs11_tool_login_step *steps,
		size_t step_count, CK_FLAGS session_flags,
		struct pkcs11_tool_login_session *sessions,
		size_t *sessions_opened, size_t *failed_step);

CK_RV pkcs11_tool_close_login_sequence(const struct pkcs11_tool_login_api *api,
		struct pkcs11_tool_login_session *sessions, size_t *sessions_opened);
CK_RV pkcs11_tool_login_once(CK_RV (*login)(CK_SESSION_HANDLE, CK_USER_TYPE,
		CK_UTF8CHAR_PTR, CK_ULONG), CK_SESSION_HANDLE session,
		CK_USER_TYPE user_type, CK_UTF8CHAR_PTR pin, CK_ULONG pin_len);
CK_RV pkcs11_tool_resolve_token_selector(const struct pkcs11_tool_login_api *api,
		const char *selector, const CK_SLOT_ID *slots, CK_ULONG slot_count,
		CK_SLOT_ID *slot_out);

#endif
