/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/libpkcs11.h"
#include "tools/pkcs11-tool-login-sequence.h"

#define TEST_SLOT_BOOTSTRAP 17
#define TEST_SLOT_USER 93

struct mock_state {
	int publish_second;
	int suppress_second_publication;
	int duplicate_bootstrap;
	int report_growth_without_buffer_error;
	int fail_login_call;
	int fail_prompt_call;
	unsigned int login_calls;
	unsigned int slot_list_calls;
	unsigned int open_calls;
	unsigned int close_calls;
	unsigned int prompt_calls;
	unsigned int missing_token_reports;
	unsigned int reported_token_count;
	int missing_report_before_close;
	CK_SLOT_ID close_order[4];
	char prompt_names[4][32];
};

static struct mock_state state;
static unsigned int single_login_calls;

static CK_RV
mock_single_login(CK_SESSION_HANDLE session, CK_USER_TYPE user_type,
		CK_UTF8CHAR_PTR pin, CK_ULONG pin_len)
{
	single_login_calls++;
	return session == 41 && user_type == CKU_USER && pin && pin_len == 1 ?
			CKR_OK : CKR_ARGUMENTS_BAD;
}

static int
test_legacy_single_login_is_unchanged(void)
{
	CK_UTF8CHAR pin[] = "x";
	single_login_calls = 0;
	if (pkcs11_tool_login_once(mock_single_login, 41, CKU_USER, pin, 1) != CKR_OK)
		return 1;
	if (single_login_calls != 1)
		return 1;
	return pkcs11_tool_login_once(NULL, 41, CKU_USER, pin, 1) ==
			CKR_ARGUMENTS_BAD ? 0 : 1;
}

static CK_RV
mock_get_slot_list(CK_BBOOL token_present, CK_SLOT_ID_PTR slots,
		CK_ULONG_PTR count)
{
	CK_ULONG needed = 1;
	(void)token_present;
	if (!count)
		return CKR_ARGUMENTS_BAD;
	state.slot_list_calls++;
	if (state.publish_second)
		needed++;
	if (state.duplicate_bootstrap)
		needed++;
	if (slots && state.report_growth_without_buffer_error)
		needed++;
	if (!slots) {
		*count = needed;
		return CKR_OK;
	}
	if (*count < needed) {
		if (state.report_growth_without_buffer_error) {
			*count = needed;
			slots[0] = TEST_SLOT_BOOTSTRAP;
			return CKR_OK;
		}
		*count = needed;
		return CKR_BUFFER_TOO_SMALL;
	}
	slots[0] = TEST_SLOT_BOOTSTRAP;
	if (state.publish_second)
		slots[1] = TEST_SLOT_USER;
	if (state.duplicate_bootstrap)
		slots[needed - 1] = TEST_SLOT_BOOTSTRAP + 1;
	*count = needed;
	return CKR_OK;
}

static CK_RV
mock_get_slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info)
{
	if (!info || (slot != TEST_SLOT_BOOTSTRAP && slot != TEST_SLOT_USER &&
			slot != TEST_SLOT_BOOTSTRAP + 1))
		return CKR_SLOT_ID_INVALID;
	memset(info, ' ', sizeof(*info));
	memcpy(info->slotDescription, "Mock reader", 11);
	memcpy(info->manufacturerID, "OpenSC test", 11);
	return CKR_OK;
}

static CK_RV
mock_get_token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info)
{
	const char *label;
	if (!info)
		return CKR_ARGUMENTS_BAD;
	if (slot == TEST_SLOT_BOOTSTRAP || slot == TEST_SLOT_BOOTSTRAP + 1)
		label = "Bootstrap";
	else if (slot == TEST_SLOT_USER)
		label = "User token";
	else
		return CKR_SLOT_ID_INVALID;
	memset(info, ' ', sizeof(*info));
	memcpy(info->label, label, strlen(label));
	info->flags = CKF_TOKEN_INITIALIZED | CKF_LOGIN_REQUIRED |
		CKF_USER_PIN_INITIALIZED;
	info->ulMinPinLen = 1;
	info->ulMaxPinLen = 32;
	return CKR_OK;
}

static CK_RV
mock_open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app,
		CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session)
{
	(void)flags;
	(void)app;
	(void)notify;
	if (!session || (slot != TEST_SLOT_BOOTSTRAP && slot != TEST_SLOT_USER))
		return CKR_ARGUMENTS_BAD;
	state.open_calls++;
	*session = (CK_SESSION_HANDLE)slot + 1000;
	return CKR_OK;
}

static CK_RV
mock_login(CK_SESSION_HANDLE session, CK_USER_TYPE user_type,
		CK_UTF8CHAR_PTR secret, CK_ULONG secret_len)
{
	state.login_calls++;
	if (user_type != CKU_USER || session < 1000 || !secret || secret_len != 1)
		return CKR_ARGUMENTS_BAD;
	if (state.fail_login_call == (int)state.login_calls)
		return CKR_PIN_INCORRECT;
	if (session == TEST_SLOT_BOOTSTRAP + 1000 &&
			!state.suppress_second_publication)
		state.publish_second = 1;
	return CKR_OK;
}

static CK_RV
mock_close_session(CK_SESSION_HANDLE session)
{
	state.close_order[state.close_calls] = (CK_SLOT_ID)(session - 1000);
	state.close_calls++;
	return CKR_OK;
}

static int
mock_prompt(void *userdata, const char *prompt_label, const char *token_label,
		char **secret, size_t *secret_len)
{
	struct mock_state *mock = userdata;
	const char *label = prompt_label ? prompt_label : token_label;
	unsigned int i = mock->prompt_calls++;
	if (i >= 4 || !label)
		return -1;
	if (mock->fail_prompt_call == (int)(i + 1))
		return -1;
	strncpy(mock->prompt_names[i], label, sizeof(mock->prompt_names[i]) - 1);
	*secret = malloc(2);
	if (!*secret)
		return -1;
	(*secret)[0] = (char)('A' + i);
	(*secret)[1] = '\0';
	*secret_len = 1;
	return 0;
}

static void
mock_missing_token_report(void *userdata, const char *selector)
{
	struct mock_state *mock = userdata;
	CK_ULONG count = 0;
	mock->missing_token_reports++;
	mock->missing_report_before_close = mock->close_calls == 0 &&
		selector && strcmp(selector, "Missing token") == 0;
	if (mock_get_slot_list(CK_TRUE, NULL, &count) == CKR_OK)
		mock->reported_token_count = (unsigned int)count;
}

static void
reset_state(void)
{
	memset(&state, 0, sizeof(state));
}

static int
run_sequence(const struct pkcs11_tool_login_step *steps, size_t count,
		struct pkcs11_tool_login_session *sessions, size_t *opened,
		size_t *failed_step)
{
	const struct pkcs11_tool_login_api api = {
		mock_get_slot_list, mock_get_slot_info,
		mock_get_token_info,
		mock_open_session,
		mock_login,
		mock_close_session
	};
	return (int)pkcs11_tool_login_sequence(&api, mock_prompt, &state,
			mock_missing_token_report, &state, steps, count, CKF_SERIAL_SESSION,
			sessions, opened, failed_step);
}

static int
test_successful_dynamic_sequence(void)
{
	const struct pkcs11_tool_login_step steps[] = {
		{ "Bootstrap", "CAN" }, { "User token", "PIN1" }
	};
	struct pkcs11_tool_login_session sessions[2];
	size_t opened = 0, failed = 99;
	int rv;
	reset_state();
	rv = run_sequence(steps, 2, sessions, &opened, &failed);
	if (rv != CKR_OK || opened != 2 || state.login_calls != 2 ||
			state.prompt_calls != 2 || state.slot_list_calls != 8 ||
			strcmp(state.prompt_names[0], "CAN") ||
			strcmp(state.prompt_names[1], "PIN1") || failed != 0)
		return 1;
	{
		const struct pkcs11_tool_login_api api = {
			mock_get_slot_list, mock_get_slot_info, mock_get_token_info, mock_open_session,
			mock_login, mock_close_session
		};
		if (pkcs11_tool_close_login_sequence(&api, sessions, &opened) != CKR_OK)
			return 1;
	}
	return state.close_calls == 2 &&
		state.close_order[0] == TEST_SLOT_USER &&
		state.close_order[1] == TEST_SLOT_BOOTSTRAP ? 0 : 1;
}

static int
test_production_selector_matching(void)
{
	const struct pkcs11_tool_login_api api = {
		mock_get_slot_list, mock_get_slot_info, mock_get_token_info,
		mock_open_session, mock_login, mock_close_session
	};
	CK_SLOT_ID slots[] = { TEST_SLOT_BOOTSTRAP, TEST_SLOT_USER };
	CK_SLOT_ID resolved = CK_INVALID_HANDLE;
	reset_state();
	if (pkcs11_tool_resolve_token_selector(&api, "User token", slots, 2,
			&resolved) != CKR_OK || resolved != TEST_SLOT_USER)
		return 1;
	if (pkcs11_tool_resolve_token_selector(&api,
			"pkcs11:token=User%20token", slots, 2, &resolved) != CKR_OK ||
			resolved != TEST_SLOT_USER)
		return 1;
	if (pkcs11_tool_resolve_token_selector(&api,
			"pkcs11:token=User%20token?pin-value=synthetic", slots, 2,
			&resolved) != CKR_ARGUMENTS_BAD)
		return 1;
	state.duplicate_bootstrap = 1;
	{
		CK_SLOT_ID duplicate_slots[] = {
			TEST_SLOT_BOOTSTRAP, TEST_SLOT_USER, TEST_SLOT_BOOTSTRAP + 1
		};
		if (pkcs11_tool_resolve_token_selector(&api, "Bootstrap",
				duplicate_slots, 3, &resolved) != CKR_GENERAL_ERROR)
			return 1;
	}
	return 0;
}

static int
test_ambiguous_selector_stops_before_prompt(void)
{
	const struct pkcs11_tool_login_step steps[] = { { "Bootstrap", "stage" } };
	struct pkcs11_tool_login_session sessions[2];
	size_t opened = 0, failed = 99;
	int rv;
	reset_state();
	state.duplicate_bootstrap = 1;
	rv = run_sequence(steps, 1, sessions, &opened, &failed);
	return rv == CKR_GENERAL_ERROR && opened == 0 && state.prompt_calls == 0 &&
		state.login_calls == 0 && failed == 0 ? 0 : 1;
}

static int
test_failed_second_login_is_not_retried(void)
{
	const struct pkcs11_tool_login_step steps[] = {
		{ "Bootstrap", "CAN" }, { "User token", "PIN1" }
	};
	struct pkcs11_tool_login_session sessions[2];
	size_t opened = 0, failed = 99;
	int rv;
	reset_state();
	state.fail_login_call = 2;
	rv = run_sequence(steps, 2, sessions, &opened, &failed);
	return rv == CKR_PIN_INCORRECT && opened == 0 && state.login_calls == 2 &&
		state.prompt_calls == 2 && state.close_calls == 2 && failed == 1 &&
		state.close_order[0] == TEST_SLOT_USER &&
		state.close_order[1] == TEST_SLOT_BOOTSTRAP ? 0 : 1;
}

static int
test_prompt_failure_closes_session_without_login(void)
{
	const struct pkcs11_tool_login_step steps[] = { { "Bootstrap", "CAN" } };
	struct pkcs11_tool_login_session sessions[2];
	size_t opened = 0, failed = 99;
	int rv;
	reset_state();
	state.fail_prompt_call = 1;
	rv = run_sequence(steps, 1, sessions, &opened, &failed);
	return rv == CKR_FUNCTION_CANCELED && opened == 0 && state.prompt_calls == 1 &&
		state.login_calls == 0 && state.close_calls == 1 &&
		state.close_order[0] == TEST_SLOT_BOOTSTRAP && failed == 0 ? 0 : 1;
}

static int
test_published_token_miss_is_reported_before_cleanup(void)
{
	const struct pkcs11_tool_login_step steps[] = {
		{ "Bootstrap", "CAN" }, { "Missing token", "PIN1" }
	};
	struct pkcs11_tool_login_session sessions[2];
	size_t opened = 0, failed = 99;
	int rv;
	reset_state();
	state.publish_second = 0;
	state.suppress_second_publication = 0;
	rv = run_sequence(steps, 2, sessions, &opened, &failed);
	return rv == CKR_TOKEN_NOT_PRESENT && opened == 0 && state.login_calls == 1 &&
		state.prompt_calls == 1 && state.missing_token_reports == 1 &&
		state.reported_token_count == 2 && state.missing_report_before_close &&
		state.close_calls == 1 && state.close_order[0] == TEST_SLOT_BOOTSTRAP &&
		failed == 1 ? 0 : 1;
}

static int
test_unreported_slot_list_growth_fails_closed(void)
{
	const struct pkcs11_tool_login_step steps[] = { { "Bootstrap", "stage" } };
	struct pkcs11_tool_login_session sessions[2];
	size_t opened = 0, failed = 99;
	int rv;
	reset_state();
	state.report_growth_without_buffer_error = 1;
	rv = run_sequence(steps, 1, sessions, &opened, &failed);
	return rv == CKR_BUFFER_TOO_SMALL && opened == 0 &&
		state.prompt_calls == 0 && state.login_calls == 0 &&
		state.close_calls == 0 && failed == 0 ? 0 : 1;
}

int
main(void)
{
	int failures = 0;
	if (test_legacy_single_login_is_unchanged()) { fprintf(stderr, "legacy login test failed\n"); failures++; }
	if (test_production_selector_matching()) { fprintf(stderr, "selector matching test failed\n"); failures++; }
	if (test_successful_dynamic_sequence()) { fprintf(stderr, "successful sequence test failed\n"); failures++; }
	if (test_ambiguous_selector_stops_before_prompt()) { fprintf(stderr, "ambiguity test failed\n"); failures++; }
	if (test_failed_second_login_is_not_retried()) { fprintf(stderr, "no-retry test failed\n"); failures++; }
	if (test_prompt_failure_closes_session_without_login()) { fprintf(stderr, "prompt failure cleanup test failed\n"); failures++; }
	if (test_published_token_miss_is_reported_before_cleanup()) { fprintf(stderr, "published-token diagnostic test failed\n"); failures++; }
	if (test_unreported_slot_list_growth_fails_closed()) { fprintf(stderr, "slot list growth test failed\n"); failures++; }
	if (failures)
		fprintf(stderr, "pkcs11-tool login-sequence tests failed: %d\n", failures);
	return failures ? 1 : 0;
}
