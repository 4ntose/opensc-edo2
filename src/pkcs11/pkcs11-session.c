/*
 * pkcs11-session.c: PKCS#11 functions for session management
 *
 * Copyright (C) 2001  Timo Teräs <timo.teras@iki.fi>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include "config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sc-pkcs11.h"
#include "edo2-session.h"

/* Opaque, process-local handles must not revive closed sessions when the
 * allocator reuses their address. Allocation is under the PKCS#11 lock. */
static CK_SESSION_HANDLE next_session_handle = 1;

/* Keep the reader's notification latched for the next enumeration. */
static void retire_edo2_card_sessions(struct sc_pkcs11_slot *slot)
{
	struct sc_pkcs11_card *card = slot->p11card;

	sc_edo2_end_pace(card->card);
	pkcs11_edo2_invalidate_card(slot, &sessions);
	for (size_t i = 0; i < list_size(&virtual_slots); i++) {
		struct sc_pkcs11_slot *other = list_get_at(&virtual_slots, i);

		if (other != slot && other->p11card == card)
			sc_pkcs11_close_all_sessions(other->id);
	}
	sc_pkcs11_close_all_sessions(slot->id);
}

CK_RV get_session(CK_SESSION_HANDLE hSession, struct sc_pkcs11_session **session)
{
	*session = list_seek(&sessions, &hSession);
	if (!*session)
		return CKR_SESSION_HANDLE_INVALID;
	{
		struct sc_pkcs11_slot *slot = (*session)->slot;

		if (pkcs11_edo2_slot(slot) && slot->reader &&
				(slot->reader->flags & (SC_READER_CARD_RESET_CONFIRMED |
				SC_READER_TRANSPORT_LOST | SC_READER_CARD_GENERATION_CHANGED |
				SC_READER_REMOVAL_CONFIRMED | SC_READER_REMOVED))) {
			retire_edo2_card_sessions(slot);
			*session = NULL;
			return CKR_SESSION_HANDLE_INVALID;
		}
		pkcs11_edo2_sync(slot, &sessions);
	}
	return CKR_OK;
}

CK_RV C_OpenSession(CK_SLOT_ID slotID,	/* the slot's ID */
		    CK_FLAGS flags,	/* defined in CK_SESSION_INFO */
		    CK_VOID_PTR pApplication,	/* pointer passed to callback */
		    CK_NOTIFY Notify,	/* notification callback function */
		    CK_SESSION_HANDLE_PTR phSession)
{				/* receives new session handle */
	CK_RV rv;
	struct sc_pkcs11_slot *slot;
	struct sc_pkcs11_session *session;

	if (!phSession)
		return CKR_ARGUMENTS_BAD;

	if (!(flags & CKF_SERIAL_SESSION))
		return CKR_SESSION_PARALLEL_NOT_SUPPORTED;

	if (flags & ~(CKF_SERIAL_SESSION | CKF_RW_SESSION))
		return CKR_ARGUMENTS_BAD;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	sc_log(context, "C_OpenSession(0x%lx)", slotID);

	rv = slot_get_token(slotID, &slot);
	if (rv != CKR_OK)
		goto out;

	/* Check that no conflicting sessions exist */
	if (!(flags & CKF_RW_SESSION) && (slot->login_user == CKU_SO)) {
		rv = CKR_SESSION_READ_WRITE_SO_EXISTS;
		goto out;
	}

	session = (struct sc_pkcs11_session *)calloc(1, sizeof(struct sc_pkcs11_session));
	if (session == NULL) {
		rv = CKR_HOST_MEMORY;
		goto out;
	}

	if (next_session_handle == CK_INVALID_HANDLE) {
		free(session);
		rv = CKR_HOST_MEMORY;
		goto out;
	}
	session->handle = next_session_handle;

	session->slot = slot;
	session->notify_callback = Notify;
	session->notify_data = pApplication;
	session->flags = flags;
	if (list_append(&sessions, session) < 0) {
		free(session);
		rv = CKR_HOST_MEMORY;
		goto out;
	}
	next_session_handle++;
	slot->nsessions++;
	*phSession = session->handle;
	sc_log(context, "C_OpenSession handle: 0x%lx", session->handle);

out:
	SC_LOG_RV("C_OpenSession() = %s", rv);
	sc_pkcs11_unlock();
	return rv;
}

/* Internal version of C_CloseSession that gets called with
 * the global lock held */
static CK_RV sc_pkcs11_close_session(CK_SESSION_HANDLE hSession)
{
	struct sc_pkcs11_slot *slot;
	struct sc_pkcs11_session *session;

	sc_log(context, "real C_CloseSession(0x%lx)", hSession);

	session = list_seek(&sessions, &hSession);
	if (!session)
		return CKR_SESSION_HANDLE_INVALID;

	/* If we're the last session using this slot, make sure
	 * we log out */
	slot = session->slot;
	slot->nsessions--;
	if (slot->nsessions == 0 && slot->login_user >= 0) {
		slot->login_user = -1;
		if (pkcs11_edo2_slot(slot)) {
			pkcs11_edo2_logout(slot, &sessions);
			/* The PKCS#15 logout hook clears credential caches. Its OpenSC
			 * implementation is software-only; PACE teardown above owns the
			 * eDO2 card security state. */
			if (slot->p11card && slot->p11card->framework &&
					slot->p11card->framework->logout)
				slot->p11card->framework->logout(slot);
		} else if (sc_pkcs11_conf.atomic)
			pop_all_login_states(slot);
		else {
			if (slot->p11card == NULL)
				return CKR_TOKEN_NOT_RECOGNIZED;
			slot->p11card->framework->logout(slot);
		}
	}
	for (size_t i = 0; i < SC_PKCS11_OPERATION_MAX; i++)
		sc_pkcs11_release_operation(&session->operation[i]);

	if (list_delete(&sessions, session) != 0)
		sc_log(context, "Could not delete session from list!");
	free(session);
	return CKR_OK;
}

/* Internal version of C_CloseAllSessions that gets called with
 * the global lock held */
CK_RV sc_pkcs11_close_all_sessions(CK_SLOT_ID slotID)
{
	CK_RV rv = CKR_OK, error;
	struct sc_pkcs11_session *session;
	unsigned int i;
	sc_log(context, "real C_CloseAllSessions(0x%lx) %d", slotID, list_size(&sessions));
	for (i = 0; i < list_size(&sessions); ) {
		session = list_get_at(&sessions, i);
		if (session->slot->id == slotID) {
			error = sc_pkcs11_close_session(session->handle);
			if (error == CKR_OK)
				continue; /* The next session now occupies this index. */
			rv = error;
		}
		i++;
	}
	return rv;
}

CK_RV C_CloseSession(CK_SESSION_HANDLE hSession)
{				/* the session's handle */
	CK_RV rv;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	sc_log(context, "C_CloseSession(0x%lx)", hSession);

	rv = sc_pkcs11_close_session(hSession);

	sc_pkcs11_unlock();
	return rv;
}

CK_RV C_CloseAllSessions(CK_SLOT_ID slotID)
{				/* the token's slot */
	CK_RV rv;
	struct sc_pkcs11_slot *slot;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	sc_log(context, "C_CloseAllSessions(0x%lx)", slotID);

	rv = slot_get_token(slotID, &slot);
	if (rv != CKR_OK)
		goto out;

	rv = sc_pkcs11_close_all_sessions(slotID);

out:
	sc_pkcs11_unlock();
	return rv;
}

/* PKCS #11 3.0 only */
CK_RV C_SessionCancel(CK_SESSION_HANDLE hSession,  /* the session's handle */
		      CK_FLAGS flags)      /* flags control which sessions are cancelled */
{
	struct sc_pkcs11_session *session;
	CK_RV rv;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	rv = get_session(hSession, &session);
	if (rv != CKR_OK)
		goto out;

	/* Ignore return value of the cancel operation as it is valid to
	 * cancel not started operation and it can not fail for other reasons */
	if (flags & CKF_ENCRYPT) {
		 /* unused */
	}
	if (flags & CKF_DECRYPT) {
		session_stop_operation(session, SC_PKCS11_OPERATION_DECRYPT);
	}
	if (flags & CKF_DIGEST) {
		session_stop_operation(session, SC_PKCS11_OPERATION_DIGEST);
	}
	if (flags & CKF_SIGN) {
		session_stop_operation(session, SC_PKCS11_OPERATION_SIGN);
	}
	if (flags & CKF_SIGN_RECOVER) {
		/* unused */
	}
	if (flags & CKF_VERIFY) {
		session_stop_operation(session, SC_PKCS11_OPERATION_VERIFY);
	}
	if (flags & CKF_VERIFY_RECOVER) {
		/* unused */
	}
	if (flags & CKF_GENERATE || flags & CKF_GENERATE_KEY_PAIR) {
		/* unused */
	}
	if (flags & CKF_WRAP) {
		session_stop_operation(session, SC_PKCS11_OPERATION_WRAP);
	}
	if (flags & CKF_UNWRAP) {
		session_stop_operation(session, SC_PKCS11_OPERATION_UNWRAP);
	}
	if (flags & CKF_DERIVE) {
		session_stop_operation(session, SC_PKCS11_OPERATION_DERIVE);
	}

out:
	sc_pkcs11_unlock();
	return rv;
}

CK_RV C_GetSessionInfo(CK_SESSION_HANDLE hSession,	/* the session's handle */
		       CK_SESSION_INFO_PTR pInfo)
{				/* receives session information */
	CK_RV rv;
	struct sc_pkcs11_session *session;
	struct sc_pkcs11_slot *slot;
	const char *name;
	int card_status = 0, logged_out = 0;

	if (pInfo == NULL_PTR)
		return CKR_ARGUMENTS_BAD;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	sc_log(context, "C_GetSessionInfo(hSession:0x%lx)", hSession);

	rv = get_session(hSession, &session);
	if (rv != CKR_OK)
		goto out;

	sc_log(context, "C_GetSessionInfo(slot:0x%lx)", session->slot->id);
	pInfo->slotID = session->slot->id;
	pInfo->flags = session->flags;
	pInfo->ulDeviceError = 0;

	slot = session->slot;
	card_status = slot_get_card_state(slot);
	if (card_status <= 0 || !(card_status & SC_READER_CARD_PRESENT) ||
			(card_status & SC_READER_CARD_CHANGED) ||
			(pkcs11_edo2_slot(slot) && (card_status & (SC_READER_CARD_GENERATION_CHANGED |
				SC_READER_REMOVAL_CONFIRMED | SC_READER_CARD_RESET_CONFIRMED |
				SC_READER_TRANSPORT_LOST)))) {
		if (pkcs11_edo2_slot(slot)) {
			/* Record the edge even if enumeration only sees reinsertion. */
			if (card_status == 0)
				sc_pkcs11_edo2_pace_confirm_absence(slot->p11card->reader);
			retire_edo2_card_sessions(slot);
		} else {
			slot->login_user = -1;
			sc_pkcs11_close_all_sessions(slot->id);
		}
		rv = CKR_SESSION_HANDLE_INVALID;
		goto out;
	}

	/* Check whether the user is logged in the card */
	pkcs11_edo2_sync(slot, &sessions);
	logged_out = pkcs11_edo2_slot(slot) ? !pkcs11_edo2_authenticated(slot) :
		(slot_get_logged_in_state(slot) & SC_PIN_STATE_LOGGED_OUT);
	if (slot->login_user == CKU_SO && !logged_out) {
		pInfo->state = CKS_RW_SO_FUNCTIONS;
	} else if ((slot->login_user == CKU_USER && !logged_out) || !(slot->token_info.flags & CKF_LOGIN_REQUIRED)) {
		pInfo->state = (session->flags & CKF_RW_SESSION)
		    ? CKS_RW_USER_FUNCTIONS : CKS_RO_USER_FUNCTIONS;
	} else {
		pInfo->state = (session->flags & CKF_RW_SESSION)
		    ? CKS_RW_PUBLIC_SESSION : CKS_RO_PUBLIC_SESSION;
	}

out:
	name = lookup_enum(RV_T, rv);
	if (name)
		sc_log(context, "C_GetSessionInfo(0x%lx) = %s", hSession, name);
	else
		sc_log(context, "C_GetSessionInfo(0x%lx) = 0x%lx", hSession, rv);
	sc_pkcs11_unlock();
	return rv;
}

CK_RV C_GetOperationState(CK_SESSION_HANDLE hSession,	/* the session's handle */
			  CK_BYTE_PTR pOperationState,	/* location receiving state */
			  CK_ULONG_PTR pulOperationStateLen)
{				/* location receiving state length */
	return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_SetOperationState(CK_SESSION_HANDLE hSession,	/* the session's handle */
			  CK_BYTE_PTR pOperationState,	/* the location holding the state */
			  CK_ULONG ulOperationStateLen,	/* location holding state length */
			  CK_OBJECT_HANDLE hEncryptionKey,	/* handle of en/decryption key */
			  CK_OBJECT_HANDLE hAuthenticationKey)
{				/* handle of sign/verify key */
	return CKR_FUNCTION_NOT_SUPPORTED;
}

static CK_RV edo2_record_login(struct sc_pkcs11_slot *slot)
{
	CK_RV rv = pkcs11_edo2_record_login(slot);

	if (rv != CKR_OK)
		return rv;
	for (size_t i = 0; i < list_size(&slot->objects); i++) {
		struct sc_pkcs11_object *object = list_get_at(&slot->objects, i);

		if (!(object->flags & SC_PKCS11_OBJECT_EDO2_PRIVATE))
			continue;
		object->handle = pkcs11_edo2_next_object_handle();
		if (object->handle == CK_INVALID_HANDLE)
			return CKR_HOST_MEMORY;
	}
	slot->p11card->edo2_published_generation = slot->edo2_pace_generation;
	return CKR_OK;
}

/* A card can hold only one outstanding PIN2 signing authorization.
 * Keep the grant in the operation, whose private data already binds the key. */
static CK_RV edo2_authorize_sign(struct sc_pkcs11_session *session,
		CK_CHAR_PTR pin, CK_ULONG pin_len)
{
	struct sc_pkcs11_slot *slot = session->slot;
	struct sc_pkcs11_operation *op;
	uint64_t generation;
	CK_RV rv;

	if (slot->edo2_role != PKCS11_EDO2_ROLE_PIN2 ||
			session_get_operation(session, SC_PKCS11_OPERATION_SIGN, &op) != CKR_OK)
		return CKR_OPERATION_NOT_INITIALIZED;
	if (slot->login_user != CKU_USER || !pkcs11_edo2_authenticated(slot))
		return CKR_USER_NOT_LOGGED_IN;

	for (size_t i = 0; i < list_size(&sessions); i++) {
		struct sc_pkcs11_session *other = list_get_at(&sessions, i);
		struct sc_pkcs11_operation *sign;

		if (other->slot == slot &&
				session_get_operation(other, SC_PKCS11_OPERATION_SIGN, &sign) == CKR_OK &&
				sign->edo2_sign_authorization)
			return CKR_FUNCTION_FAILED;
	}

	if (!slot->p11card->framework || !slot->p11card->framework->login)
		return CKR_FUNCTION_NOT_SUPPORTED;
	generation = slot->edo2_pace_generation;
	/* Use the normal eDO2 CHV command and PKCS#15 path; no discovery,
	 * credential cache, implicit VERIFY, or synthetic authentication. */
	rv = slot->p11card->framework->login(slot, CKU_CONTEXT_SPECIFIC, pin, pin_len);
	if (rv != CKR_OK) {
		session_stop_operation(session, SC_PKCS11_OPERATION_SIGN);
		return reset_login_state(slot, rv);
	}
	rv = reset_login_state(slot, rv);
	if (generation != slot->edo2_pace_generation || !pkcs11_edo2_authenticated(slot) ||
			session_get_operation(session, SC_PKCS11_OPERATION_SIGN, &op) != CKR_OK)
		return CKR_USER_NOT_LOGGED_IN;
	op->edo2_sign_authorization = generation;
	return CKR_OK;
}

CK_RV C_Login(CK_SESSION_HANDLE hSession,	/* the session's handle */
	      CK_USER_TYPE userType,	/* the user type */
	      CK_CHAR_PTR pPin,	/* the user's PIN */
	      CK_ULONG ulPinLen)
{				/* the length of the PIN */
	CK_RV rv;
	struct sc_pkcs11_session *session = NULL;
	struct sc_pkcs11_slot *slot = NULL;

	if (pPin == NULL_PTR && ulPinLen > 0)
		return CKR_ARGUMENTS_BAD;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	if (userType != CKU_USER && userType != CKU_SO && userType != CKU_CONTEXT_SPECIFIC) {
		rv = CKR_USER_TYPE_INVALID;
		goto out;
	}
	rv = get_session(hSession, &session);
	if (rv != CKR_OK)
		goto out;

	sc_log(context, "C_Login(0x%lx, %lu)", hSession, userType);

	slot = session->slot;
	if (pkcs11_edo2_slot(slot))
		pkcs11_edo2_safe_diagnostic("c-login-entry", 0,
				(unsigned long)slot->edo2_role, (unsigned long)userType);
	if (pkcs11_edo2_slot(slot) && userType != CKU_USER) {
		rv = userType == CKU_CONTEXT_SPECIFIC ?
			edo2_authorize_sign(session, pPin, ulPinLen) : CKR_USER_TYPE_INVALID;
		goto out;
	}

	if (!(slot->token_info.flags & CKF_USER_PIN_INITIALIZED) && userType == CKU_USER) {
		rv = CKR_USER_PIN_NOT_INITIALIZED;
		goto out;
	}

	/* TODO: check if context specific is valid */
	if (userType == CKU_CONTEXT_SPECIFIC) {
		if (slot->login_user == -1) {
			rv = CKR_OPERATION_NOT_INITIALIZED;
		}
		else   {
			rv = restore_login_state(slot);
			if (rv == CKR_OK && slot->p11card && slot->p11card->framework)
				rv = slot->p11card->framework->login(slot, userType, pPin, ulPinLen);
			rv = reset_login_state(slot, rv);
		}
	}
	else {
		sc_log(context, "C_Login() slot->login_user %i", slot->login_user);
		if (slot->login_user >= 0) {
			if ((CK_USER_TYPE) slot->login_user == userType)
				rv = CKR_USER_ALREADY_LOGGED_IN;
			else
				rv = CKR_USER_ANOTHER_ALREADY_LOGGED_IN;
			goto out;
		}

		rv = restore_login_state(slot);
		if (pkcs11_edo2_slot(slot))
			pkcs11_edo2_safe_diagnostic("restore-login-state", (long)rv, 0, 0);
		if (rv == CKR_OK) {
			sc_log(context, "C_Login() userType %li", userType);
			if (slot->p11card == NULL) {
				rv = CKR_TOKEN_NOT_RECOGNIZED;
				goto out;
			}
			rv = slot->p11card->framework->login(slot, userType, pPin, ulPinLen);
			if (pkcs11_edo2_slot(slot))
				pkcs11_edo2_safe_diagnostic("framework-login", (long)rv, 0, 0);
			sc_log(context, "fLogin() rv %li", rv);
		}
		if (rv == CKR_OK) {
			rv = pkcs11_edo2_slot(slot) ? edo2_record_login(slot) :
				push_login_state(slot, userType, pPin, ulPinLen);
			if (pkcs11_edo2_slot(slot))
				pkcs11_edo2_safe_diagnostic("record-login-state", (long)rv, 0, 0);
		}
		if (rv == CKR_OK)
			slot->login_user = (int) userType;
		else if (pkcs11_edo2_slot(slot)) {
			if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN1)
				pkcs11_edo2_failed_pin1(slot, &sessions);
			else if (slot->edo2_role == PKCS11_EDO2_ROLE_PIN2)
				pkcs11_edo2_failed_pin2(slot, &sessions);
			else {
				pkcs11_edo2_logout(slot, &sessions);
				/* A CAN login may have established PACE before a later
				 * framework step (such as PIN1 slot publication) failed.
				 * Clear PKCS#15 credential caches as well as the channel. */
				if (slot->p11card && slot->p11card->framework &&
						slot->p11card->framework->logout)
					slot->p11card->framework->logout(slot);
			}
		}
		rv = reset_login_state(slot, rv);
	}

out:
	if (slot && pkcs11_edo2_slot(slot))
		pkcs11_edo2_safe_diagnostic("c-login-return", (long)rv, 0, 0);
	sc_pkcs11_unlock();
	return rv;
}

/* PKCS #11 3.0 only */
CK_RV C_LoginUser(CK_SESSION_HANDLE hSession,	/* the session's handle */
		  CK_USER_TYPE userType,	/* the user type */
		  CK_CHAR_PTR pPin,	/* the user's PIN */
		  CK_ULONG ulPinLen, /* the length of the PIN */
		  CK_UTF8CHAR_PTR pUsername, /* the user's name */
		  CK_ULONG ulUsernameLen) /*the length of the user's name */
{
	return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_Logout(CK_SESSION_HANDLE hSession)
{				/* the session's handle */
	CK_RV rv;
	struct sc_pkcs11_session *session;
	struct sc_pkcs11_slot *slot;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	rv = get_session(hSession, &session);
	if (rv != CKR_OK)
		goto out;

	sc_log(context, "C_Logout(hSession:0x%lx)", hSession);

	slot = session->slot;

	if (slot->login_user >= 0) {
		slot->login_user = -1;
		if (pkcs11_edo2_slot(slot)) {
			pkcs11_edo2_logout(slot, &sessions);
			/* Clear PKCS#15 credential caches without taking ownership of
			 * PACE teardown or sending a card logout command. */
			if (slot->p11card && slot->p11card->framework &&
					slot->p11card->framework->logout)
				rv = slot->p11card->framework->logout(slot);
		} else if (sc_pkcs11_conf.atomic)
			pop_all_login_states(slot);
		else {
			if (!slot->p11card) {
				rv = CKR_TOKEN_NOT_RECOGNIZED;
				goto out;
			}
			rv = slot->p11card->framework->logout(slot);
		}
	} else
		rv = CKR_USER_NOT_LOGGED_IN;

out:
	sc_pkcs11_unlock();
	return rv;
}

CK_RV C_InitPIN(CK_SESSION_HANDLE hSession, CK_CHAR_PTR pPin, CK_ULONG ulPinLen)
{
	CK_RV rv;
	struct sc_pkcs11_session *session;
	struct sc_pkcs11_slot *slot;

	sc_log(context, "C_InitPIN() called, pin '%s'", pPin ? (char *) pPin : "<null>");
	if (pPin == NULL_PTR && ulPinLen > 0)
		return CKR_ARGUMENTS_BAD;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	session = list_seek(&sessions, &hSession);
	if (!session) {
		rv = CKR_SESSION_HANDLE_INVALID;
		goto out;
	}

	if (!(session->flags & CKF_RW_SESSION)) {
		rv = CKR_SESSION_READ_ONLY;
		goto out;
	}

	slot = session->slot;
	if (slot->login_user != CKU_SO) {
		rv = CKR_USER_NOT_LOGGED_IN;
	} else if (slot->p11card == NULL || slot->p11card->framework->init_pin == NULL) {
		rv = CKR_FUNCTION_NOT_SUPPORTED;
	} else {
		rv = restore_login_state(slot);
		if (rv == CKR_OK) {
			rv = slot->p11card->framework->init_pin(slot, pPin, ulPinLen);
			sc_log(context, "C_InitPIN() init-pin result %li", rv);
		}
		rv = reset_login_state(slot, rv);
	}

out:
	sc_pkcs11_unlock();
	return rv;
}

CK_RV C_SetPIN(CK_SESSION_HANDLE hSession,
	       CK_CHAR_PTR pOldPin, CK_ULONG ulOldLen, CK_CHAR_PTR pNewPin, CK_ULONG ulNewLen)
{
	CK_RV rv;
	struct sc_pkcs11_session *session;
	struct sc_pkcs11_slot *slot;

	if ((pOldPin == NULL_PTR && ulOldLen > 0) || (pNewPin == NULL_PTR && ulNewLen > 0))
		return CKR_ARGUMENTS_BAD;

	rv = sc_pkcs11_lock();
	if (rv != CKR_OK)
		return rv;

	session = list_seek(&sessions, &hSession);
	if (!session) {
		rv = CKR_SESSION_HANDLE_INVALID;
		goto out;
	}

	slot = session->slot;
	sc_log(context, "Changing PIN (session 0x%lx; login user %d)", hSession, slot->login_user);

	if (!(session->flags & CKF_RW_SESSION)) {
		rv = CKR_SESSION_READ_ONLY;
		goto out;
	}

	rv = restore_login_state(slot);
	if (rv == CKR_OK) {
		if (slot->p11card == NULL)
			return CKR_TOKEN_NOT_RECOGNIZED;
		rv = slot->p11card->framework->change_pin(slot, pOldPin, ulOldLen, pNewPin, ulNewLen);
	}
	rv = reset_login_state(slot, rv);

out:
	sc_pkcs11_unlock();
	return rv;
}
