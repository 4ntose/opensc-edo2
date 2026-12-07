/* Mock APDU regression tests for the e-Dowod 2.1 verified file paths. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "libopensc/internal.h"
#include "libopensc/cards.h"
#include "libopensc/card-edo2.h"
#include "libopensc/pkcs15.h"
#include "libopensc/pace.h"
#include "scconf/scconf.h"
#include "sm/sm-eac.h"

/* Synthetic reference used by offline-only PIN1 callback coverage. */
#define SYNTHETIC_PIN1_REFERENCE 0x7Fu

static unsigned int tx_count;
static int fail_select;
static const u8 *expected_fid;
static size_t expected_aid_len;
static const u8 *expected_aid_value;
static int fail_aid_select;
static int logical_select_mock_active;
static unsigned int logical_select_count;
static const u8 *expected_can;
static const u8 *expected_pace_input;
static int pin_cmd_called;
static int mock_pace_calls;
static int mock_pace_fail_first;
static int pace_cardaccess_sequence;
static unsigned int pace_sequence_step;
static int auto_pace_application_sequence;
static unsigned int auto_pace_application_step;
static unsigned int auto_pace_fail_at;
static unsigned int reader_lock_depth;
static unsigned int reader_lock_calls;
static unsigned int reader_lock_failures;
static int reader_lock_error;
static unsigned int reader_unlock_calls;
static const u8 *expected_path_sequence;
static size_t expected_path_sequence_len;
static unsigned int path_sequence_step;
static unsigned int path_sequence_fail_at;
static int path_sequence_active;
static int iso_path_active;
static unsigned int iso_path_transmissions;
static int pin1_apdu_active;
static u8 pin1_response_sw1, pin1_response_sw2;
static unsigned int pin1_apdu_count;
static unsigned int verify_expected_reference = SYNTHETIC_PIN1_REFERENCE;
static size_t verify_expected_lc = 8;
static const u8 *verify_expected_data;
static int mse_apdu_active;
static unsigned int mse_apdu_count;
static u8 expected_mse_key_reference;
static u8 expected_mse_algorithm_reference;
static int hash_apdu_active;
static unsigned int hash_apdu_count;
static size_t hash_outer_lc_expected;
static int hash_apdu_fail;
static int hash_response_mismatch;
static int signing_stage;
static int sign_apdu_active;
static unsigned int sign_apdu_count;
static int sign_response_mode;
static unsigned int signing_transport_count;
static u8 expected_data[64];
static size_t expected_data_len;
static u8 expected_hash[48];
static size_t expected_hash_len;

static const u8 synthetic_p384_order[48] = {
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
	0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
	0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73
};

/* EAC AES SM encodes this 50-byte even-INS data field as DO87: one padding
 * indicator plus one 64-byte cipher block, with a two-byte TLV header; DO8E
 * contributes ten bytes. A Case 3 command has no DO97. */
static size_t expected_eac_sm_case3_lc(size_t plaintext_len)
{
	size_t cipher_len = ((plaintext_len + 1) / 16 + 1) * 16;
	return 2 + 1 + cipher_len + 10;
}

static size_t expected_eac_sm_response_capacity(size_t plaintext_capacity)
{
	size_t cipher_len = ((plaintext_capacity + 1) / 16 + 1) * 16;
	return 4 + 2 + 8 + 2 + 2 + cipher_len;
}

int __real_sc_transmit_apdu(sc_card_t *card, sc_apdu_t *apdu);

#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE) && defined(MSG_NOSIGNAL) && defined(MSG_DONTWAIT)
static int fail_aid_transport;

/* Some build sandboxes deny even AF_UNIX datagram sends. In that case
 * check the driver records and flags with a bounded transport double. */
static int mock_cache_pair[2] = { -1, -1 };
static char mock_cache_records[16][256];
static size_t mock_cache_lengths[16], mock_cache_read, mock_cache_count;

ssize_t __real_send(int fd, const void *buf, size_t len, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
	if (mock_cache_pair[0] < 0 || fd != mock_cache_pair[0])
		return __real_send(fd, buf, len, flags);
	assert((flags & MSG_DONTWAIT) != 0);
	if (fcntl(fd, F_GETFD) < 0)
		return -1;
	if (fcntl(mock_cache_pair[1], F_GETFD) < 0) {
		assert((flags & MSG_NOSIGNAL) != 0);
		errno = EPIPE;
		return -1;
	}
	if (mock_cache_count == sizeof(mock_cache_lengths) / sizeof(mock_cache_lengths[0])) {
		errno = EAGAIN;
		return -1;
	}
	assert(len <= sizeof(mock_cache_records[0]));
	memcpy(mock_cache_records[mock_cache_count], buf, len);
	mock_cache_lengths[mock_cache_count++] = len;
	return (ssize_t)len;
}

static ssize_t cache_diag_receive(int fd, char *record, size_t capacity)
{
	if (fd != mock_cache_pair[1])
		return recv(fd, record, capacity, MSG_DONTWAIT);
	if (mock_cache_read == mock_cache_count) {
		mock_cache_read = mock_cache_count = 0;
		errno = EAGAIN;
		return -1;
	}
	size_t length = mock_cache_lengths[mock_cache_read];
	assert(length <= capacity);
	memcpy(record, mock_cache_records[mock_cache_read++], length);
	return (ssize_t)length;
}

static void expect_cache_event(int fd, const char *expected)
{
	char record[256];
	ssize_t length = cache_diag_receive(fd, record, sizeof(record));

	if (length != (ssize_t)strlen(expected))
		fprintf(stderr, "Expected cache record of length %zu, got %zd: %s",
				strlen(expected), length, expected);
	assert(length == (ssize_t)strlen(expected));
	assert(memcmp(record, expected, (size_t)length) == 0);
}

static void expect_cache_queue_empty(int fd)
{
	char byte;

	assert(cache_diag_receive(fd, &byte, sizeof(byte)) < 0);
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
}
#endif

int __wrap_sc_transmit_apdu(sc_card_t *card, sc_apdu_t *apdu)
{
	if (logical_select_mock_active) {
		assert(card->sm_ctx.sm_mode == SM_MODE_TRANSMIT);
		assert((card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) ==
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED));
		assert(apdu->ins == 0xA4);
		logical_select_count++;
		if (apdu->p1 == 0x04) {
			assert(apdu->cse == SC_APDU_CASE_4_SHORT);
			assert(apdu->lc == expected_aid_len &&
					apdu->datalen == expected_aid_len);
			assert(apdu->le == 256 && apdu->resp != NULL);
			if (expected_aid_value)
				assert(memcmp(apdu->data, expected_aid_value,
						expected_aid_len) == 0);
#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE) && defined(MSG_NOSIGNAL) && defined(MSG_DONTWAIT)
			if (fail_aid_transport)
				return SC_ERROR_TRANSMIT_FAILED;
#endif
			if (fail_aid_select) {
				apdu->sw1 = 0x6A;
				apdu->sw2 = 0x82;
				return SC_SUCCESS;
			}
		} else if (apdu->p1 == 0x00 && apdu->p2 == 0x00 &&
				apdu->datalen == 2) {
			assert(apdu->cse == SC_APDU_CASE_4_SHORT);
			assert(apdu->lc == 2 && apdu->le == 256);
			assert(expected_fid && apdu->data[0] == expected_fid[0] &&
					apdu->data[1] == expected_fid[1]);
		} else {
			assert(!"unexpected logical SELECT in post-PACE mock");
		}
		apdu->resplen = 0;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (mse_apdu_active && apdu->ins == 0x22) {
		const u8 expected_mse[] = {
			0x80, 0x01, expected_mse_algorithm_reference, 0x84, 0x01,
			expected_mse_key_reference
		};
		assert(apdu->cla == 0x00 && apdu->ins == 0x22);
		assert(apdu->p1 == 0x41 && apdu->p2 == 0xB6);
		assert(apdu->cse == SC_APDU_CASE_3_SHORT);
		assert(apdu->lc == sizeof(expected_mse) &&
				apdu->datalen == sizeof(expected_mse));
		assert(memcmp(apdu->data, expected_mse, sizeof(expected_mse)) == 0);
		assert(apdu->data[0] == 0x80 && apdu->data[1] == 0x01 &&
				apdu->data[2] == expected_mse_algorithm_reference);
		assert(apdu->data[3] == 0x84 && apdu->data[4] == 0x01 &&
				apdu->data[5] == expected_mse_key_reference);
		assert(apdu->flags & SC_APDU_FLAGS_NO_RETRY_WL);
		assert(apdu->flags & SC_APDU_FLAGS_NO_GET_RESP);
		assert(card->sm_ctx.sm_mode == SM_MODE_TRANSMIT);
		assert((card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) ==
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED));
		mse_apdu_count++;
		signing_transport_count++;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (hash_apdu_active && apdu->ins == 0x2A && apdu->p1 == 0x90) {
		assert(signing_stage == 0);
		assert(apdu->cla == 0x00 && apdu->ins == 0x2A);
		assert(apdu->p1 == 0x90 && apdu->p2 == 0xA0);
		assert(apdu->cse == SC_APDU_CASE_3_SHORT);
		assert(apdu->lc == expected_hash_len + 2 &&
				apdu->datalen == expected_hash_len + 2);
		assert(apdu->data != NULL && apdu->data[0] == 0x90 &&
				apdu->data[1] == expected_hash_len);
		assert(memcmp(apdu->data + 2, expected_hash,
				expected_hash_len) == 0);
		assert(apdu->le == 0);
		hash_outer_lc_expected = expected_eac_sm_case3_lc(apdu->datalen);
		assert(hash_outer_lc_expected ==
				(expected_hash_len == 48 ? 77 : 61));
		assert(apdu->resp != NULL && apdu->resplen == 64);
		assert(expected_eac_sm_response_capacity(apdu->resplen) >= 83);
		assert(apdu->flags & SC_APDU_FLAGS_NO_RETRY_WL);
		assert(apdu->flags & SC_APDU_FLAGS_NO_GET_RESP);
		assert(card->sm_ctx.sm_mode == SM_MODE_TRANSMIT);
		assert((card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) ==
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED));
		hash_apdu_count++;
		signing_transport_count++;
		signing_stage = 1;
		if (hash_apdu_fail) {
			apdu->sw1 = 0x69;
			apdu->sw2 = 0x85;
			return SC_SUCCESS;
		}
		memcpy(apdu->resp, expected_hash, expected_hash_len);
		if (hash_response_mismatch)
			apdu->resp[0] ^= 0x01;
		apdu->resplen = expected_hash_len;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (sign_apdu_active) {
		size_t response_len = 96;
		assert(signing_stage == 1);
		assert(apdu->cla == 0x00 && apdu->ins == 0x2A);
		assert(apdu->p1 == 0x9E && apdu->p2 == 0x9A);
		assert(apdu->cse == SC_APDU_CASE_2_SHORT);
		assert(apdu->lc == 0 && apdu->datalen == 0 && apdu->data == NULL);
		assert(apdu->le == SC_MAX_APDU_RESP_SIZE);
		assert(apdu->resp != NULL && apdu->resplen >= 96);
		assert(apdu->flags & SC_APDU_FLAGS_NO_RETRY_WL);
		assert(apdu->flags & SC_APDU_FLAGS_NO_GET_RESP);
		assert(card->sm_ctx.sm_mode == SM_MODE_TRANSMIT);
		assert((card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
				SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) ==
				(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED));
		memset(apdu->resp, 0, 96);
		if (sign_response_mode == 1)
			response_len = 95;
		else if (sign_response_mode == 6)
			response_len = 97;
		else if (sign_response_mode == 7) {
			memcpy(apdu->resp, synthetic_p384_order, 48);
			apdu->resp[47]++;
		}
		else if (sign_response_mode == 8) {
			static const u8 der_signature[] = {
				0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01
			};
			memcpy(apdu->resp, der_signature, sizeof(der_signature));
			response_len = sizeof(der_signature);
		}
		else if (sign_response_mode == 2)
			apdu->resp[95] = 1; /* r = 0, s = 1 */
		else if (sign_response_mode == 3)
			apdu->resp[47] = 1; /* r = 1, s = 0 */
		else if (sign_response_mode == 4)
			memcpy(apdu->resp, synthetic_p384_order, 48);
		else if (sign_response_mode == 5)
			memcpy(apdu->resp + 48, synthetic_p384_order, 48);
		else {
			apdu->resp[47] = 1; /* valid fixed-width r = 1 */
			apdu->resp[95] = 1; /* valid fixed-width s = 1 */
		}
		apdu->resplen = response_len;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		sign_apdu_count++;
		signing_transport_count++;
		signing_stage = 2;
		return SC_SUCCESS;
	}
	if (!pin1_apdu_active)
		return __real_sc_transmit_apdu(card, apdu);
	pin1_apdu_count++;
	assert(apdu->ins == 0x20 && apdu->p1 == 0x00);
	assert(apdu->p2 == verify_expected_reference);
	assert(apdu->cse == SC_APDU_CASE_3_SHORT &&
			apdu->lc == verify_expected_lc &&
			apdu->datalen == verify_expected_lc);
	assert(apdu->data != NULL);
	if (verify_expected_data)
		assert(memcmp(apdu->data, verify_expected_data,
				verify_expected_lc) == 0);
	assert(apdu->flags & SC_APDU_FLAGS_NO_RETRY_WL);
	assert(apdu->flags & SC_APDU_FLAGS_NO_GET_RESP);
	assert(card->sm_ctx.sm_mode == SM_MODE_TRANSMIT);
	assert((card->sm_ctx.sm_flags & (SC_SM_FLAGS_REQUIRED |
			SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED)) ==
			(SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAIL_CLOSED));
	apdu->sw1 = pin1_response_sw1;
	apdu->sw2 = pin1_response_sw2;
	return SC_SUCCESS;
}

static int prepare_sign_env(sc_card_t *card, u8 key_reference,
		unsigned long algorithm_flags)
{
	struct sc_security_env senv;
	unsigned int before = mse_apdu_count;
	int r;

	memset(&senv, 0, sizeof(senv));
	senv.algorithm = SC_ALGORITHM_EC;
	senv.operation = SC_SEC_OPERATION_SIGN;
	senv.algorithm_flags = algorithm_flags;
	senv.flags = SC_SEC_ENV_KEY_REF_PRESENT;
	senv.key_ref[0] = key_reference;
	senv.key_ref_len = 1;
	r = card->ops->set_security_env(card, &senv, 0);
	assert(mse_apdu_count == before);
	if (r != SC_SUCCESS)
		fprintf(stderr, "prepare_sign_env failed rc=%d flags=0x%lx\n",
			r, algorithm_flags);
	return r;
}

struct simulated_pin_transport {
	int sm_available;
	int response;
	unsigned int callback_count;
	unsigned int transmissions;
};

static struct simulated_pin_transport pin_transport;

static unsigned int pkcs15_verify_callbacks;

static int capture_pkcs15_verify(sc_card_t *card,
		struct sc_pin_cmd_data *data, int *tries_left)
{
	(void)card;
	(void)tries_left;
	assert(data->cmd == SC_PIN_CMD_VERIFY);
	assert(data->pin_type == SC_AC_CHV);
	assert(data->pin_reference == SYNTHETIC_PIN1_REFERENCE);
	assert(data->pin1.data != NULL && data->pin1.len == 4);
	assert(data->pin1.min_length == 4 && data->pin1.max_length == 8);
	assert(data->pin1.pad_length == 8 && data->pin1.pad_char == 0xFF);
	assert(data->pin1.encoding == SC_PIN_ENCODING_ASCII);
	assert(data->flags & SC_PIN_CMD_NEED_PADDING);
	pkcs15_verify_callbacks++;
	return SC_SUCCESS;
}

static int bytes_contain(const unsigned char *haystack, size_t haystack_len,
		const unsigned char *needle, size_t needle_len)
{
	size_t i;
	if (!needle_len || needle_len > haystack_len)
		return 0;
	for (i = 0; i <= haystack_len - needle_len; i++)
		if (memcmp(haystack + i, needle, needle_len) == 0)
			return 1;
	return 0;
}

/* This callback models a future PIN transport without choosing APDU bytes.
 * It retains no credential data and represents the SM gate and one response. */
static int simulated_pin_transport(sc_card_t *card,
		struct sc_pin_cmd_data *data, int *tries_left)
{
	(void)card;
	(void)tries_left;
	pin_transport.callback_count++;
	assert(data->cmd == SC_PIN_CMD_VERIFY);
	assert(data->pin_type == SC_AC_CHV);
	assert(data->pin_reference == SYNTHETIC_PIN1_REFERENCE);
	assert(data->pin1.data != NULL && data->pin1.len == 4);
	if (!pin_transport.sm_available)
		return SC_ERROR_CARD_RESET_REQUIRED;
	pin_transport.transmissions++;
	return pin_transport.response;
}

/* Compile card-edo2.c and iso7816.c into this test so the driver's real
 * selection callback and the real ISO SELECT-by-AID helper are exercised. */
size_t sc_get_max_recv_size(const sc_card_t *card)
{
	return card->max_recv_size;
}

size_t sc_get_max_send_size(const sc_card_t *card)
{
	return card->max_send_size;
}

unsigned short bebytes2ushort(const u8 *buf)
{
	return (unsigned short)(((unsigned short)buf[0] << 8) | buf[1]);
}

static int mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	(void)reader;
	tx_count++;
	if (iso_path_active) {
		/* The generic ISO7816 helper represents SC_PATH_TYPE_PATH as one
		 * SELECT-by-path APDU. Path bytes are synthetic; never print them. */
		assert(apdu->ins == 0xA4);
		assert(apdu->p1 == 0x08 && apdu->p2 == 0x00);
		assert(apdu->cse == SC_APDU_CASE_4_SHORT);
		assert(apdu->lc == expected_path_sequence_len);
		assert(apdu->datalen == expected_path_sequence_len);
		assert(apdu->data != NULL);
		assert(memcmp(apdu->data, expected_path_sequence,
				expected_path_sequence_len) == 0);
		assert(apdu->le == 256 && apdu->resp != NULL);
		assert(apdu->resplen >= 2);
		apdu->resp[0] = 0x62;
		apdu->resp[1] = 0x00;
		apdu->resplen = 2;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		iso_path_transmissions++;
		return SC_SUCCESS;
	}
	if (path_sequence_active) {
		size_t component = (size_t)path_sequence_step * 2;
		size_t component_count = expected_path_sequence_len / 2;
		assert(apdu->ins == 0xA4);
		assert(component_count > 0 && path_sequence_step < component_count);
		assert(apdu->cse == SC_APDU_CASE_4_SHORT);
		assert(apdu->lc == 2 && apdu->datalen == 2);
		assert(apdu->data[0] == expected_path_sequence[component]);
		assert(apdu->data[1] == expected_path_sequence[component + 1]);
		assert(apdu->le == 256 && apdu->resp != NULL);
		if (path_sequence_step + 1 < component_count) {
			/* Non-final FIDs are path directories; their byte values are
			 * opaque and need not have a 0xDF high byte. */
			assert(apdu->p1 == 0x01 && apdu->p2 == 0x04);
		} else {
			/* Final FID uses generic selection and may identify either an
			 * EF or DF, so P1=00 is required. */
			assert(apdu->p1 == 0x00 && apdu->p2 == 0x00);
		}
		path_sequence_step++;
		apdu->resplen = 0;
		if (path_sequence_fail_at != 0 &&
				path_sequence_step == path_sequence_fail_at) {
			apdu->sw1 = 0x6A;
			apdu->sw2 = 0x86;
			return SC_SUCCESS;
		}
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (pace_cardaccess_sequence) {
		assert(reader_lock_depth == 1);
		if (auto_pace_application_sequence && auto_pace_application_step == 0) {
			static const u8 emrtd_aid[] = {
				0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01
			};
			assert(apdu->ins == 0xA4 && apdu->p1 == 0x04 &&
					apdu->p2 == 0x00);
			assert(apdu->cse == SC_APDU_CASE_4_SHORT &&
					apdu->lc == sizeof(emrtd_aid) && apdu->le == 256);
			assert(apdu->data && memcmp(apdu->data, emrtd_aid,
					sizeof(emrtd_aid)) == 0);
			auto_pace_application_step++;
			apdu->resplen = 0;
			apdu->sw1 = auto_pace_fail_at == 1 ? 0x6A : 0x90;
			apdu->sw2 = auto_pace_fail_at == 1 ? 0x82 : 0x00;
			return SC_SUCCESS;
		}
		switch (pace_sequence_step++) {
		case 0: /* historical SELECT MF: 00 A4 00 00 00 */
			assert(apdu->ins == 0xA4 && apdu->p1 == 0x00
					&& apdu->p2 == 0x00);
			assert(apdu->cse == SC_APDU_CASE_2_SHORT);
			assert(apdu->lc == 0 && apdu->le == 256);
			if (auto_pace_fail_at == 2) {
				apdu->sw1 = 0x6A;
				apdu->sw2 = 0x86;
				return SC_SUCCESS;
			}
			break;
		case 1: /* historical SELECT FID 011C, P2=00, Le=256 */
			assert(apdu->ins == 0xA4 && apdu->p1 == 0x00
					&& apdu->p2 == 0x00);
			assert(apdu->cse == SC_APDU_CASE_4_SHORT);
			assert(apdu->lc == 2 && apdu->datalen == 2);
			assert(apdu->data[0] == 0x01 && apdu->data[1] == 0x1C);
			assert(apdu->le == 256);
			if (auto_pace_fail_at == 3) {
				apdu->sw1 = 0x6A;
				apdu->sw2 = 0x86;
				return SC_SUCCESS;
			}
			break;
		case 2: /* READ BINARY offset zero */
			assert(apdu->ins == 0xB0 && apdu->p1 == 0x00
					&& apdu->p2 == 0x00);
			assert(apdu->cse == SC_APDU_CASE_2_SHORT && apdu->le == 256);
			assert(apdu->resp != NULL);
			assert(apdu->resplen >= expected_data_len);
			memcpy(apdu->resp, expected_data, expected_data_len);
			apdu->resplen = expected_data_len;
			apdu->sw1 = 0x90;
			apdu->sw2 = 0x00;
			return SC_SUCCESS;
		case 3: /* bounded read's EOF probe after the 42-byte fixture */
			assert(apdu->ins == 0xB0 && apdu->p1 == 0x00
					&& apdu->p2 == expected_data_len);
			apdu->resplen = 0;
			apdu->sw1 = 0x6B;
			apdu->sw2 = 0x00;
			return SC_SUCCESS;
		default:
			assert(!"unexpected APDU in historical PACE CardAccess sequence");
		}
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (apdu->ins == 0xA4 && apdu->p1 == 0x00 && apdu->p2 == 0x0C) {
		assert(apdu->cse == SC_APDU_CASE_3_SHORT);
		assert(apdu->lc == 2 && apdu->datalen == 2);
		assert(apdu->data[0] == expected_fid[0]);
		assert(apdu->data[1] == expected_fid[1]);
		assert(apdu->le == 0 && apdu->resp == NULL);
		if (fail_select) {
			apdu->sw1 = 0x6A;
			apdu->sw2 = 0x86;
			return SC_SUCCESS;
		}
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (apdu->ins == 0xA4 && apdu->p1 == 0x00 && apdu->p2 == 0x00) {
		if (apdu->datalen == 2) {
			assert(apdu->cse == SC_APDU_CASE_4_SHORT);
			assert(apdu->lc == 2 && apdu->le == 256);
			assert(apdu->resp != NULL);
			assert(apdu->resplen == SC_MAX_APDU_RESP_SIZE);
			assert(apdu->data[0] == expected_fid[0]);
			assert(apdu->data[1] == expected_fid[1]);
			apdu->resplen = 0;
			apdu->sw1 = 0x90;
			apdu->sw2 = 0x00;
			return SC_SUCCESS;
		}
		/* Unknown absolute paths still use the legacy MF operation. */
		apdu->sw1 = 0x6A;
		apdu->sw2 = 0x86;
		return SC_SUCCESS;
	}
	if (apdu->ins == 0xA4 && apdu->p1 == 0x04) {
		/* Exercise the real edo2_select_name() caller through its ISO helper:
		 * SELECT-by-AID is Case 4 with Le=256 and full response capacity. */
		assert(apdu->cse == SC_APDU_CASE_4_SHORT);
		assert(apdu->lc == expected_aid_len);
		assert(apdu->datalen == expected_aid_len);
		if (expected_aid_value)
			assert(memcmp(apdu->data, expected_aid_value,
					expected_aid_len) == 0);
		assert(apdu->le == 256);
		assert(apdu->resp != NULL);
		assert(apdu->resplen == SC_MAX_APDU_RESP_SIZE);
		/* Selecting an AID is distinct from selecting either known EF. */
		if (fail_aid_select) {
			apdu->sw1 = 0x6A;
			apdu->sw2 = 0x82;
			return SC_SUCCESS;
		}
		apdu->resplen = 0;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (apdu->ins == 0xA4 && apdu->p1 == 0x02 && apdu->p2 == 0x04) {
		/* AID-relative EF selection keeps the legacy current-DF operation. */
		assert(apdu->datalen == 2);
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	if (apdu->ins == 0xB0) {
		size_t offset = ((size_t)apdu->p1 << 8) | apdu->p2;
		size_t amount;
		assert(apdu->resp != NULL);
		assert(offset <= expected_data_len);
		if (offset == expected_data_len) {
			apdu->resplen = 0;
			apdu->sw1 = 0x6B;
			apdu->sw2 = 0x00;
			return SC_SUCCESS;
		}
		amount = expected_data_len - offset;
		if (amount > apdu->resplen)
			amount = apdu->resplen;
		memcpy(apdu->resp, expected_data + offset, amount);
		apdu->resplen = amount;
		apdu->sw1 = 0x90;
		apdu->sw2 = 0x00;
		return SC_SUCCESS;
	}
	assert(!"unexpected APDU in eDO2 selection test");
	return SC_ERROR_INTERNAL;
}

static int mock_lock(sc_reader_t *reader)
{
	(void)reader;
	reader_lock_calls++;
	if (reader_lock_failures) {
		reader_lock_failures--;
		return reader_lock_error;
	}
	reader_lock_depth++;
	return SC_SUCCESS;
}

static int mock_unlock(sc_reader_t *reader)
{
	(void)reader;
	assert(reader_lock_depth > 0);
	reader_lock_depth--;
	reader_unlock_calls++;
	return SC_SUCCESS;
}

static int mock_reset(sc_reader_t *reader, int cold_reset)
{
	(void)reader;
	(void)cold_reset;
	return SC_SUCCESS;
}

static int capture_verify_cmd(sc_card_t *card, struct sc_pin_cmd_data *data,
		int *tries_left)
{
	(void)card;
	(void)tries_left;
	assert(data->cmd == SC_PIN_CMD_VERIFY);
	assert(data->pin_type == SC_AC_CHV);
	assert(data->pin_reference == PACE_PIN_ID_CAN);
	assert(data->flags == 0);
	assert(data->pin1.len == 6);
	assert(data->pin1.data == expected_can);
	assert(data->pin1.logged_in == SC_PIN_STATE_UNKNOWN);
	pin_cmd_called++;
	return SC_SUCCESS;
}

/* Replace OpenPACE in this mock test: exercise the driver's state transitions
 * without cryptography, a reader, or a physical card. */
int perform_pace(sc_card_t *card, struct establish_pace_channel_input input,
		struct establish_pace_channel_output *output,
		enum eac_tr_version tr_version)
{
	(void)tr_version;
	assert(input.pin_id == PACE_PIN_ID_CAN);
	assert(input.pin_length == 6);
	assert(input.pin != NULL);
	if (auto_pace_application_sequence)
		assert(reader_lock_depth == 1 && auto_pace_application_step == 1);
	if (expected_pace_input)
		assert(memcmp(input.pin, expected_pace_input, input.pin_length) == 0);
	/* The eDO2 driver supplies the historical MF/EF offset-read result to
	 * perform_pace(), so OpenSC must not issue the generic SFI read here. */
	mock_pace_calls++;
	assert(output->ef_cardaccess != NULL);
	assert(output->ef_cardaccess_length == expected_data_len);
	assert(memcmp(output->ef_cardaccess, expected_data,
			expected_data_len) == 0);
	if (mock_pace_fail_first && mock_pace_calls == 1)
		return SC_ERROR_CARD_CMD_FAILED;
	card->sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	return SC_SUCCESS;
}

static void set_test_auto_pace_config(sc_context_t *ctx, const char *text)
{
	scconf_block **blocks;
	if (ctx->conf)
		scconf_free(ctx->conf);
	ctx->conf = scconf_new(NULL);
	assert(ctx->conf != NULL);
	if (text)
		assert(scconf_parse_string(ctx->conf, text) == 1);
	else
		assert(scconf_parse_string(ctx->conf, "app default { }") == 1);
	blocks = scconf_find_blocks(ctx->conf, NULL, "app", "default");
	assert(blocks && blocks[0]);
	ctx->conf_blocks[0] = blocks[0];
	free(blocks);
	ctx->conf_blocks[1] = NULL;
}

static void run_read_path(sc_card_t *card, const u8 fid[2],
		const u8 *path, size_t pathlen, int expected_txs)
{
	sc_path_t p;
	sc_file_t *file = NULL;
	u8 out[64];
	int r;

	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_PATH;
	memcpy(p.value, path, pathlen);
	p.len = pathlen;
	expected_fid = fid;
	tx_count = 0;
	r = sc_select_file(card, &p, &file);
	assert(r == SC_SUCCESS);
	assert(file != NULL && file->type == SC_FILE_TYPE_WORKING_EF);
	assert(file->ef_structure == SC_FILE_EF_TRANSPARENT);
	assert(tx_count == 1);
	assert(sc_read_binary(card, 0, out, expected_data_len, NULL)
			== (int)expected_data_len);
	assert(memcmp(out, expected_data, expected_data_len) == 0);
	assert(tx_count == (unsigned int)expected_txs);
	sc_file_free(file);
}

/* Exercise the generic ISO7816 builder with synthetic values only. The PIN
 * and reference are fixtures, not values observed from an eDO2 card. */
static void test_iso7816_verify_builder(sc_card_t *card)
{
	static const u8 synthetic_pin[] = { '2', '4', '6', '8' };
	struct sc_pin_cmd_data data;
	struct sc_apdu apdu;
	u8 encoded[16];

	memset(&data, 0, sizeof(data));
	memset(&apdu, 0, sizeof(apdu));
	memset(encoded, 0, sizeof(encoded));
	data.cmd = SC_PIN_CMD_VERIFY;
	data.pin_type = SC_AC_CHV;
	data.pin_reference = 0x7E; /* synthetic reference */
	data.pin1.data = synthetic_pin;
	data.pin1.len = sizeof(synthetic_pin);
	data.pin1.min_length = sizeof(synthetic_pin);
	data.pin1.max_length = sizeof(synthetic_pin);
	data.pin1.encoding = SC_PIN_ENCODING_ASCII;
	assert(iso7816_build_pin_apdu(card, &apdu, &data, encoded,
			sizeof(encoded)) == SC_SUCCESS);
	assert(apdu.ins == 0x20 && apdu.p1 == 0x00 && apdu.p2 == 0x7E);
	assert(apdu.cse == SC_APDU_CASE_3_SHORT && apdu.lc == 4 &&
			apdu.datalen == 4 && apdu.data == encoded);
	assert(memcmp(encoded, synthetic_pin, sizeof(synthetic_pin)) == 0);

	memset(&data, 0, sizeof(data));
	memset(&apdu, 0, sizeof(apdu));
	memset(encoded, 0, sizeof(encoded));
	data.cmd = SC_PIN_CMD_VERIFY;
	data.pin_type = SC_AC_CHV;
	data.pin_reference = 0x7E;
	data.flags = SC_PIN_CMD_NEED_PADDING;
	data.pin1.data = synthetic_pin;
	data.pin1.len = sizeof(synthetic_pin);
	data.pin1.min_length = sizeof(synthetic_pin);
	data.pin1.max_length = 8;
	data.pin1.pad_length = 8;
	data.pin1.pad_char = 0xFF;
	data.pin1.encoding = SC_PIN_ENCODING_ASCII;
	assert(iso7816_build_pin_apdu(card, &apdu, &data, encoded,
			sizeof(encoded)) == SC_SUCCESS);
	assert(apdu.ins == 0x20 && apdu.p1 == 0x00 && apdu.p2 == 0x7E);
	assert(apdu.cse == SC_APDU_CASE_3_SHORT && apdu.lc == 8 &&
			apdu.datalen == 8 && apdu.data == encoded);
	assert(memcmp(encoded, synthetic_pin, sizeof(synthetic_pin)) == 0);
	assert(encoded[4] == 0xFF && encoded[5] == 0xFF &&
			encoded[6] == 0xFF && encoded[7] == 0xFF);
}

int main(void)
{
	static const struct sc_reader_operations reader_ops = {
		.transmit = mock_transmit,
		.lock = mock_lock,
		.unlock = mock_unlock,
		.reset = mock_reset
	};
	static const u8 dir_fid[] = { 0x2F, 0x00 };
	static const u8 ca_fid[] = { 0x01, 0x1C };
	static const u8 dir_path[] = { 0x3F, 0x00, 0x2F, 0x00 };
	static const u8 ca_path[] = { 0x3F, 0x00, 0x01, 0x1C };
	static const u8 other_path[] = { 0x3F, 0x00, 0x01, 0x01 };
	static const u8 aid[] = { 0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01 };
	static const u8 sscd_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
		0x00, 0x00, 0x01, 0x63, 0x42, 0x00
	};
	static const u8 emrtd_aid[] = {
		0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01
	};
	static const u8 can[] = { '1', '2', '3', '4', '5', '6' };
	static const u8 auto_config_can[] = { '0', '0', '1', '2', '3', '4' };
	static const u8 synthetic_pin1[] = { '2', '4', '6', '8' };
	static const u8 cardaccess_fixture[] = {
		0x31, 0x28, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00,
		0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x06, 0x04,
		0x02, 0x01, 0x02, 0x02, 0x01, 0x10,
		0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00,
		0x07, 0x02, 0x02, 0x04, 0x02, 0x04, 0x02, 0x01,
		0x02, 0x02, 0x01, 0x10
	};
	sc_context_t ctx;
	sc_reader_t reader;
	sc_card_t card;
	struct sc_card_operations card_ops;
	sc_card_driver_t *driver;
	int (*driver_pin_cmd)(struct sc_card *, struct sc_pin_cmd_data *, int *);
	sc_path_t p;
	sc_path_t app_sdo_path;
	sc_file_t *file = NULL;
	int r;
	int tries_left;
	struct sc_app_info app_sscd, app_emrtd;

	/* Signing authorization is bound to the PrKDF key reference and its PIN
	 * role. Neither authenticated PIN can authorize the other role's key. */
	assert(sc_edo2_sign_role_for_key(0x02, 0x02, 0x03, 1, 0) ==
			SC_EDO2_SIGN_ROLE_PIN1);
	assert(sc_edo2_sign_role_for_key(0x02, 0x02, 0x03, 0, 1) ==
			SC_EDO2_SIGN_ROLE_NONE);
	assert(sc_edo2_sign_role_for_key(0x03, 0x02, 0x03, 0, 1) ==
			SC_EDO2_SIGN_ROLE_PIN2);
	assert(sc_edo2_sign_role_for_key(0x03, 0x02, 0x03, 1, 0) ==
			SC_EDO2_SIGN_ROLE_NONE);
	assert(sc_edo2_sign_role_for_key(0x04, 0x02, 0x03, 1, 1) ==
			SC_EDO2_SIGN_ROLE_NONE);
	assert(sc_edo2_sign_role_for_key(0x02, 0x02, 0x02, 1, 1) ==
			SC_EDO2_SIGN_ROLE_NONE);

	memset(&ctx, 0, sizeof(ctx));
	memset(&reader, 0, sizeof(reader));
	memset(&card, 0, sizeof(card));
	reader.ctx = &ctx;
	reader.ops = &reader_ops;
	card.ctx = &ctx;
	card.reader = &reader;
	card.max_send_size = 255;
	card.max_recv_size = 256;
	test_iso7816_verify_builder(&card);
	driver = sc_get_edo2_driver();
	assert(driver && driver->ops);
	driver_pin_cmd = driver->ops->pin_cmd;
	card_ops = *driver->ops;
	card.ops = &card_ops;

	/* Synthetic EF.DIR response; the READ BINARY path is a mock, not hardware. */
	expected_data[0] = 0x61;
	expected_data[1] = 0x00;
	expected_data_len = 2;
	run_read_path(&card, dir_fid, dir_path, sizeof(dir_path), 2);
	/* EF.CardAccess bytes are the card's reported fixture, also mock-transmitted. */
	memcpy(expected_data, cardaccess_fixture, sizeof(cardaccess_fixture));
	expected_data_len = sizeof(cardaccess_fixture);
	run_read_path(&card, ca_fid, ca_path, sizeof(ca_path), 2);

	/* AID selection stays separate; it does not trigger an MF SELECT. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	expected_aid_len = sizeof(aid);
	memcpy(p.value, aid, sizeof(aid));
	p.len = sizeof(aid);
	tx_count = 0;
	assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
	assert(tx_count == 1 && file != NULL);
	sc_file_free(file);
	file = NULL;
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	expected_aid_len = sizeof(sscd_aid);
	memcpy(p.value, sscd_aid, sizeof(sscd_aid));
	p.len = sizeof(sscd_aid);
	tx_count = 0;
	assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
	assert(tx_count == 1 && file != NULL);
	sc_file_free(file);
	file = NULL;

	/* An explicit AID path remains relative to that application. It must not
	 * take the no-AID direct-MF-child shortcut or insert SELECT MF. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_PATH;
	expected_aid_len = sizeof(aid);
	memcpy(p.aid.value, aid, sizeof(aid));
	p.aid.len = sizeof(aid);
	memcpy(p.value, dir_path, sizeof(dir_path));
	p.len = sizeof(dir_path);
	expected_fid = dir_fid;
	tx_count = 0;
	assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
	assert(tx_count == 2 && file != NULL);
	sc_file_free(file);
	file = NULL;

	/* PKCS#15 Path objects may carry the application AID with a standalone
	 * FILE_ID. Verify the actual driver callback uses a valid Case 4 response
	 * buffer before issuing its FID SELECT as well. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_FILE_ID;
	expected_aid_len = sizeof(aid);
	memcpy(p.aid.value, aid, sizeof(aid));
	p.aid.len = sizeof(aid);
	memcpy(p.value, dir_fid, sizeof(dir_fid));
	p.len = sizeof(dir_fid);
	expected_fid = dir_fid;
	tx_count = 0;
	assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
	assert(tx_count == 2 && file != NULL);
	sc_file_free(file);
	file = NULL;

	/* Unrecognized MF children retain the old MF selection and propagate its
	 * actual 6A86 status instead of suppressing or translating the APDU. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_PATH;
	memcpy(p.value, other_path, sizeof(other_path));
	p.len = sizeof(other_path);
	expected_fid = dir_fid;
	tx_count = 0;
	fail_select = 1;
	r = sc_select_file(&card, &p, NULL);
	assert(r == SC_ERROR_INCORRECT_PARAMETERS);
	assert(tx_count == 1);
	fail_select = 0;

	/* Reproduce the valid PKCS#15 Path shape reported on-card, with synthetic
	 * FIDs: six components, no AID, and no MF prefix. Verify the driver's real
	 * callback selects every non-final component as a DF and the final
	 * potentially-EF-or-DF component by generic FID selection. */
	{
		static const u8 multi_fid_path[] = {
			0x50, 0x11, 0x50, 0x12, 0x50, 0x13,
			0x50, 0x14, 0x50, 0x15, 0x50, 0x16
		};
		memset(&p, 0, sizeof(p));
		p.type = SC_PATH_TYPE_PATH;
		memcpy(p.value, multi_fid_path, sizeof(multi_fid_path));
		p.len = sizeof(multi_fid_path);
		expected_path_sequence = multi_fid_path;
		expected_path_sequence_len = sizeof(multi_fid_path);
		path_sequence_step = 0;
		path_sequence_fail_at = 0;
		path_sequence_active = 1;
		tx_count = 0;
		assert(sc_select_file(&card, &p, NULL) == SC_SUCCESS);
		assert(path_sequence_step == 6 && tx_count == 6);
		fprintf(stdout,
			"eDO2 traversal mock: SELECT count=%u final_status=9000\n",
			tx_count);

		/* A failure in an intermediate SELECT propagates immediately; the
		 * driver must not continue to later components. 6A86 maps to -1205. */
		path_sequence_step = 0;
		path_sequence_fail_at = 3;
		tx_count = 0;
		assert(sc_select_file(&card, &p, NULL) == SC_ERROR_INCORRECT_PARAMETERS);
		assert(path_sequence_step == 3 && tx_count == 3);
		fprintf(stdout,
			"eDO2 traversal failure mock: component=%u SW=6A86 rc=%d later_SELECTs=0\n",
			path_sequence_step, SC_ERROR_INCORRECT_PARAMETERS);
		path_sequence_active = 0;

		/* Compare the same synthetic path through OpenSC's standard ISO7816
		 * SELECT-by-path callback. It should be one Case 4 command, with no
		 * per-component SELECTs; capture only safe header/count/SW metadata. */
		card.ops = sc_get_iso7816_driver()->ops;
		iso_path_active = 1;
		iso_path_transmissions = 0;
		tx_count = 0;
		file = NULL;
		assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
		assert(file != NULL);
		assert(iso_path_transmissions == 1 && tx_count == 1);
		fprintf(stdout,
			"ISO7816 path mock: SELECT count=%u P1=08 P2=00 Lc=%lu Le=256 SW=9000\n",
			tx_count, (unsigned long)expected_path_sequence_len);
		sc_file_free(file);
		file = NULL;
		iso_path_active = 0;
		card.ops = &card_ops;
	}

	/* Invalid odd-length paths are rejected before any reader traffic. */
	p.len = 3;
	tx_count = 0;
	assert(sc_select_file(&card, &p, NULL) == SC_ERROR_INVALID_ARGUMENTS);
	assert(tx_count == 0);

	/* sc_verify() must construct the exact VERIFY/CHV/CAN request expected by
	 * edo2_pin_cmd: zero flags, six ASCII digits, CAN reference 0x02. */
	expected_can = can;
	card.ops->pin_cmd = capture_verify_cmd;
	pin_cmd_called = 0;
	assert(sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
			NULL) == SC_SUCCESS);
	assert(pin_cmd_called == 1);
	card.ops->pin_cmd = driver_pin_cmd;

#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)
	/* PACE failure latches unknown state. The driver's actual reset callback
	 * must clear it, allowing one later explicit VERIFY; success then remains
	 * stable without another PACE invocation. OpenPACE itself is mocked above. */
	/* The synthetic card never passes through sc_connect_card(), so assign the
	 * matched profile explicitly before testing eDO2 state helpers. */
	card.type = SC_CARD_TYPE_EDO2;
	assert(driver->ops->init(&card) == SC_SUCCESS);
	assert(card.ops->pin_cmd == driver_pin_cmd);
	/* Exercise the actual PKCS#15 VERIFY bridge using synthetic metadata.
	 * This validates field mapping only; the capture callback does not create
	 * or transmit a card APDU. */
	{
		struct sc_pkcs15_card p15;
		struct sc_pkcs15_auth_info pin_info;
		struct sc_pkcs15_object pin_object;

		memset(&p15, 0, sizeof(p15));
		memset(&pin_info, 0, sizeof(pin_info));
		memset(&pin_object, 0, sizeof(pin_object));
		p15.card = &card;
		p15.opts.use_pin_cache = 0;
		pin_info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
		pin_info.auth_method = SC_AC_CHV;
		pin_info.attrs.pin.reference = SYNTHETIC_PIN1_REFERENCE;
		pin_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
		pin_info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_NEEDS_PADDING;
		pin_info.attrs.pin.min_length = 4;
		pin_info.attrs.pin.stored_length = 8;
		pin_info.attrs.pin.max_length = 8;
		pin_info.attrs.pin.pad_char = 0xFF;
		pin_object.data = &pin_info;
		card.ops->pin_cmd = capture_pkcs15_verify;
		pkcs15_verify_callbacks = 0;
		assert(sc_pkcs15_verify_pin(&p15, &pin_object, synthetic_pin1,
				sizeof(synthetic_pin1)) == SC_SUCCESS);
		assert(pkcs15_verify_callbacks == 1);
		card.ops->pin_cmd = driver_pin_cmd;
	}
	/* The production eDO2 callback must reject a synthetic non-CAN
	 * authentication reference before PACE or card transport. Capture its
	 * redacted diagnostics and assert that the synthetic PIN bytes are absent. */
	{
		FILE *diagnostic_log = tmpfile();
		unsigned char logbuf[8192];
		size_t loglen;
		int saved_debug = ctx.debug;

		assert(diagnostic_log != NULL);
		ctx.debug_file = diagnostic_log;
		ctx.debug = SC_LOG_DEBUG_NORMAL;
		tx_count = 0;
		mock_pace_calls = 0;
		r = sc_verify(&card, SC_AC_CHV, SYNTHETIC_PIN1_REFERENCE,
				synthetic_pin1, sizeof(synthetic_pin1), &tries_left);
		assert(r == SC_ERROR_NOT_SUPPORTED);
		assert(tx_count == 0 && mock_pace_calls == 0);
		assert(fflush(diagnostic_log) == 0);
		assert(fseek(diagnostic_log, 0, SEEK_SET) == 0);
		loglen = fread(logbuf, 1, sizeof(logbuf), diagnostic_log);
		assert(!ferror(diagnostic_log));
		assert(loglen < sizeof(logbuf));
		assert(!bytes_contain(logbuf, loglen, synthetic_pin1,
				sizeof(synthetic_pin1)));
		ctx.debug = saved_debug;
		ctx.debug_file = NULL;
		assert(fclose(diagnostic_log) == 0);
	}

	/* Exercise OpenSC's real sc_pin_cmd()/sc_verify() dispatch with a
	 * synthetic transport. The mock intentionally has no APDU encoding: it
	 * verifies one callback/one response, no automatic retry, and an SM gate. */
	card.ops->pin_cmd = simulated_pin_transport;
	pin_transport = (struct simulated_pin_transport) {
		.sm_available = 1,
		.response = SC_ERROR_SECURITY_STATUS_NOT_SATISFIED
	};
	assert(sc_verify(&card, SC_AC_CHV, SYNTHETIC_PIN1_REFERENCE,
			synthetic_pin1, sizeof(synthetic_pin1), &tries_left)
		== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(pin_transport.callback_count == 1);
	assert(pin_transport.transmissions == 1);
	/* Loss of SM is rejected before the simulated transport; no retry occurs. */
	pin_transport = (struct simulated_pin_transport) {
		.sm_available = 0,
		.response = SC_SUCCESS
	};
	assert(sc_verify(&card, SC_AC_CHV, SYNTHETIC_PIN1_REFERENCE,
			synthetic_pin1, sizeof(synthetic_pin1), &tries_left)
		== SC_ERROR_CARD_RESET_REQUIRED);
	assert(pin_transport.callback_count == 1);
	assert(pin_transport.transmissions == 0);
	card.ops->pin_cmd = driver_pin_cmd;

	expected_fid = ca_fid;
	mock_pace_calls = 0;
	mock_pace_fail_first = 1;
	/* Reproduce utility ordering: successful reset, plain eMRTD AID SELECT,
	 * then sc_verify() with the hidden six-digit CAN buffer. */
	assert(card.reset_callback != NULL);
	card.reset_callback(&card);
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	expected_aid_len = sizeof(aid);
	memcpy(p.value, aid, sizeof(aid));
	p.len = sizeof(aid);
	tx_count = 0;
	assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
	assert(tx_count == 1 && file != NULL);
	sc_file_free(file);
	file = NULL;
	/* Reproduce the utility order and the inner historical sequence exactly:
	 * eMRTD AID (above), then VERIFY -> SELECT MF -> SELECT FID 011C -> READ
	 * from offset zero (plus the bounded EOF probe) -> perform_pace fixture. */
	tx_count = 0;
	mock_pace_calls = 0;
	mock_pace_fail_first = 1;
	pace_cardaccess_sequence = 1;
	pace_sequence_step = 0;
	tries_left = -1;
	r = sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
			&tries_left);
	if (r != SC_ERROR_CARD_CMD_FAILED)
		fprintf(stderr, "mock first PACE result=%d calls=%d\n", r,
			mock_pace_calls);
	assert(r == SC_ERROR_CARD_CMD_FAILED);
	assert(mock_pace_calls == 1);
	assert(pace_sequence_step == 4);
	assert(tx_count == 4);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAIL_CLOSED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_REQUIRED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	assert(sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
			&tries_left) == SC_ERROR_CARD_RESET_REQUIRED);
	assert(mock_pace_calls == 1 && tx_count == 4);
	assert(card.reset_callback != NULL);
	card.reset_callback(&card);
	pace_cardaccess_sequence = 0;
	assert(!(card.sm_ctx.sm_flags & (SC_SM_FLAGS_FAIL_CLOSED
			| SC_SM_FLAGS_REQUIRED | SC_SM_FLAGS_FAILED)));
	/* The retry is an explicit mock scenario after reset; preserve utility
	 * order by selecting eMRTD again before the one VERIFY call. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	expected_aid_len = sizeof(aid);
	memcpy(p.value, aid, sizeof(aid));
	p.len = sizeof(aid);
	tx_count = 0;
	assert(sc_select_file(&card, &p, &file) == SC_SUCCESS);
	assert(tx_count == 1 && file != NULL);
	sc_file_free(file);
	file = NULL;
	tx_count = 0;
	pace_cardaccess_sequence = 1;
	pace_sequence_step = 0;
	assert(sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
			&tries_left) == SC_SUCCESS);
	assert(mock_pace_calls == 2);
	assert(pace_sequence_step == 4 && tx_count == 4);
	pace_cardaccess_sequence = 0;
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAIL_CLOSED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_REQUIRED);
	mock_pace_fail_first = 0;
	assert(sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
			&tries_left) == SC_SUCCESS);
	assert(mock_pace_calls == 2);
	/* AID selection made before PACE is not evidence for the new channel. */
	assert(!sc_edo2_selected_aid_is_current(&card, aid, sizeof(aid)));
	assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));

	/* Record the SSCD only after its real driver SELECT succeeds under the
	 * current fail-closed PACE generation. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	memcpy(p.value, sscd_aid, sizeof(sscd_aid));
	p.len = sizeof(sscd_aid);
	expected_aid_len = sizeof(sscd_aid);
	expected_aid_value = sscd_aid;
	logical_select_count = 0;
	logical_select_mock_active = 1;
	assert(sc_select_file(&card, &p, NULL) == SC_SUCCESS);
	assert(logical_select_count == 1);
	assert(sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));
	expected_aid_value = NULL;

	/* A successful file SELECT inside the selected application preserves the
	 * application identity. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_FILE_ID;
	memcpy(p.value, dir_fid, sizeof(dir_fid));
	p.len = sizeof(dir_fid);
	expected_fid = dir_fid;
	logical_select_count = 0;
	assert(sc_select_file(&card, &p, NULL) == SC_SUCCESS);
	assert(logical_select_count == 1);
	assert(sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));

	/* A different successfully selected AID replaces the cache. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	memcpy(p.value, aid, sizeof(aid));
	p.len = sizeof(aid);
	expected_aid_len = sizeof(aid);
	expected_aid_value = aid;
	logical_select_count = 0;
	assert(sc_select_file(&card, &p, NULL) == SC_SUCCESS);
	assert(logical_select_count == 1);
	assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));
	assert(sc_edo2_selected_aid_is_current(&card, aid, sizeof(aid)));
	memset(&app_sdo_path, 0, sizeof(app_sdo_path));
	app_sdo_path.type = SC_PATH_TYPE_PATH;
	app_sdo_path.aid.len = sizeof(sscd_aid);
	memcpy(app_sdo_path.aid.value, sscd_aid, sizeof(sscd_aid));
	app_sdo_path.count = -1;
	expected_aid_len = sizeof(sscd_aid);
	expected_aid_value = sscd_aid;
#if defined(MSG_NOSIGNAL) && defined(MSG_DONTWAIT)
	int cache_pair[2];
	char cache_fd[16], store_event[256];
	char result_event[256];

	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cache_pair) == 0);
	if (__real_send(cache_pair[0], "probe", 5, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
		assert(errno == EPERM || errno == EACCES);
		mock_cache_pair[0] = cache_pair[0];
		mock_cache_pair[1] = cache_pair[1];
		puts("AID cache diagnostic AF_UNIX send denied; using transport double");
	} else {
		char probe[5];
		assert(recv(cache_pair[1], probe, sizeof(probe), MSG_DONTWAIT) == 5);
	}
	assert(unsetenv("OPENSC_EDO2_CACHE_DIAG_FD") == 0);
	assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid, sizeof(sscd_aid)));
	expect_cache_queue_empty(cache_pair[1]);
	puts("AID cache diagnostic default disabled: PASS");
	assert(setenv("OPENSC_DEBUG", "0", 1) == 0);
	assert(ctx.debug == 0);
	snprintf(cache_fd, sizeof(cache_fd), "%d", cache_pair[0]);
	assert(setenv("OPENSC_EDO2_CACHE_DIAG_FD", cache_fd, 1) == 0);
#endif
	logical_select_count = 0;
	assert(sc_edo2_select_sdo_application_if_needed(&card,
			&app_sdo_path) == SC_SUCCESS);
	assert(logical_select_count == 1);
	assert(sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));
	/* Repeating the exact application-SDO request is a no-op only because
	 * that exact AID is still known selected in this PACE generation. */
	assert(sc_edo2_select_sdo_application_if_needed(&card,
			&app_sdo_path) == SC_SUCCESS);
	assert(logical_select_count == 1);
#if defined(MSG_NOSIGNAL) && defined(MSG_DONTWAIT)
	expect_cache_event(cache_pair[1], "eDO2 cache event=MISS valid=1 aid_match=0 reader_match=1 pace_generation_match=1\n");
	expect_cache_event(cache_pair[1], "eDO2 cache event=SELECT-BEGIN caller=edo2_select_name\n");
	expect_cache_event(cache_pair[1], "eDO2 cache event=SELECT-END result=0 sw=9000\n");
	expect_cache_event(cache_pair[1], "eDO2 cache event=INVALIDATE valid_before=1 caller=edo2_select_file_tracked reason=selected-application-updated\n");
	snprintf(store_event, sizeof(store_event),
			"eDO2 cache event=STORE aid_len=%lu reader_match=1 pace_generation_match=1 caller=edo2_select_file_tracked\n",
			(unsigned long)sizeof(sscd_aid));
	expect_cache_event(cache_pair[1], store_event);
	for (int i = 0; i < 2; i++)
		expect_cache_event(cache_pair[1], "eDO2 cache event=HIT valid=1 aid_match=1 reader_match=1 pace_generation_match=1\n");
	expect_cache_queue_empty(cache_pair[1]);
	puts("AID cache diagnostic ordering, redacted exact records and debug=0: PASS");

	fail_aid_transport = 1;
	assert(sc_select_file(&card, &app_sdo_path, NULL) == SC_ERROR_TRANSMIT_FAILED);
	fail_aid_transport = 0;
	expect_cache_event(cache_pair[1], "eDO2 cache event=SELECT-BEGIN caller=edo2_select_name\n");
	snprintf(result_event, sizeof(result_event),
			"eDO2 cache event=SELECT-END result=%d sw=unavailable\n",
			SC_ERROR_TRANSMIT_FAILED);
	expect_cache_event(cache_pair[1], result_event);
	expect_cache_event(cache_pair[1], "eDO2 cache event=INVALIDATE valid_before=1 caller=edo2_select_file_tracked reason=select-failed\n");
	expect_cache_queue_empty(cache_pair[1]);
	puts("AID cache diagnostic status 9000 vs unavailable: PASS");

	/* Fill the real queue, then invoke the production path under a deadline. */
	unsigned int fills;
	for (fills = 0; fills < 10000; fills++) {
		if (send(cache_pair[0], store_event, strlen(store_event), MSG_DONTWAIT) < 0)
			break;
	}
	assert(fills > 0 && fills < 10000);
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
	alarm(5);
	assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path) == SC_SUCCESS);
	alarm(0);
	puts("AID cache diagnostic full queue, nonblocking: PASS");

	assert(close(cache_pair[1]) == 0);
	assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path) == SC_SUCCESS);
	puts("AID cache diagnostic closed receiver, no SIGPIPE: PASS");
	assert(close(cache_pair[0]) == 0);
	assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path) == SC_SUCCESS);
	assert(setenv("OPENSC_EDO2_CACHE_DIAG_FD", "invalid", 1) == 0);
	assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path) == SC_SUCCESS);
	assert(unsetenv("OPENSC_EDO2_CACHE_DIAG_FD") == 0);
	mock_cache_pair[0] = mock_cache_pair[1] = -1;
	puts("AID cache diagnostic invalid and closed writer: PASS");
#endif
	expected_aid_value = NULL;

	/* A failed SELECT makes the active application unknown, even when a
	 * previously cached AID had matched. */
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	memcpy(p.value, aid, sizeof(aid));
	p.len = sizeof(aid);
	expected_aid_len = sizeof(aid);
	expected_aid_value = aid;
	fail_aid_select = 1;
	logical_select_count = 0;
	assert(sc_select_file(&card, &p, NULL) < 0);
	assert(logical_select_count == 1);
	assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));
	fail_aid_select = 0;
	expected_aid_value = sscd_aid;
	memset(&p, 0, sizeof(p));
	p.type = SC_PATH_TYPE_DF_NAME;
	memcpy(p.value, sscd_aid, sizeof(sscd_aid));
	p.len = sizeof(sscd_aid);
	expected_aid_len = sizeof(sscd_aid);
	logical_select_count = 0;
	assert(sc_select_file(&card, &p, NULL) == SC_SUCCESS);
	assert(logical_select_count == 1);
	assert(sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));
	expected_aid_value = NULL;

	/* The selection cache is tied to the reader/card connection too. */
	{
		sc_reader_t other_reader;
		memset(&other_reader, 0, sizeof(other_reader));
		card.reader = &other_reader;
		assert(sc_edo2_pace_generation(&card) == 0);
		assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path)
				== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
		assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid,
				sizeof(sscd_aid)));
		card.reader = &reader;
	}
	{
		unsigned int saved_flags = card.sm_ctx.sm_flags;
		unsigned int before = logical_select_count;

		card.sm_ctx.sm_flags &= ~SC_SM_FLAGS_REQUIRED;
		assert(sc_edo2_pace_generation(&card) == 0);
		assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path)
				== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
		assert(logical_select_count == before);
		card.sm_ctx.sm_flags = saved_flags;
	}
	logical_select_mock_active = 0;


	/* Exercise the real eDO2 PIN1 callback through PKCS#15 using synthetic
	 * metadata and a mock APDU transport. PACE/SM comes from the real driver
	 * state machine above; no physical reader or PIN data is involved. */
	{
		static const u8 pin_fixture[] = { '2', '4', '6', '8' };
		struct sc_pkcs15_card p15;
		struct sc_pkcs15_auth_info pin_info;
		struct sc_pkcs15_object pin_object;
		int pin_tries = -1;

		memset(&p15, 0, sizeof(p15));
		memset(&pin_info, 0, sizeof(pin_info));
		memset(&pin_object, 0, sizeof(pin_object));
		p15.card = &card;
		p15.opts.use_pin_cache = 0;
		pin_info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
		pin_info.auth_method = SC_AC_CHV;
		pin_info.attrs.pin.reference = SYNTHETIC_PIN1_REFERENCE;
		pin_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
		pin_info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_NEEDS_PADDING;
		pin_info.attrs.pin.min_length = 4;
		pin_info.attrs.pin.stored_length = 8;
		pin_info.attrs.pin.max_length = 8;
		pin_info.attrs.pin.pad_char = 0xFF;
		pin_info.max_tries = 3;
		pin_info.tries_left = -1;
		pin_object.data = &pin_info;
		assert(sc_edo2_set_pin1_reference(&card,
				SYNTHETIC_PIN1_REFERENCE) == SC_SUCCESS);
		assert(sc_edo2_pin1_is_authenticated(&card) == 0);

		pin1_apdu_active = 1;
		pin1_apdu_count = 0;
		pin1_response_sw1 = 0x90;
		pin1_response_sw2 = 0x00;
		assert(sc_pkcs15_verify_pin(&p15, &pin_object, pin_fixture,
				sizeof(pin_fixture)) == SC_SUCCESS);
		assert(pin1_apdu_count == 1 && sc_edo2_pin1_is_authenticated(&card));
		assert(sc_edo2_selected_aid_is_current(&card, sscd_aid,
				sizeof(sscd_aid)));
		/* A cache hit preserves authorization; a real selection of the
		 * same AID clears it without issuing any additional VERIFY. */
		assert(sc_edo2_select_sdo_application_if_needed(&card, &app_sdo_path)
				== SC_SUCCESS);
		assert(pin1_apdu_count == 1 && sc_edo2_pin1_is_authenticated(&card));
		logical_select_mock_active = 1;
		expected_aid_value = sscd_aid;
		logical_select_count = 0;
		assert(sc_select_file(&card, &app_sdo_path, NULL) == SC_SUCCESS);
		assert(logical_select_count == 1 && pin1_apdu_count == 1);
		assert(!sc_edo2_pin1_is_authenticated(&card));
		assert(sc_edo2_pace_is_established(&card));
		logical_select_mock_active = 0;
		assert(sc_pkcs15_verify_pin(&p15, &pin_object, pin_fixture,
				sizeof(pin_fixture)) == SC_SUCCESS);
#if defined(MSG_NOSIGNAL) && defined(MSG_DONTWAIT)
		logical_select_mock_active = 1;
		fail_aid_transport = 1;
		logical_select_count = 0;
		assert(sc_select_file(&card, &app_sdo_path, NULL) == SC_ERROR_TRANSMIT_FAILED);
		assert(logical_select_count == 1 && pin1_apdu_count == 2);
		assert(!sc_edo2_pin1_is_authenticated(&card));
		fail_aid_transport = 0;
		assert(sc_select_file(&card, &app_sdo_path, NULL) == SC_SUCCESS);
		logical_select_mock_active = 0;
		assert(sc_pkcs15_verify_pin(&p15, &pin_object, pin_fixture,
				sizeof(pin_fixture)) == SC_SUCCESS);
#endif
		expected_aid_value = NULL;
		assert(sc_edo2_set_identity_key_reference(&card, 0x02) == SC_SUCCESS);
		assert(sc_edo2_set_personal_key_reference(&card, 0x03) == SC_SUCCESS);

		/* The normalized PrKDF application-DF key has no file_ref: generic
		 * PKCS#15 has already selected its AID-only Path. The eDO2 callback
		 * must accept that shape and preserve the actual MSE key reference. */
		{
			struct sc_security_env senv;
			u8 sign_input[48] = { 0 };
			u8 sign_output[96] = { 0 };
			int sign_result;
			unsigned int sign_count_before;
			unsigned int hash_count_before;
			unsigned int transport_count_before;
			int response_mode;
			size_t i;

			for (i = 0; i < sizeof(sign_input); i++)
				sign_input[i] = expected_hash[i] = (u8)(i + 1);

			tx_count = 0;
			assert(sc_edo2_select_sdo_application_if_needed(&card,
					&app_sdo_path) == SC_SUCCESS);
			assert(tx_count == 0);

			memset(&senv, 0, sizeof(senv));
			senv.algorithm = SC_ALGORITHM_EC;
			senv.operation = SC_SEC_OPERATION_SIGN;
			mse_apdu_count = 0;
			mse_apdu_active = 1;
			expected_mse_key_reference = 0x02;
			expected_mse_algorithm_reference = 0x54;
			expected_hash_len = 48;
			/* A key reference not registered for either authentication role
			 * must be rejected before a cryptographic APDU. */
			assert(prepare_sign_env(&card, 0x21,
					SC_ALGORITHM_ECDSA_HASH_SHA384) ==
				SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
			assert(mse_apdu_count == 0);
			/* MSE receives the dynamic PrKDF reference; its algorithm profile
			 * is deferred until compute_signature knows the digest length. */
			assert(prepare_sign_env(&card, 0x02, SC_ALGORITHM_ECDSA_HASH_SHA384) == SC_SUCCESS);
			hash_apdu_count = 0;
			sign_apdu_count = 0;
			signing_transport_count = 0;
			hash_apdu_fail = 0;
			hash_response_mismatch = 0;
			signing_stage = 0;
			hash_apdu_active = 1;
			sign_apdu_active = 1;
			sign_result = card.ops->compute_signature(&card, sign_input,
					sizeof(sign_input), sign_output, sizeof(sign_output));
			sign_apdu_active = 0;
			hash_apdu_active = 0;
			assert(sign_result == (int)sizeof(sign_output));
			assert(hash_apdu_count == 1 && sign_apdu_count == 1 &&
					signing_transport_count == 3 && mse_apdu_count == 1);
			assert(signing_stage == 2);
			assert(tx_count == 0);
			/* MSE + HASH + no-input SIGN after PIN1; there is no SELECT and
			 * neither card operation can be retried by warning handling. */
			assert(mse_apdu_count == 1 && signing_transport_count == 3);
			fprintf(stdout,
				"eDO2 signing mock: deferred MSE DO80=54 DO84=raw PSO_HASH=1 PSO_CDS=1 retries=0\n");

			/* A rejected hash stage stops before PSO COMPUTE DIGITAL SIGNATURE
			 * and is sent exactly once. */
			sign_count_before = sign_apdu_count;
			hash_apdu_fail = 1;
			assert(prepare_sign_env(&card, 0x02, SC_ALGORITHM_ECDSA_HASH_SHA384) == SC_SUCCESS);
			signing_stage = 0;
			hash_apdu_active = 1;
			sign_apdu_active = 1;
			sign_result = card.ops->compute_signature(&card, sign_input,
					sizeof(sign_input), sign_output, sizeof(sign_output));
			sign_apdu_active = 0;
			hash_apdu_active = 0;
			assert(sign_result == SC_ERROR_NOT_ALLOWED);
			assert(hash_apdu_count == 2 && sign_apdu_count == sign_count_before);
			assert(signing_stage == 1);
			assert(signing_transport_count == 5 && mse_apdu_count == 2);
			hash_apdu_fail = 0;

			/* A mismatching optional PSO HASH response is rejected before the
			 * signature command. */
			hash_response_mismatch = 1;
			assert(prepare_sign_env(&card, 0x02, SC_ALGORITHM_ECDSA_HASH_SHA384) == SC_SUCCESS);
			signing_stage = 0;
			hash_apdu_active = 1;
			sign_apdu_active = 1;
			sign_result = card.ops->compute_signature(&card, sign_input,
					sizeof(sign_input), sign_output, sizeof(sign_output));
			sign_apdu_active = 0;
			hash_apdu_active = 0;
			assert(sign_result == SC_ERROR_INVALID_DATA);
			assert(hash_apdu_count == 3 && sign_apdu_count == sign_count_before);
			assert(signing_stage == 1);
			assert(signing_transport_count == 7 && mse_apdu_count == 3);
			hash_response_mismatch = 0;

			/* CDS returns fixed-width raw r||s for secp384r1, not DER.
			 * Accept valid nonzero scalars below the group order and reject a
			 * malformed length, zero scalar, or scalar equal to the order. */
			for (response_mode = 0; response_mode <= 8; response_mode++) {
				hash_count_before = hash_apdu_count;
				sign_count_before = sign_apdu_count;
				transport_count_before = signing_transport_count;
				sign_response_mode = response_mode;
				assert(prepare_sign_env(&card, 0x02, SC_ALGORITHM_ECDSA_HASH_SHA384) == SC_SUCCESS);
				signing_stage = 0;
				hash_apdu_active = 1;
				sign_apdu_active = 1;
				memset(sign_output, 0xA5, sizeof(sign_output));
				sign_result = card.ops->compute_signature(&card, sign_input,
						sizeof(sign_input), sign_output, sizeof(sign_output));
				sign_apdu_active = 0;
				hash_apdu_active = 0;
				assert(hash_apdu_count == hash_count_before + 1);
				assert(sign_apdu_count == sign_count_before + 1);
				assert(signing_transport_count == transport_count_before + 3);
				if (response_mode == 0) {
					assert(sign_result == (int)sizeof(sign_output));
					for (i = 0; i < sizeof(sign_output); i++)
						assert(sign_output[i] == (i == 47 || i == 95 ? 1 : 0));
				} else {
					assert(sign_result == SC_ERROR_INVALID_DATA);
					for (i = 0; i < sizeof(sign_output); i++)
						assert(sign_output[i] == 0);
				}
			}
			sign_response_mode = 0;

			/* Add a 32-byte SHA-256 digest. The profile chooses DO80=44, while
			 * HASH gets the supplied 32 bytes unchanged. */
			{
				u8 sha256_input[32];
				for (i = 0; i < sizeof(sha256_input); i++)
					sha256_input[i] = expected_hash[i] = (u8)(0x80 + i);
				expected_hash_len = sizeof(sha256_input);
				expected_mse_algorithm_reference = 0x44;
				assert(prepare_sign_env(&card, 0x02,
						SC_ALGORITHM_ECDSA_HASH_SHA256) == SC_SUCCESS);
				signing_stage = 0;
				hash_apdu_active = 1;
				sign_apdu_active = 1;
				sign_result = card.ops->compute_signature(&card,
						sha256_input, sizeof(sha256_input), sign_output,
						sizeof(sign_output));
				sign_apdu_active = 0;
				hash_apdu_active = 0;
				assert(sign_result == (int)sizeof(sign_output));
				assert(mse_apdu_count == 13);
				assert(hash_outer_lc_expected == 61);
				/* CKM_ECDSA supplies an already-computed 32-byte digest. It uses
				 * HASH_NONE in PKCS#15 but selects the same DO80 profile by size. */
				assert(prepare_sign_env(&card, 0x02,
						SC_ALGORITHM_ECDSA_HASH_NONE) == SC_SUCCESS);
				signing_stage = 0;
				hash_apdu_active = 1;
				sign_apdu_active = 1;
				sign_result = card.ops->compute_signature(&card,
						sha256_input, sizeof(sha256_input), sign_output,
						sizeof(sign_output));
				sign_apdu_active = 0;
				hash_apdu_active = 0;
				assert(sign_result == (int)sizeof(sign_output));
				assert(mse_apdu_count == 14);
				sc_mem_clear(sha256_input, sizeof(sha256_input));
			}

			/* Invalid digest/profile pairings and unsupported SHA-512 are
			 * rejected before any APDU. */
			hash_count_before = hash_apdu_count;
			sign_count_before = sign_apdu_count;
			transport_count_before = signing_transport_count;
			assert(prepare_sign_env(&card, 0x02, SC_ALGORITHM_ECDSA_HASH_SHA256) == SC_SUCCESS);
			sign_result = card.ops->compute_signature(&card, sign_input,
					48, sign_output, sizeof(sign_output));
			assert(sign_result == SC_ERROR_NOT_SUPPORTED);
			assert(hash_apdu_count == hash_count_before &&
					sign_apdu_count == sign_count_before &&
					signing_transport_count == transport_count_before);
			assert(prepare_sign_env(&card, 0x02, SC_ALGORITHM_ECDSA_HASH_SHA512)
					== SC_ERROR_NOT_SUPPORTED);
			/* Unsupported SHA-512 is rejected before transport. */
			assert(signing_transport_count == transport_count_before);
			sc_mem_clear(sign_input, sizeof(sign_input));
			sc_mem_clear(sign_output, sizeof(sign_output));
			senv.algorithm = SC_ALGORITHM_EC;
			senv.operation = SC_SEC_OPERATION_SIGN;
			senv.flags = SC_SEC_ENV_KEY_REF_PRESENT;
			senv.key_ref[0] = 0x21;
			senv.key_ref_len = 1;
			/* Malformed present/absent file_ref states reject before transport. */
			senv.file_ref.len = 2;
			assert(card.ops->set_security_env(&card, &senv, 0)
					== SC_ERROR_NOT_SUPPORTED);
			assert(mse_apdu_count == 14);
			senv.file_ref.len = 0;
			senv.flags |= SC_SEC_ENV_FILE_REF_PRESENT;
			assert(card.ops->set_security_env(&card, &senv, 0)
					== SC_ERROR_NOT_SUPPORTED);
			assert(mse_apdu_count == 14);
			mse_apdu_active = 0;
		}

		/* PIN2 uses the production PKCS#15 VERIFY bridge and the eDO2 card
		 * callback. It has an independent reference and authorization state.
		 * The synthetic value is test data only and is never logged. */
		{
			static const u8 pin2_fixture[] = { '1', '3', '5', '7', '9', '0' };
			static const u8 pin2_encoded[] = {
				'1', '3', '5', '7', '9', '0', 0x00, 0x00
			};
			struct sc_pkcs15_auth_info pin2_info;
			struct sc_pkcs15_object pin2_object;
			unsigned long saved_sm_flags;
			int saved_sm_mode;

			memset(&pin2_info, 0, sizeof(pin2_info));
			memset(&pin2_object, 0, sizeof(pin2_object));
			pin2_info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
			pin2_info.auth_method = SC_AC_CHV;
			pin2_info.attrs.pin.reference = 0x82;
			pin2_info.attrs.pin.flags = SC_PKCS15_PIN_FLAG_LOCAL |
				SC_PKCS15_PIN_FLAG_INITIALIZED |
				SC_PKCS15_PIN_FLAG_NEEDS_PADDING |
				SC_PKCS15_PIN_FLAG_EXCHANGE_REF_DATA;
			pin2_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
			pin2_info.attrs.pin.min_length = 6;
			pin2_info.attrs.pin.max_length = 6;
			pin2_info.attrs.pin.stored_length = 8;
			pin2_info.attrs.pin.pad_char = 0x00;
			pin2_object.data = &pin2_info;
			sc_edo2_clear_pin1_authentication(&card);
			assert(sc_edo2_set_pin2_reference(&card, 0x82) == SC_SUCCESS);
			assert(!sc_edo2_pin1_is_authenticated(&card));
			assert(!sc_edo2_pin2_is_authenticated(&card));

			verify_expected_reference = 0x82;
			verify_expected_lc = 8;
			verify_expected_data = pin2_encoded;
			pin1_apdu_count = 0;
			pin1_response_sw1 = 0x90;
			pin1_response_sw2 = 0x00;
			pin1_apdu_active = 1;
			assert(sc_pkcs15_verify_pin(&p15, &pin2_object, pin2_fixture,
					sizeof(pin2_fixture)) == SC_SUCCESS);
			assert(pin1_apdu_count == 1);
			assert(sc_edo2_pin2_is_authenticated(&card));
			assert(!sc_edo2_pin1_is_authenticated(&card));

			/* A changed reference or missing protected-channel state is rejected
			 * before transport; no alternate P2 or plaintext path is attempted. */
			pin2_info.attrs.pin.reference = 0x83;
			pin1_apdu_count = 0;
			assert(sc_pkcs15_verify_pin(&p15, &pin2_object, pin2_fixture,
					sizeof(pin2_fixture)) == SC_ERROR_NOT_SUPPORTED);
			assert(pin1_apdu_count == 0);
			pin2_info.attrs.pin.reference = 0x82;
			saved_sm_mode = card.sm_ctx.sm_mode;
			saved_sm_flags = card.sm_ctx.sm_flags;
			card.sm_ctx.sm_mode = SM_MODE_NONE;
			pin1_apdu_count = 0;
			assert(sc_pkcs15_verify_pin(&p15, &pin2_object, pin2_fixture,
					sizeof(pin2_fixture)) ==
					SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
			assert(pin1_apdu_count == 0);
			card.sm_ctx.sm_mode = saved_sm_mode;
			card.sm_ctx.sm_flags = saved_sm_flags;

			/* PKCS#15 metadata is checked before transport; no alternate
			 * padding format is tried. */
			pin2_info.attrs.pin.stored_length = 7;
			pin1_apdu_count = 0;
			assert(sc_pkcs15_verify_pin(&p15, &pin2_object, pin2_fixture,
					sizeof(pin2_fixture)) == SC_ERROR_INVALID_DATA);
			assert(pin1_apdu_count == 0);
			pin2_info.attrs.pin.stored_length = 8;
			{
				static const u8 short_pin[] = { '1', '2', '3', '4', '5' };
				pin1_apdu_count = 0;
				assert(sc_pkcs15_verify_pin(&p15, &pin2_object, short_pin,
						sizeof(short_pin)) == SC_ERROR_INVALID_PIN_LENGTH);
				assert(pin1_apdu_count == 0);
			}

			/* A wrong PIN2 response is exactly one transmission, updates only
			 * its retry count, and does not invalidate PIN1 or PACE. */
			pin1_apdu_count = 0;
			pin1_response_sw1 = 0x63;
			pin1_response_sw2 = 0xC2;
			assert(sc_pkcs15_verify_pin(&p15, &pin2_object, pin2_fixture,
					sizeof(pin2_fixture)) == SC_ERROR_PIN_CODE_INCORRECT);
			assert(pin1_apdu_count == 1 && pin2_info.tries_left == 2);
			assert(!sc_edo2_pin2_is_authenticated(&card));
			assert(!sc_edo2_pin1_is_authenticated(&card));
			assert(sc_edo2_pace_is_established(&card));

			/* Re-authenticate PIN2 once in this synthetic fixture so the next
			 * wrong PIN1 response can prove that the two local states are
			 * independent. This is not a retry loop. */
			pin1_apdu_count = 0;
			pin1_response_sw1 = 0x90;
			pin1_response_sw2 = 0x00;
			assert(sc_pkcs15_verify_pin(&p15, &pin2_object, pin2_fixture,
					sizeof(pin2_fixture)) == SC_SUCCESS);
			assert(pin1_apdu_count == 1 && sc_edo2_pin2_is_authenticated(&card));
			/* The dynamic personal PrKDF reference is usable only while PIN2
			 * (not PIN1) is authenticated in this PACE generation. */
			{
				u8 pin2_sign_input[48], pin2_sign_output[96] = { 0 };
				unsigned int before_hash = hash_apdu_count;
				unsigned int before_sign = sign_apdu_count;
				unsigned int before_mse = mse_apdu_count;
				unsigned int before_transport = signing_transport_count;
				size_t i;

				for (i = 0; i < sizeof(pin2_sign_input); i++)
					pin2_sign_input[i] = expected_hash[i] = (u8)(0x30 + i);
				expected_hash_len = sizeof(pin2_sign_input);
				expected_mse_algorithm_reference = 0x54;
				expected_mse_key_reference = 0x03;
				sign_response_mode = 0;
				hash_apdu_fail = 0;
				hash_response_mismatch = 0;
				assert(sc_edo2_set_personal_key_reference(&card, 0x03) ==
						SC_SUCCESS);
				assert(prepare_sign_env(&card, 0x03,
						SC_ALGORITHM_ECDSA_HASH_SHA384) == SC_SUCCESS);
				mse_apdu_active = 1;
				hash_apdu_active = 1;
				sign_apdu_active = 1;
				signing_stage = 0;
				assert(card.ops->compute_signature(&card, pin2_sign_input,
						sizeof(pin2_sign_input), pin2_sign_output,
						sizeof(pin2_sign_output)) ==
						(int)sizeof(pin2_sign_output));
				mse_apdu_active = 0;
				hash_apdu_active = 0;
				sign_apdu_active = 0;
				assert(mse_apdu_count == before_mse + 1 &&
						hash_apdu_count == before_hash + 1 &&
						sign_apdu_count == before_sign + 1 &&
						signing_transport_count == before_transport + 3);
				/* An identity-authentication key is not enabled by PIN2. */
				assert(prepare_sign_env(&card, 0x02,
						SC_ALGORITHM_ECDSA_HASH_SHA384) ==
						SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
				assert(signing_transport_count == before_transport + 3);
				sc_mem_clear(pin2_sign_input, sizeof(pin2_sign_input));
				sc_mem_clear(pin2_sign_output, sizeof(pin2_sign_output));
			}

			/* A reference collision with PIN1 is rejected by the registration
			 * layer; the selected PIN object itself is never rewritten. */
			assert(sc_edo2_set_pin2_reference(&card,
					SYNTHETIC_PIN1_REFERENCE) == SC_ERROR_INVALID_DATA);
			pin1_apdu_active = 0;
			verify_expected_reference = SYNTHETIC_PIN1_REFERENCE;
			verify_expected_lc = 8;
			verify_expected_data = NULL;
		}

		/* A wrong PIN is a single response, updates the remaining count and
		 * does not invalidate the otherwise healthy PACE channel. */
		pin1_apdu_count = 0;
		pin_tries = -1;
		pin1_response_sw1 = 0x63;
		pin1_response_sw2 = 0xC2;
		pin1_apdu_active = 1;
		assert(sc_pkcs15_verify_pin(&p15, &pin_object, pin_fixture,
				sizeof(pin_fixture)) == SC_ERROR_PIN_CODE_INCORRECT);
		assert(pin1_apdu_count == 1 && pin_info.tries_left == 2);
		assert(sc_edo2_pin1_is_authenticated(&card) == 0);
		assert(sc_edo2_pin2_is_authenticated(&card));
		assert(sc_edo2_pace_is_established(&card));
		assert(sc_edo2_pace_generation(&card) != 0);

		/* A mismatched reference and a lost SM channel fail before transport. */
		pin1_apdu_count = 0;
		assert(sc_verify(&card, SC_AC_CHV, SYNTHETIC_PIN1_REFERENCE + 1,
				pin_fixture, sizeof(pin_fixture), &pin_tries)
				== SC_ERROR_NOT_SUPPORTED);
		assert(pin1_apdu_count == 0);
		card.sm_ctx.sm_mode = SM_MODE_NONE;
		assert(sc_pkcs15_verify_pin(&p15, &pin_object, pin_fixture,
				sizeof(pin_fixture)) == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
		assert(pin1_apdu_count == 0);
		pin1_apdu_active = 0;
	}

	/* The live PACE latch must never allow another attempt after SM loss. */
	card.sm_ctx.sm_mode = SM_MODE_NONE;
	tx_count = 0;
	assert(sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
			&tries_left) == SC_ERROR_CARD_RESET_REQUIRED);
	assert(mock_pace_calls == 2 && tx_count == 0);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));
	card.reset_callback(&card);
	assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid,
			sizeof(sscd_aid)));

	/* Automatic PACE is opt-in, scoped to one exact reader, preserves leading
	 * zeroes, and never changes PIN1 authentication state. */
	reader.name = (char *)"Synthetic eDO2 reader";
	memcpy(expected_data, cardaccess_fixture, sizeof(cardaccess_fixture));
	expected_data_len = sizeof(cardaccess_fixture);
	set_test_auto_pace_config(&ctx, NULL);
	{
		int configured = 1;
		tx_count = mock_pace_calls = 0;
		assert(sc_edo2_auto_pace_from_config(&card, &configured) == SC_SUCCESS);
		assert(configured == 0 && tx_count == 0 && mock_pace_calls == 0);
	}
	set_test_auto_pace_config(&ctx,
			"app default { card_driver edo2 { can = \"001234\"; reader = \"Other reader\"; } }");
	{
		int configured = 1;
		tx_count = mock_pace_calls = 0;
		assert(sc_edo2_auto_pace_from_config(&card, &configured) == SC_SUCCESS);
		assert(configured == 0 && tx_count == 0 && mock_pace_calls == 0);
	}
	set_test_auto_pace_config(&ctx,
			"app default { card_driver edo2 { can = \"001234\"; reader = \"Synthetic eDO2 reader\"; } }");
	/* The framework invokes its post-detect hook only after binding every
	 * EF.DIR application. Model SSCD first and resolve eMRTD by AID metadata,
	 * then assert one reader lock spans SELECT eMRTD, MF, CardAccess, READ and
	 * the PACE callback. */
	assert(driver->ops->finish(&card) == SC_SUCCESS);
	assert(driver->ops->init(&card) == SC_SUCCESS);
	memset(&app_sscd, 0, sizeof(app_sscd));
	app_sscd.aid.len = sizeof(sscd_aid);
	memcpy(app_sscd.aid.value, sscd_aid, sizeof(sscd_aid));
	memset(&app_emrtd, 0, sizeof(app_emrtd));
	app_emrtd.aid.len = sizeof(emrtd_aid);
	memcpy(app_emrtd.aid.value, emrtd_aid, sizeof(emrtd_aid));
	app_emrtd.path.type = SC_PATH_TYPE_DF_NAME;
	app_emrtd.path.len = sizeof(emrtd_aid);
	memcpy(app_emrtd.path.value, emrtd_aid, sizeof(emrtd_aid));
	card.app[0] = &app_sscd;
	card.app[1] = &app_emrtd;
	card.app_count = 2;
	card.sm_ctx.sm_mode = SM_MODE_NONE;
	memcpy(expected_data, cardaccess_fixture, sizeof(cardaccess_fixture));
	expected_data_len = sizeof(cardaccess_fixture);
	expected_pace_input = auto_config_can;
	tx_count = mock_pace_calls = pace_sequence_step = 0;
	auto_pace_application_sequence = 1;
	auto_pace_application_step = 0;
	auto_pace_fail_at = 0;
	pace_cardaccess_sequence = 1;
	reader_lock_depth = 0;
	{
		unsigned int locks_before = reader_lock_calls;
		unsigned int unlocks_before = reader_unlock_calls;
		int configured = 0;
		assert(sc_edo2_auto_pace_from_config_after_app(&card,
				&app_emrtd, &configured) == SC_SUCCESS);
		assert(configured == 1 && auto_pace_application_step == 1);
		assert(pace_sequence_step == 4 && tx_count == 5);
		assert(mock_pace_calls == 1);
		assert(reader_lock_calls == locks_before + 1);
		assert(reader_unlock_calls == unlocks_before + 1);
		assert(reader_lock_depth == 0);
		assert(sc_edo2_pace_is_established(&card));
		assert(!sc_edo2_pin1_is_authenticated(&card));
	}
	/* A failed MF SELECT releases the reader lock and consumes this one
	 * configured attempt. A repeated enumeration returns the latched error
	 * without another SELECT or PACE attempt. */
	assert(driver->ops->finish(&card) == SC_SUCCESS);
	assert(driver->ops->init(&card) == SC_SUCCESS);
	set_test_auto_pace_config(&ctx,
			"app default { card_driver edo2 { can = \"001234\"; reader = \"Synthetic eDO2 reader\"; } }");
	tx_count = mock_pace_calls = pace_sequence_step = 0;
	auto_pace_application_step = 0;
	auto_pace_fail_at = 2;
	reader_lock_depth = 0;
	{
		unsigned int locks_before = reader_lock_calls;
		unsigned int unlocks_before = reader_unlock_calls;
		unsigned int transmissions_before;
		int configured = 0;
		assert(sc_edo2_auto_pace_from_config_after_app(&card,
				&app_emrtd, &configured) == SC_ERROR_INCORRECT_PARAMETERS);
		assert(configured == 1 && auto_pace_application_step == 1);
		assert(pace_sequence_step == 1 && tx_count == 2 && mock_pace_calls == 0);
		assert(reader_lock_calls == locks_before + 1);
		assert(reader_unlock_calls == unlocks_before + 1);
		assert(reader_lock_depth == 0);
		transmissions_before = tx_count;
		assert(sc_edo2_auto_pace_from_config_after_app(&card,
				&app_emrtd, &configured) == SC_ERROR_INCORRECT_PARAMETERS);
		assert(tx_count == transmissions_before && mock_pace_calls == 0);
	}
	auto_pace_application_sequence = 0;
	auto_pace_fail_at = 0;
	pace_cardaccess_sequence = 0;
	expected_pace_input = NULL;
	card.app_count = 0;
	card.app[0] = card.app[1] = NULL;
	assert(driver->ops->finish(&card) == SC_SUCCESS);
	assert(driver->ops->init(&card) == SC_SUCCESS);

	{
		static const u8 leading_zero_can[] = { '0', '0', '1', '2', '3', '4' };
		FILE *diagnostic_log = tmpfile();
		unsigned char logbuf[4096];
		size_t loglen;
		int saved_debug = ctx.debug;
		int configured = 0;
		assert(diagnostic_log != NULL);
		ctx.debug_file = diagnostic_log;
		ctx.debug = SC_LOG_DEBUG_NORMAL;
		card.reset_callback(&card);
		expected_pace_input = leading_zero_can;
		mock_pace_calls = mock_pace_fail_first = 0;
		tx_count = 0;
		pace_cardaccess_sequence = 1;
		pace_sequence_step = 0;
		assert(sc_edo2_auto_pace_from_config(&card, &configured) == SC_SUCCESS);
		assert(configured == 1 && mock_pace_calls == 1);
		assert(pace_sequence_step == 4 && tx_count == 4);
		assert(sc_edo2_pace_is_established(&card));
		assert(!sc_edo2_pin1_is_authenticated(&card));
		assert(sc_edo2_auto_pace_from_config(&card, &configured) == SC_SUCCESS);
		assert(configured == 1 && mock_pace_calls == 1 && tx_count == 4);
		expected_pace_input = NULL;
		pace_cardaccess_sequence = 0;
		assert(fflush(diagnostic_log) == 0);
		assert(fseek(diagnostic_log, 0, SEEK_SET) == 0);
		loglen = fread(logbuf, 1, sizeof(logbuf), diagnostic_log);
		assert(!ferror(diagnostic_log) && loglen < sizeof(logbuf));
		assert(!bytes_contain(logbuf, loglen, leading_zero_can,
				sizeof(leading_zero_can)));
		ctx.debug = saved_debug;
		ctx.debug_file = NULL;
		assert(fclose(diagnostic_log) == 0);
	}

	/* PC/SC lock reattachment that fails on retry has no success callback.
	 * The old generation must not survive, even with the same reader pointer. */
	{
		uint64_t old_generation = sc_edo2_pace_generation(&card);
		assert(old_generation != 0);
		logical_select_mock_active = 1;
		expected_aid_len = sizeof(sscd_aid);
		expected_aid_value = sscd_aid;
		assert(sc_select_file(&card, &app_sdo_path, NULL) == SC_SUCCESS);
		assert(sc_edo2_selected_aid_is_current(&card, sscd_aid, sizeof(sscd_aid)));
		logical_select_mock_active = 0;
		expected_aid_value = NULL;
		reader_lock_error = SC_ERROR_READER_REATTACHED;
		reader_lock_failures = 10;
		assert(sc_lock(&card) == SC_ERROR_READER_REATTACHED);
		reader_lock_failures = 0;
		assert(!card.lock_count && !reader_lock_depth);
		assert(sc_edo2_pace_generation(&card) == 0);
		assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid, sizeof(sscd_aid)));
		assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
		assert(sc_lock(&card) == SC_SUCCESS);
		assert(sc_edo2_pace_generation(&card) == 0);
		assert(sc_unlock(&card) == SC_SUCCESS);

		/* Normal lock recovery alone did not restore the former channel.
		 * Reset and a new explicit PACE can create a new generation. */
		assert(sc_reset(&card, 1) == SC_SUCCESS);
		pace_cardaccess_sequence = 1;
		pace_sequence_step = 0;
		assert(sc_verify(&card, SC_AC_CHV, PACE_PIN_ID_CAN, can, sizeof(can),
				&tries_left) == SC_SUCCESS);
		pace_cardaccess_sequence = 0;
		assert(sc_edo2_pace_generation(&card) != 0 &&
				sc_edo2_pace_generation(&card) != old_generation);
		assert(!sc_edo2_selected_aid_is_current(&card, sscd_aid, sizeof(sscd_aid)));
		puts("eDO2 reattachment discards old cache; reset and new PACE recover: PASS");
	}
	/* Invalid configured CAN is rejected without transport. A failed PACE is
	 * latched across reset: subsequent enumeration cannot automatically retry. */
	assert(driver->ops->finish(&card) == SC_SUCCESS);
	assert(driver->ops->init(&card) == SC_SUCCESS);
	set_test_auto_pace_config(&ctx,
			"app default { card_driver edo2 { can = \"12x456\"; reader = \"Synthetic eDO2 reader\"; } }");
	{
		int configured = 0;
		tx_count = mock_pace_calls = 0;
		assert(sc_edo2_auto_pace_from_config(&card, &configured)
				== SC_ERROR_INVALID_ARGUMENTS);
		assert(configured == 1 && tx_count == 0 && mock_pace_calls == 0);
		assert(sc_edo2_auto_pace_from_config(&card, &configured)
				== SC_ERROR_INVALID_ARGUMENTS);
		assert(tx_count == 0 && mock_pace_calls == 0);
	}
	assert(driver->ops->finish(&card) == SC_SUCCESS);
	assert(driver->ops->init(&card) == SC_SUCCESS);
	set_test_auto_pace_config(&ctx,
			"app default { card_driver edo2 { can = \"001234\"; reader = \"Synthetic eDO2 reader\"; } }");
	{
		int configured = 0;
		card.reset_callback(&card);
		mock_pace_calls = 0;
		mock_pace_fail_first = 1;
		tx_count = 0;
		pace_cardaccess_sequence = 1;
		pace_sequence_step = 0;
		assert(sc_edo2_auto_pace_from_config(&card, &configured)
				== SC_ERROR_CARD_CMD_FAILED);
		assert(configured == 1 && mock_pace_calls == 1 && pace_sequence_step == 4);
		assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAIL_CLOSED);
		assert(card.reset_callback != NULL);
		card.reset_callback(&card);
		{
			unsigned int tx_after_failure = tx_count;
			assert(sc_edo2_auto_pace_from_config(&card, &configured)
					== SC_ERROR_CARD_CMD_FAILED);
			assert(mock_pace_calls == 1 && tx_count == tx_after_failure);
		}
		pace_cardaccess_sequence = 0;
		mock_pace_fail_first = 0;
	}
	/* The stack-allocated card bypasses sc_disconnect_card(), so release the
	 * algorithm metadata normally owned by sc_card_free(). */
	{
		int algorithm_index;
		for (algorithm_index = 0; algorithm_index < card.algorithm_count;
				algorithm_index++) {
			struct sc_algorithm_info *info = &card.algorithms[algorithm_index];
			if (info->algorithm == SC_ALGORITHM_EC ||
					info->algorithm == SC_ALGORITHM_EDDSA ||
					info->algorithm == SC_ALGORITHM_XEDDSA)
				sc_clear_ec_params(&info->u._ec.params);
		}
		free(card.algorithms);
		card.algorithms = NULL;
		card.algorithm_count = 0;
	}
	if (ctx.conf) {
		scconf_free(ctx.conf);
		ctx.conf = NULL;
		ctx.conf_blocks[0] = ctx.conf_blocks[1] = NULL;
	}
	assert(driver->ops->finish(&card) == SC_SUCCESS);
#endif
	return 0;
}
