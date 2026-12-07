/* Hardware-independent tests of the opt-in Secure Messaging failure latch. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "libopensc/internal.h"

static int transmit_count;
static int transmit_result;
static int unwrap_result;
static int reset_result;
static int lock_reports_reset;

static int mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	(void)reader;
	transmit_count++;
	if (transmit_result != SC_SUCCESS)
		return transmit_result;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0x00;
	return SC_SUCCESS;
}

static int mock_lock(sc_reader_t *reader)
{
	(void)reader;
	if (lock_reports_reset) {
		lock_reports_reset = 0;
		return SC_ERROR_CARD_RESET;
	}
	return SC_SUCCESS;
}

static int mock_lost_sm(sc_card_t *card, int was_reset)
{
	assert(was_reset > 0);
	card->sm_ctx.sm_mode = SM_MODE_NONE;
	return SC_SUCCESS;
}

static int mock_unlock(sc_reader_t *reader)
{
	(void)reader;
	return SC_SUCCESS;
}

static int mock_reset(sc_reader_t *reader, int cold_reset)
{
	(void)reader;
	(void)cold_reset;
	return reset_result;
}

static int wrap_error(sc_card_t *card, sc_apdu_t *apdu, sc_apdu_t **wrapped)
{
	(void)card;
	(void)apdu;
	(void)wrapped;
	return SC_ERROR_SM_ENCRYPT_FAILED;
}

static int wrap_not_applied(sc_card_t *card, sc_apdu_t *apdu,
		sc_apdu_t **wrapped)
{
	(void)card;
	(void)apdu;
	(void)wrapped;
	return SC_ERROR_SM_NOT_APPLIED;
}

static int wrap_copy(sc_card_t *card, sc_apdu_t *apdu, sc_apdu_t **wrapped)
{
	(void)card;
	*wrapped = malloc(sizeof(**wrapped));
	if (!*wrapped)
		return SC_ERROR_OUT_OF_MEMORY;
	**wrapped = *apdu;
	(*wrapped)->flags |= SC_APDU_FLAGS_NO_SM;
	return SC_SUCCESS;
}

static int unwrap_copy(sc_card_t *card, sc_apdu_t *apdu, sc_apdu_t **wrapped)
{
	(void)card;
	(void)apdu;
	free(*wrapped);
	*wrapped = NULL;
	return unwrap_result;
}

static int transmit_case2(sc_card_t *card, unsigned int ins,
		unsigned long flags)
{
	u8 response[256];
	sc_apdu_t apdu;

	memset(&apdu, 0, sizeof(apdu));
	apdu.cse = SC_APDU_CASE_2_SHORT;
	apdu.ins = ins;
	apdu.le = sizeof(response);
	apdu.resp = response;
	apdu.resplen = sizeof(response);
	if (flags == 0x0C00) {
		apdu.cla = 0x0C;
		apdu.flags = 0;
	} else {
		apdu.flags = flags;
	}
	return sc_transmit_apdu(card, &apdu);
}

int main(void)
{
	static const struct sc_reader_operations reader_ops = {
		.transmit = mock_transmit,
		.lock = mock_lock,
		.unlock = mock_unlock,
		.reset = mock_reset
	};
	static struct sc_card_operations card_ops;
	sc_context_t ctx;
	sc_reader_t reader;
	sc_card_t card;
	u8 data[] = { 1, 2, 3, 4 };
	sc_apdu_t chained;
	int before;

	memset(&ctx, 0, sizeof(ctx));
	memset(&reader, 0, sizeof(reader));
	memset(&card, 0, sizeof(card));
	reader.ctx = &ctx;
	reader.ops = &reader_ops;
	card.ctx = &ctx;
	card.reader = &reader;
	card.ops = &card_ops;
	card.max_send_size = 2;
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;
	card.sm_ctx.ops.get_sm_apdu = wrap_error;
	card.sm_ctx.ops.free_sm_apdu = unwrap_copy;
	transmit_count = 0;
	transmit_result = SC_SUCCESS;
	unwrap_result = SC_SUCCESS;
	reset_result = SC_ERROR_INTERNAL;

	/* A failure while encoding latches SM before anything reaches the reader. */
	assert(transmit_case2(&card, 0xB0, 0) == SC_ERROR_SM_ENCRYPT_FAILED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	assert(card.sm_ctx.sm_mode == SM_MODE_NONE);
	assert(transmit_count == 0);

	/* Central guard blocks SELECT, READ, GET RESPONSE, and NO_SM traffic. */
	assert(transmit_case2(&card, 0xA4, 0) == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_case2(&card, 0xB0, 0) == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_case2(&card, 0xC0, 0) == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_case2(&card, 0xB0, SC_APDU_FLAGS_NO_SM)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_count == 0);

	/* Command chaining cannot send its first chunk after the latch is set. */
	memset(&chained, 0, sizeof(chained));
	chained.cse = SC_APDU_CASE_3_SHORT;
	chained.ins = 0xD6;
	chained.data = data;
	chained.datalen = chained.lc = sizeof(data);
	chained.flags = SC_APDU_FLAGS_CHAINING;
	assert(sc_transmit_apdu(&card, &chained)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_count == 0);

	/* Failed reset preserves active/failure state; success clears both. */
	assert(sc_reset(&card, 1) == SC_ERROR_INTERNAL);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_REQUIRED);
	assert(transmit_case2(&card, 0xB0, 0) == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	reset_result = SC_SUCCESS;
	assert(sc_reset(&card, 1) == SC_SUCCESS);
	assert(!(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED));
	assert(!(card.sm_ctx.sm_flags & SC_SM_FLAGS_REQUIRED));
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAIL_CLOSED);
	before = transmit_count;
	assert(transmit_case2(&card, 0xA4, 0) == SC_SUCCESS);
	assert(transmit_count == before + 1);

	/* A newly established software SM channel can transmit protected APDUs. */
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;
	card.sm_ctx.ops.get_sm_apdu = wrap_copy;
	card.sm_ctx.ops.free_sm_apdu = unwrap_copy;
	unwrap_result = SC_SUCCESS;
	assert(transmit_case2(&card, 0xB0, 0) == SC_SUCCESS);
	assert(!(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED));

	/* Losing software SM outside the wrapping path is also fail-closed. */
	assert(sc_sm_stop(&card) == SC_SUCCESS);
	assert(card.sm_ctx.sm_mode == SM_MODE_NONE);
	assert(transmit_case2(&card, 0xB0, 0)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(sc_reset(&card, 1) == SC_SUCCESS);
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;

	/* A transport failure also latches, even when decoding can still clean up. */
	transmit_result = SC_ERROR_TRANSMIT_FAILED;
	assert(transmit_case2(&card, 0xB0, 0) == SC_ERROR_TRANSMIT_FAILED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	transmit_result = SC_SUCCESS;
	before = transmit_count;
	assert(transmit_case2(&card, 0xB0, 0)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_count == before);

	/* Decode failure latches the channel and blocks all later transmissions. */
	assert(sc_reset(&card, 1) == SC_SUCCESS);
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.sm_flags |= SC_SM_FLAGS_FAIL_CLOSED;
	card.sm_ctx.ops.get_sm_apdu = wrap_copy;
	card.sm_ctx.ops.free_sm_apdu = unwrap_copy;
	unwrap_result = SC_ERROR_SM_AUTHENTICATION_FAILED;
	assert(transmit_case2(&card, 0xB0, 0)
			== SC_ERROR_SM_AUTHENTICATION_FAILED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	before = transmit_count;
	assert(transmit_case2(&card, 0xB0, 0)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(transmit_count == before);

	/* An already-protected CLA cannot take the plain-transmit exception. */
	card.sm_ctx.sm_flags &= ~SC_SM_FLAGS_FAILED;
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.ops.get_sm_apdu = wrap_not_applied;
	assert(transmit_case2(&card, 0xB0, 0x0C00)
			== SC_ERROR_SECURITY_STATUS_NOT_SATISFIED);
	assert(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED);
	assert(transmit_count == before);

	/* Recovering the transaction after a reader reset must not send an
	 * eDO2 operation prepared for the prior software SM channel. */
	card.type = SC_CARD_TYPE_EDO2;
	card.ops->card_reader_lock_obtained = mock_lost_sm;
	card.sm_ctx.sm_flags = SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_REQUIRED;
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	lock_reports_reset = 1;
	assert(transmit_case2(&card, 0xB0, 0) == SC_ERROR_CARD_RESET_REQUIRED);
	assert(transmit_count == before && card.lock_count == 0);
	assert(card.sm_ctx.sm_mode == SM_MODE_NONE);
	card.type = 0;
	card.ops->card_reader_lock_obtained = NULL;

	/* Reader-managed channels and other non-opted-in cards retain core behavior. */
	card.sm_ctx.sm_flags &= ~(SC_SM_FLAGS_FAIL_CLOSED | SC_SM_FLAGS_FAILED
			| SC_SM_FLAGS_REQUIRED);
	card.sm_ctx.sm_mode = SM_MODE_NONE;
	assert(transmit_case2(&card, 0xB0, 0) == SC_SUCCESS);
	assert(transmit_count == before + 1);
	card.sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	card.sm_ctx.ops.get_sm_apdu = wrap_error;
	assert(transmit_case2(&card, 0xB0, 0) == SC_ERROR_SM_ENCRYPT_FAILED);
	assert(!(card.sm_ctx.sm_flags & SC_SM_FLAGS_FAILED));
	assert(transmit_case2(&card, 0xB0, 0) == SC_SUCCESS);
	return 0;
}
