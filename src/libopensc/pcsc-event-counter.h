/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Internal helper for the pcsc-lite card insertion/removal event counter. */
#ifndef OPENSC_PCSC_EVENT_COUNTER_H
#define OPENSC_PCSC_EVENT_COUNTER_H

struct sc_pcsc_event_counter_state {
	unsigned int value;
	unsigned char present;
	unsigned char valid;
};

static inline void sc_pcsc_event_counter_invalidate(
		struct sc_pcsc_event_counter_state *state)
{
	if (state)
		state->valid = 0;
}

/* The event counter is 16-bit and wraps modulo 65536. */
static inline int sc_pcsc_event_counter_update(
		struct sc_pcsc_event_counter_state *state, int sample_valid,
		int present, unsigned int counter)
{
	unsigned int delta;
	int generation_changed = 0;

	if (!state)
		return 0;
	if (!sample_valid) {
		state->valid = 0;
		return 0;
	}

	counter &= 0xffffu;
	if (state->valid && state->present && present) {
		delta = (counter - state->value) & 0xffffu;
		if (delta != 0 && (delta & 1u) == 0)
			generation_changed = 1;
	}

	state->value = counter;
	state->present = present ? 1 : 0;
	state->valid = 1;
	return generation_changed;
}

#endif /* OPENSC_PCSC_EVENT_COUNTER_H */
