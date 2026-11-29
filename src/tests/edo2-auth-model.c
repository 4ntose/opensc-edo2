/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Offline model of proposed eDO2 PKCS#11 authorization. No card or PIN I/O. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum role { CAN_TRANSPORT, AUTHENTICATION, PERSONAL_SIGNATURE, ROLE_COUNT };
enum verification_result { VERIFIED, REFUSED, BLOCKED, TRANSPORT_UNKNOWN };

struct binding {
	unsigned int auth;
	unsigned int key;
};

struct candidate {
	enum role role;
	struct binding binding;
	bool profile_confirmed;
	bool access_confirmed;
};

struct role_state {
	struct binding binding;
	uint64_t epoch;
	bool verified;
	bool blocked;
};

struct model {
	struct role_state roles[ROLE_COUNT];
	uint64_t generation;
	bool protected_connection;
	bool application_selected;
	bool independent_roles; /* Enabled only in the fixture that proves independence. */
	bool verification_pending;
	enum role pending_role;
	unsigned int verification_requests;
};

struct slot {
	struct model *card;
	enum role role;
};

struct session {
	struct slot *slot;
};

struct ticket {
	const struct model *card;
	enum role role;
	uint64_t generation;
	uint64_t epoch;
};

/* Synthetic PKCS#15 metadata graph. IDs are represented as opaque bytes so
 * correlation never relies on numeric ordering or AODF record position. */
enum cert_profile { CERT_PROFILE_UNKNOWN, CERT_PROFILE_IDENTITY, CERT_PROFILE_SIGNATURE };
enum correlation_result { CORRELATION_OK, CORRELATION_UNRESOLVED, CORRELATION_AMBIGUOUS };

struct metadata_id {
	uint8_t bytes[4];
	size_t len;
};

struct auth_meta {
	struct metadata_id auth_id;
	size_t min_length;
	size_t max_length;
};

struct key_meta {
	struct metadata_id id;
	struct metadata_id auth_id;
};

struct cert_meta {
	struct metadata_id id;
	enum cert_profile profile;
};

struct metadata_graph {
	const struct auth_meta *auth;
	size_t auth_count;
	const struct key_meta *keys;
	size_t key_count;
	const struct cert_meta *certs;
	size_t cert_count;
};

struct role_mapping {
	struct metadata_id identity_auth;
	struct metadata_id signature_auth;
};

static bool metadata_id_equal(const struct metadata_id *left,
		const struct metadata_id *right)
{
	return left && right && left->len > 0 && left->len <= sizeof(left->bytes) &&
			right->len <= sizeof(right->bytes) && left->len == right->len &&
			memcmp(left->bytes, right->bytes, left->len) == 0;
}

static enum correlation_result correlate_metadata(const struct metadata_graph *graph,
		struct role_mapping *mapping)
{
	struct role_mapping result = { 0 };
	size_t i, j;
	unsigned int identity_links = 0, signature_links = 0;

	if (!graph || !mapping || (!graph->auth && graph->auth_count) ||
			(!graph->keys && graph->key_count) || (!graph->certs && graph->cert_count))
		return CORRELATION_UNRESOLVED;
	for (i = 0; i < graph->auth_count; i++) {
		if (!graph->auth[i].auth_id.len || graph->auth[i].auth_id.len > sizeof(graph->auth[i].auth_id.bytes) ||
				graph->auth[i].min_length > graph->auth[i].max_length)
			return CORRELATION_UNRESOLVED;
		for (j = i + 1; j < graph->auth_count; j++)
			if (metadata_id_equal(&graph->auth[i].auth_id, &graph->auth[j].auth_id))
				return CORRELATION_AMBIGUOUS;
	}
	for (i = 0; i < graph->key_count; i++) {
		if (!graph->keys[i].id.len || graph->keys[i].id.len > sizeof(graph->keys[i].id.bytes) ||
				!graph->keys[i].auth_id.len ||
				graph->keys[i].auth_id.len > sizeof(graph->keys[i].auth_id.bytes))
			return CORRELATION_UNRESOLVED;
		for (j = i + 1; j < graph->key_count; j++)
			if (metadata_id_equal(&graph->keys[i].id, &graph->keys[j].id))
				return CORRELATION_AMBIGUOUS;
	}
	for (i = 0; i < graph->cert_count; i++)
		if (!graph->certs[i].id.len || graph->certs[i].id.len > sizeof(graph->certs[i].id.bytes))
			return CORRELATION_UNRESOLVED;
	for (i = 0; i < graph->key_count; i++) {
		const struct key_meta *key = &graph->keys[i];
		const struct auth_meta *auth = NULL;
		unsigned int auth_matches = 0, cert_matches = 0;
		enum cert_profile profile = CERT_PROFILE_UNKNOWN;

		for (j = 0; j < graph->auth_count; j++) {
			if (metadata_id_equal(&key->auth_id, &graph->auth[j].auth_id)) {
				auth = &graph->auth[j];
				auth_matches++;
			}
		}
		if (auth_matches != 1)
			return auth_matches ? CORRELATION_AMBIGUOUS : CORRELATION_UNRESOLVED;
		for (j = 0; j < graph->cert_count; j++) {
			if (!metadata_id_equal(&key->id, &graph->certs[j].id))
				continue;
			cert_matches++;
			if (profile == CERT_PROFILE_UNKNOWN)
				profile = graph->certs[j].profile;
			else if (graph->certs[j].profile != profile)
				return CORRELATION_AMBIGUOUS;
		}
		if (cert_matches > 1)
			return CORRELATION_AMBIGUOUS;
		if (!cert_matches || profile == CERT_PROFILE_UNKNOWN)
			continue;
		/* A length is descriptive only. Role evidence comes from the matched
		 * certificate profile through PrKDF ID and AODF authId references. */
		if (profile == CERT_PROFILE_IDENTITY) {
			result.identity_auth = auth->auth_id;
			identity_links++;
		} else if (profile == CERT_PROFILE_SIGNATURE) {
			result.signature_auth = auth->auth_id;
			signature_links++;
		}
	}
	if (identity_links > 1 || signature_links > 1 ||
			(identity_links && signature_links &&
			 metadata_id_equal(&result.identity_auth, &result.signature_auth)))
		return CORRELATION_AMBIGUOUS;
	if (!identity_links || !signature_links)
		return CORRELATION_UNRESOLVED;
	*mapping = result;
	return CORRELATION_OK;
}

static void revoke_role(struct model *card, enum role role);

static bool configure(struct model *card, struct binding auth, struct binding sign)
{
	if (card->protected_connection || !!auth.auth != !!auth.key || !!sign.auth != !!sign.key ||
			(auth.auth && (auth.auth == sign.auth || auth.key == sign.key)))
		return false;
	card->roles[AUTHENTICATION].binding = auth;
	card->roles[PERSONAL_SIGNATURE].binding = sign;
	return true;
}

static void clear_role_bindings(struct model *card)
{
	unsigned int role;

	for (role = AUTHENTICATION; role <= PERSONAL_SIGNATURE; role++) {
		revoke_role(card, (enum role)role);
		card->roles[role].binding = (struct binding){ 0 };
	}
}

/* Each candidate is a proposed role mapping, not a raw AODF entry. A
 * discovery with conflicting evidence must not leave older mappings usable. */
static bool configure_candidates(struct model *card, const struct candidate *candidates,
		size_t count)
{
	struct binding selected[ROLE_COUNT] = { 0 };
	size_t i;

	/* Failed or ambiguous discovery must revoke old PIN-to-key mappings. */
	clear_role_bindings(card);
	if (card->protected_connection)
		return false;
	for (i = 0; i < count; i++) {
		const struct candidate *entry = &candidates[i];

		if (entry->role != AUTHENTICATION && entry->role != PERSONAL_SIGNATURE)
			return false;
		if (!entry->profile_confirmed || !entry->access_confirmed ||
				!entry->binding.auth || !entry->binding.key ||
				selected[entry->role].auth)
			return false;
		selected[entry->role] = entry->binding;
	}
	return configure(card, selected[AUTHENTICATION], selected[PERSONAL_SIGNATURE]);
}

static void revoke_role(struct model *card, enum role role)
{
	struct role_state *state = &card->roles[role];

	state->epoch++;
	state->verified = false;
	if (card->verification_pending && card->pending_role == role)
		card->verification_pending = false;
}

static void application_changed(struct model *card, bool selected)
{
	card->application_selected = selected;
	revoke_role(card, AUTHENTICATION);
	revoke_role(card, PERSONAL_SIGNATURE);
}

static void transport_changed(struct model *card, bool protected_connection)
{
	card->generation++;
	card->protected_connection = protected_connection;
	application_changed(card, protected_connection);
}

static bool protected_application(const struct model *card)
{
	return card->protected_connection && card->application_selected;
}

static void revoke_for_role(struct model *card, enum role role)
{
	revoke_role(card, role);
	if (!card->independent_roles)
		revoke_role(card, role == AUTHENTICATION ? PERSONAL_SIGNATURE : AUTHENTICATION);
}

static struct ticket snapshot(const struct slot *slot)
{
	return (struct ticket) {
		slot->card, slot->role, slot->card->generation,
		slot->card->roles[slot->role].epoch
	};
}

static bool current(const struct slot *slot, struct ticket ticket)
{
	return slot->card == ticket.card && slot->role == ticket.role &&
		protected_application(slot->card) &&
		slot->card->generation == ticket.generation &&
		slot->card->roles[slot->role].epoch == ticket.epoch;
}

static bool begin_verification(const struct session *session, unsigned int auth,
		struct ticket *ticket)
{
	struct slot *slot = session->slot;
	struct model *card = slot->card;

	if (slot->role == CAN_TRANSPORT || !protected_application(card) ||
			card->verification_pending || !auth ||
			card->roles[slot->role].blocked || card->roles[slot->role].binding.auth != auth)
		return false;
	revoke_for_role(card, slot->role);
	card->verification_pending = true;
	card->pending_role = slot->role;
	card->verification_requests++;
	*ticket = snapshot(slot);
	return true;
}

static bool finish_verification(const struct session *session, struct ticket ticket,
		enum verification_result result)
{
	struct slot *slot = session->slot;
	struct model *card = slot->card;

	if (!current(slot, ticket) || !card->verification_pending ||
			card->pending_role != slot->role)
		return false;
	card->verification_pending = false;
	switch (result) {
	case VERIFIED:
		card->roles[slot->role].verified = true;
		return true;
	case BLOCKED:
		card->roles[slot->role].blocked = true;
		return false;
	case TRANSPORT_UNKNOWN:
		transport_changed(card, false);
		return false;
	case REFUSED:
		return false;
	}
	return false;
}

static bool begin_private_operation(const struct session *session, unsigned int key,
		struct ticket *ticket)
{
	const struct slot *slot = session->slot;
	const struct role_state *state = &slot->card->roles[slot->role];

	if (slot->role == CAN_TRANSPORT || !protected_application(slot->card) ||
			slot->card->verification_pending ||
			!state->verified || state->binding.key != key)
		return false;
	*ticket = snapshot(slot);
	return true;
}

static bool private_ticket_usable(const struct session *session, struct ticket ticket)
{
	const struct slot *slot = session->slot;

	return current(slot, ticket) && !slot->card->verification_pending &&
		slot->card->roles[slot->role].verified;
}

static unsigned int count_public_objects(const struct model *card)
{
	/* The fixture has three public cert/key pairs on the bootstrap slot. */
	return protected_application(card) ? 6 : 0;
}

static void verify(const struct session *session, unsigned int auth)
{
	struct ticket ticket;

	assert(begin_verification(session, auth, &ticket));
	assert(finish_verification(session, ticket, VERIFIED));
}

static bool can_login(struct model *card)
{
	if (card->protected_connection)
		return false;
	transport_changed(card, true);
	return true;
}

static void can_logout(struct model *card)
{
	transport_changed(card, false);
}

static void test_can_slot_shares_transport_and_pin_slots_are_isolated(void)
{
	struct model card = { .independent_roles = true };
	struct slot can_slot = { &card, CAN_TRANSPORT };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct slot sign_slot = { &card, PERSONAL_SIGNATURE };
	struct session can = { &can_slot }, auth = { &auth_slot };
	struct session auth_second_session = { &auth_slot }, sign = { &sign_slot };
	struct ticket auth_handle, sign_handle, attempt;
	uint64_t can_generation;

	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 11, 21 }));
	assert(!begin_verification(&can, 10, &attempt));
	assert(can_login(&card));
	can_generation = card.generation;
	assert(protected_application(can_slot.card));
	assert(protected_application(auth_slot.card) && protected_application(sign_slot.card));
	assert(auth_slot.card->generation == can_generation &&
			sign_slot.card->generation == can_generation);
	assert(count_public_objects(&card) == 6);

	/* Sessions in one PKCS#11 slot share PIN1, while PIN2 stays private
	 * to its own logical slot. */
	verify(&auth, 10);
	assert(begin_private_operation(&auth_second_session, 20, &auth_handle));
	assert(!begin_private_operation(&sign, 21, &attempt));
	verify(&sign, 11);
	assert(private_ticket_usable(&auth, auth_handle));
	assert(begin_private_operation(&sign, 21, &sign_handle));
	assert(!private_ticket_usable(&auth, sign_handle));

	/* CAN logout ends the shared PACE/SM channel and invalidates both roles. */
	can_logout(&card);
	assert(!private_ticket_usable(&auth, auth_handle));
	assert(!private_ticket_usable(&sign, sign_handle));
	assert(count_public_objects(&card) == 0);
	assert(!begin_verification(&auth, 10, &attempt));
	assert(can_login(&card));
	assert(card.generation != can_generation);
	assert(!begin_private_operation(&auth, 20, &attempt));
	assert(!begin_private_operation(&sign, 21, &attempt));
	assert(count_public_objects(&card) == 6);

	/* Reset or SM loss also invalidates the two PIN authorizations. */
	verify(&auth, 10);
	verify(&sign, 11);
	assert(begin_private_operation(&auth, 20, &auth_handle));
	assert(begin_private_operation(&sign, 21, &sign_handle));
	transport_changed(&card, false);
	assert(!private_ticket_usable(&auth, auth_handle));
	assert(!private_ticket_usable(&sign, sign_handle));
	assert(can_login(&card));
	assert(!begin_private_operation(&auth, 20, &attempt));
	assert(!begin_private_operation(&sign, 21, &attempt));
}

static void test_aodf_prkdf_cdf_metadata_correlation(void)
{
	static const struct auth_meta auth[] = {
		{ { { 0xA1 }, 1 }, 4, 4 },
		{ { { 0xB2 }, 1 }, 6, 6 }
	};
	static const struct key_meta keys[] = {
		{ { { 0x11 }, 1 }, { { 0xA1 }, 1 } },
		{ { { 0x22 }, 1 }, { { 0xB2 }, 1 } }
	};
	static const struct cert_meta certs[] = {
		{ { { 0x11 }, 1 }, CERT_PROFILE_IDENTITY },
		{ { { 0x22 }, 1 }, CERT_PROFILE_SIGNATURE }
	};
	struct metadata_graph graph = { auth, 2, keys, 2, certs, 2 };
	struct role_mapping mapping = { 0 };
	struct auth_meta duplicate_auth[3];
	struct key_meta conflicting_keys[3];
	struct cert_meta missing_role_cert[1];

	assert(correlate_metadata(&graph, &mapping) == CORRELATION_OK);
	assert(metadata_id_equal(&mapping.identity_auth, &auth[0].auth_id));
	assert(metadata_id_equal(&mapping.signature_auth, &auth[1].auth_id));

	/* AODF length metadata alone cannot establish a role. */
	graph.certs = NULL;
	graph.cert_count = 0;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
	graph.certs = certs;
	graph.cert_count = 2;

	/* Missing, duplicate and conflicting AODF/PrKDF/CDF edges fail closed. */
	graph.auth_count = 1;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
	graph.auth_count = 2;
	memcpy(duplicate_auth, auth, sizeof(auth));
	duplicate_auth[2] = auth[0];
	graph.auth = duplicate_auth;
	graph.auth_count = 3;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_AMBIGUOUS);
	graph.auth = auth;
	graph.auth_count = 2;

	graph.keys = &keys[1];
	graph.key_count = 1;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
	graph.keys = keys;
	graph.key_count = 2;

	memcpy(conflicting_keys, keys, sizeof(keys));
	conflicting_keys[2] = keys[0];
	graph.keys = conflicting_keys;
	graph.key_count = 3;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_AMBIGUOUS);
	graph.keys = keys;
	graph.key_count = 2;

	graph.certs = &certs[1];
	graph.cert_count = 1;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
	graph.certs = certs;
	graph.cert_count = 2;
	{
		struct cert_meta invalid_cert = certs[0];
		invalid_cert.id.len = sizeof(invalid_cert.id.bytes) + 1;
		graph.certs = &invalid_cert;
		graph.cert_count = 1;
		assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
		graph.certs = certs;
		graph.cert_count = 2;
	}
	missing_role_cert[0] = certs[0];
	missing_role_cert[0].profile = CERT_PROFILE_UNKNOWN;
	graph.certs = missing_role_cert;
	graph.cert_count = 1;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
	graph.certs = certs;
	graph.cert_count = 2;

	{
		struct cert_meta conflicting_certs[3] = { certs[0], certs[0], certs[1] };
		conflicting_certs[1].profile = CERT_PROFILE_SIGNATURE;
		graph.certs = conflicting_certs;
		graph.cert_count = 3;
		assert(correlate_metadata(&graph, &mapping) == CORRELATION_AMBIGUOUS);
	}
	graph.certs = certs;
	graph.cert_count = 2;
	graph.auth = NULL;
	graph.auth_count = 1;
	assert(correlate_metadata(&graph, &mapping) == CORRELATION_UNRESOLVED);
}

static void test_failed_active_rediscovery_revokes_old_mapping(void)
{
	struct model card = { .independent_roles = true };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct session auth = { &auth_slot };
	struct candidate good[] = {
		{ AUTHENTICATION, { 10, 20 }, true, true },
		{ PERSONAL_SIGNATURE, { 11, 21 }, true, true }
	};
	struct candidate ambiguous[] = {
		{ AUTHENTICATION, { 10, 20 }, true, true },
		{ AUTHENTICATION, { 12, 22 }, true, true }
	};
	struct ticket operation;

	assert(configure_candidates(&card, good, 2));
	transport_changed(&card, true);
	verify(&auth, 10);
	assert(begin_private_operation(&auth, 20, &operation));

	/* A bind while connected is rejected and cannot preserve old handles. */
	assert(!configure_candidates(&card, ambiguous, 2));
	assert(!card.roles[AUTHENTICATION].binding.auth &&
			!card.roles[PERSONAL_SIGNATURE].binding.auth);
	assert(!private_ticket_usable(&auth, operation));
	assert(!begin_verification(&auth, 10, &operation));
	assert(!begin_verification(&auth, 12, &operation));
}

static void test_role_isolation(void)
{
	struct model card = { .independent_roles = true };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct slot sign_slot = { &card, PERSONAL_SIGNATURE };
	struct session auth = { &auth_slot }, second_auth_session = { &auth_slot };
	struct session sign = { &sign_slot };
	struct ticket auth_handle, sign_handle, ticket;

	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 11, 21 }));
	assert(!begin_verification(&auth, 10, &ticket));
	assert(count_public_objects(&card) == 0);
	transport_changed(&card, true);
	assert(count_public_objects(&card) == 6);
	assert(!begin_private_operation(&auth, 20, &ticket));
	assert(!begin_private_operation(&sign, 21, &ticket));
	assert(!begin_verification(&auth, 11, &ticket));
	assert(card.verification_requests == 0);

	verify(&auth, 10);
	assert(begin_private_operation(&second_auth_session, 20, &auth_handle));
	assert(!begin_private_operation(&auth, 21, &ticket));
	assert(!begin_private_operation(&sign, 21, &ticket));
	verify(&sign, 11);
	assert(!begin_private_operation(&sign, 20, &ticket));
	assert(begin_private_operation(&sign, 21, &sign_handle));
	assert(!private_ticket_usable(&sign, auth_handle));
	assert(private_ticket_usable(&auth, auth_handle));

	/* Role logout is shared by both sessions on that slot. */
	revoke_for_role(&card, AUTHENTICATION);
	assert(!private_ticket_usable(&second_auth_session, auth_handle));
	assert(private_ticket_usable(&sign, sign_handle));
	assert(count_public_objects(&card) == 6);
	verify(&auth, 10);
	assert(!private_ticket_usable(&auth, auth_handle));
	assert(begin_private_operation(&auth, 20, &ticket));

	/* Logout of the CAN slot ends the shared protected connection. */
	transport_changed(&card, false);
	assert(!private_ticket_usable(&auth, ticket));
	assert(!private_ticket_usable(&sign, sign_handle));
	assert(count_public_objects(&card) == 0);
}

static void test_transport_lifecycle(void)
{
	struct model card = { .independent_roles = true };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct slot sign_slot = { &card, PERSONAL_SIGNATURE };
	struct session auth = { &auth_slot }, sign = { &sign_slot };
	struct ticket operation, stale, fresh;

	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 11, 21 }));
	transport_changed(&card, true);
	verify(&auth, 10);
	assert(begin_private_operation(&auth, 20, &operation));
	assert(begin_verification(&sign, 11, &stale));
	assert(!begin_verification(&auth, 10, &fresh));

	/* SM loss interrupts an operation and a pending verification. */
	transport_changed(&card, false);
	assert(!private_ticket_usable(&auth, operation));
	assert(!finish_verification(&sign, stale, VERIFIED));
	assert(!begin_private_operation(&auth, 20, &fresh));
	transport_changed(&card, true);
	assert(count_public_objects(&card) == 6);
	assert(!begin_private_operation(&auth, 20, &fresh));
	assert(begin_verification(&sign, 11, &fresh));
	assert(!finish_verification(&sign, stale, VERIFIED));
	assert(finish_verification(&sign, fresh, VERIFIED));
	assert(!finish_verification(&sign, fresh, VERIFIED));

	/* Reset invalidates both slots. Fresh CAN does not replay verification. */
	verify(&auth, 10);
	transport_changed(&card, false);
	transport_changed(&card, true);
	assert(!begin_private_operation(&auth, 20, &operation));
	assert(!begin_private_operation(&sign, 21, &operation));
	assert(count_public_objects(&card) == 6);
	assert(card.verification_requests == 4);
}

static void test_role_logout_and_application_change(void)
{
	struct model card = { .independent_roles = true };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct session auth = { &auth_slot };
	struct ticket pending, fresh, operation;

	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 0, 0 }));
	transport_changed(&card, true);
	assert(begin_verification(&auth, 10, &pending));
	revoke_for_role(&card, AUTHENTICATION);
	assert(begin_verification(&auth, 10, &fresh));
	assert(!finish_verification(&auth, pending, VERIFIED));
	assert(finish_verification(&auth, fresh, VERIFIED));
	assert(begin_private_operation(&auth, 20, &operation));

	application_changed(&card, false);
	assert(!private_ticket_usable(&auth, operation));
	assert(!begin_verification(&auth, 10, &pending));
	application_changed(&card, true);
	assert(card.protected_connection);
	assert(!begin_private_operation(&auth, 20, &operation));
	assert(count_public_objects(&card) == 6);
	assert(card.verification_requests == 2);
}

static void test_unproven_roles_and_denial(void)
{
	struct model card = { 0 };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct slot sign_slot = { &card, PERSONAL_SIGNATURE };
	struct session auth = { &auth_slot }, sign = { &sign_slot };
	struct ticket ticket, operation;

	assert(!configure(&card, (struct binding){ 10, 0 }, (struct binding){ 0, 0 }));
	assert(!configure(&card, (struct binding){ 10, 20 }, (struct binding){ 10, 21 }));
	assert(!configure(&card, (struct binding){ 10, 20 }, (struct binding){ 11, 20 }));
	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 0, 0 }));
	transport_changed(&card, true);
	assert(!begin_verification(&sign, 11, &ticket));
	assert(!begin_verification(&sign, 0, &ticket));
	assert(!begin_private_operation(&sign, 21, &operation));

	transport_changed(&card, false);
	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 11, 21 }));
	transport_changed(&card, true);
	verify(&auth, 10);
	assert(begin_private_operation(&auth, 20, &operation));
	assert(begin_verification(&sign, 11, &ticket));
	assert(!finish_verification(&sign, ticket, REFUSED)); /* a refusal is terminal for this attempt */
	assert(!finish_verification(&sign, ticket, VERIFIED));
	assert(!private_ticket_usable(&auth, operation));
	assert(!begin_private_operation(&sign, 21, &operation));
	assert(card.verification_requests == 2);

	verify(&sign, 11);
	assert(begin_private_operation(&sign, 21, &operation));
	revoke_for_role(&card, AUTHENTICATION);
	assert(!private_ticket_usable(&sign, operation));
	assert(count_public_objects(&card) == 6);
}

static void test_ambiguous_candidate_evidence(void)
{
	struct model card = { 0 };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct session auth = { &auth_slot };
	struct candidate candidates[] = {
		{ AUTHENTICATION, { 10, 20 }, true, true },
		{ PERSONAL_SIGNATURE, { 11, 21 }, true, true },
		{ AUTHENTICATION, { 12, 22 }, true, true }
	};
	struct ticket ticket;

	assert(configure_candidates(&card, candidates, 2));
	/* Two different proposals for one role cannot be resolved by order. */
	assert(!configure_candidates(&card, candidates, 3));
	transport_changed(&card, true);
	assert(!begin_verification(&auth, 10, &ticket));
	assert(!begin_verification(&auth, 12, &ticket));
	assert(count_public_objects(&card) == 6);

	transport_changed(&card, false);
	candidates[2] = candidates[0];
	assert(!configure_candidates(&card, candidates, 3));
	candidates[1].binding.auth = candidates[0].binding.auth;
	assert(!configure_candidates(&card, candidates, 2));
	candidates[1].binding.auth = 11;
	candidates[1].binding.key = candidates[0].binding.key;
	assert(!configure_candidates(&card, candidates, 2));
	candidates[1].binding.key = 21;
	candidates[0].access_confirmed = false;
	assert(!configure_candidates(&card, candidates, 2));
	candidates[0].access_confirmed = true;
	candidates[0].profile_confirmed = false;
	assert(!configure_candidates(&card, candidates, 2));
	candidates[0].profile_confirmed = true;
	candidates[1].role = ROLE_COUNT;
	assert(!configure_candidates(&card, candidates, 2));
	assert(card.verification_requests == 0);

	assert(configure_candidates(&card, candidates, 1));
	transport_changed(&card, true);
	verify(&auth, 10);
	assert(!configure_candidates(&card, candidates, 2));
	/* Re-discovery while connected is rejected and invalidates the old map. */
	assert(!begin_private_operation(&auth, 20, &ticket));
	assert(!begin_verification(&auth, 10, &ticket));
}

static void test_denial_and_transport_uncertainty(void)
{
	struct model card = { .independent_roles = true };
	struct slot auth_slot = { &card, AUTHENTICATION };
	struct slot sign_slot = { &card, PERSONAL_SIGNATURE };
	struct session auth = { &auth_slot }, sign = { &sign_slot };
	struct ticket auth_handle, attempt, stale;

	assert(configure(&card, (struct binding){ 10, 20 }, (struct binding){ 11, 21 }));
	transport_changed(&card, true);
	verify(&auth, 10);
	assert(begin_private_operation(&auth, 20, &auth_handle));

	assert(begin_verification(&sign, 11, &stale));
	assert(!finish_verification(&sign, stale, REFUSED));
	assert(private_ticket_usable(&auth, auth_handle));
	assert(!begin_private_operation(&sign, 21, &attempt));
	assert(card.verification_requests == 2);

	assert(begin_verification(&sign, 11, &attempt));
	assert(!finish_verification(&sign, stale, BLOCKED));
	assert(card.verification_pending && !card.roles[PERSONAL_SIGNATURE].blocked);
	assert(!finish_verification(&sign, attempt, BLOCKED));
	assert(!begin_verification(&sign, 11, &attempt));
	assert(private_ticket_usable(&auth, auth_handle));

	assert(begin_verification(&auth, 10, &attempt));
	assert(!finish_verification(&auth, attempt, TRANSPORT_UNKNOWN));
	assert(!private_ticket_usable(&auth, auth_handle));
	assert(count_public_objects(&card) == 0);
	assert(!finish_verification(&auth, attempt, VERIFIED));
	transport_changed(&card, true);
	assert(!begin_private_operation(&auth, 20, &attempt));
	assert(!begin_verification(&sign, 11, &attempt));
	assert(count_public_objects(&card) == 6);
	assert(card.verification_requests == 4);
}

enum pin1_lifecycle_event {
	PIN1_SLOT_LOGOUT,
	PACE_LOGOUT,
	CARD_RESET,
	CARD_REMOVAL,
	SM_LOSS,
	CHANNEL_GENERATION_CHANGE
};

static void apply_pin1_lifecycle_event(struct model *card,
		enum pin1_lifecycle_event event)
{
	switch (event) {
	case PIN1_SLOT_LOGOUT:
		/* Logical PIN1 logout revokes PIN1 state. Whether card-side VERIFY
		 * survives is deliberately not modeled as a protocol fact. */
		revoke_for_role(card, AUTHENTICATION);
		break;
	case PACE_LOGOUT:
	case CARD_RESET:
	case CARD_REMOVAL:
	case SM_LOSS:
		transport_changed(card, false);
		break;
	case CHANNEL_GENERATION_CHANGE:
		/* A newly established channel is not a replay of old PIN1 auth. */
		transport_changed(card, true);
		break;
	}
}

static void test_pin1_is_independent_of_can_and_revoked_by_lifecycle(void)
{
	static const enum pin1_lifecycle_event events[] = {
		PIN1_SLOT_LOGOUT, PACE_LOGOUT, CARD_RESET, CARD_REMOVAL,
		SM_LOSS, CHANNEL_GENERATION_CHANGE
	};
	size_t i;

	for (i = 0; i < sizeof(events) / sizeof(events[0]); i++) {
		struct model card = { .independent_roles = true };
		struct slot can_slot = { &card, CAN_TRANSPORT };
		struct slot pin1_slot = { &card, AUTHENTICATION };
		struct session can = { &can_slot };
		struct session pin1 = { &pin1_slot }, pin1_peer = { &pin1_slot };
		struct ticket operation, stale_attempt;
		uint64_t first_channel;

		/* Binding here stands for the already-confirmed, unique AODF[2]
		 * authentication relationship. It does not encode VERIFY APDU data. */
		assert(configure(&card, (struct binding){ 2, 20 }, (struct binding){ 0, 0 }));
		assert(can_login(&card));
		first_channel = card.generation;

		/* CAN/PACE opens the protected transport only; it never implies PIN1. */
		assert(protected_application(&card));
		assert(!card.roles[AUTHENTICATION].verified);
		assert(!begin_private_operation(&pin1, 20, &operation));
		assert(!begin_verification(&can, 2, &stale_attempt));
		assert(card.verification_requests == 0);

		verify(&pin1, 2);
		assert(card.roles[AUTHENTICATION].verified);
		assert(begin_private_operation(&pin1_peer, 20, &operation));

		/* An in-flight PIN1 result from the old channel cannot authenticate
		 * a replacement channel. */
		assert(begin_verification(&pin1, 2, &stale_attempt));
		apply_pin1_lifecycle_event(&card, events[i]);
		assert(!card.roles[AUTHENTICATION].verified);
		assert(!private_ticket_usable(&pin1_peer, operation));
		assert(!finish_verification(&pin1, stale_attempt, VERIFIED));
		assert(!begin_private_operation(&pin1, 20, &operation));

		if (events[i] == PIN1_SLOT_LOGOUT) {
			/* Current PKCS#11 logout ends the shared eDO2 channel; the model
			 * keeps the role-level event separate to test state independence. */
			can_logout(&card);
		} else if (!protected_application(&card)) {
			assert(can_login(&card));
		}
		assert(card.generation != first_channel);
		assert(!card.roles[AUTHENTICATION].verified);
		assert(!begin_private_operation(&pin1_peer, 20, &operation));
	}
}

int main(void)
{
	test_can_slot_shares_transport_and_pin_slots_are_isolated();
	test_failed_active_rediscovery_revokes_old_mapping();
	test_aodf_prkdf_cdf_metadata_correlation();
	test_role_isolation();
	test_transport_lifecycle();
	test_role_logout_and_application_change();
	test_unproven_roles_and_denial();
	test_ambiguous_candidate_evidence();
	test_denial_and_transport_uncertainty();
	test_pin1_is_independent_of_can_and_revoked_by_lifecycle();
	return 0;
}
