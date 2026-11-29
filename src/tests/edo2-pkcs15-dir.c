/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Offline regression for eDO2 EF.DIR enumeration and AID-in-tag-51 handling.
 * sc_enum_apps() and its actual BER parser are compiled from dir.c; only the
 * SELECT/READ transport is mocked with the captured non-personal fixture.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libopensc/internal.h"
#include "libopensc/cards.h"

static unsigned char fixture[512];
static size_t fixture_len;
static int read_calls;

int sc_select_file(struct sc_card *card, const sc_path_t *path, sc_file_t **out)
{
	struct sc_file *file;

	assert(card != NULL && path != NULL && out != NULL);
	assert(path->len == 4 && path->value[0] == 0x3f
			&& path->value[1] == 0x00 && path->value[2] == 0x2f
			&& path->value[3] == 0x00);
	file = sc_file_new();
	assert(file != NULL);
	file->type = SC_FILE_TYPE_WORKING_EF;
	file->ef_structure = SC_FILE_EF_TRANSPARENT;
	file->size = 0; /* eDO2 FCI deliberately has no size. */
	*out = file;
	return SC_SUCCESS;
}

int sc_read_binary(struct sc_card *card, unsigned int offset, u8 *buf,
		size_t count, unsigned long *flags)
{
	(void)flags;
	assert(card != NULL && buf != NULL && offset == 0);
	assert(count == 4096); /* bounded unknown-size EF.DIR read */
	assert(read_calls++ == 0);
	assert(fixture_len <= count);
	memcpy(buf, fixture, fixture_len);
	return (int)fixture_len;
}

int main(void)
{
	static const unsigned char sscd_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 0x18, 0x0C,
		0x00, 0x00, 0x01, 0x63, 0x42, 0x00
	};
	static const unsigned char emrtd_aid[] = {
		0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01
	};
	struct sc_context *ctx = NULL;
	sc_context_param_t cp = { 0 };
	struct sc_card card = { 0 };
	FILE *fp;

	cp.app_name = "edo2-pkcs15-dir-test";
	assert(sc_context_create(&ctx, &cp) == SC_SUCCESS);
	fp = fopen(EDO2_EF_DIR_FIXTURE, "rb");
	assert(fp != NULL);
	fixture_len = fread(fixture, 1, sizeof(fixture), fp);
	assert(!ferror(fp) && feof(fp));
	fclose(fp);
	assert(fixture_len == 115);

	card.ctx = ctx;
	card.type = SC_CARD_TYPE_EDO2;
	card.app_count = 0;
	assert(sc_enum_apps(&card) == SC_SUCCESS);
	assert(read_calls == 1);
	fprintf(stderr, "offline EF.DIR enumerated app count=%d\n", card.app_count);
	assert(card.app_count == 2);
	assert(card.app[0]->aid.len == sizeof(sscd_aid));
	assert(memcmp(card.app[0]->aid.value, sscd_aid, sizeof(sscd_aid)) == 0);
	assert(card.app[0]->path.type == SC_PATH_TYPE_DF_NAME);
	assert(card.app[0]->path.len == sizeof(sscd_aid));
	assert(memcmp(card.app[0]->path.value, sscd_aid, sizeof(sscd_aid)) == 0);
	assert(card.app[1]->aid.len == sizeof(emrtd_aid));
	assert(memcmp(card.app[1]->aid.value, emrtd_aid, sizeof(emrtd_aid)) == 0);
	assert(card.app[1]->path.type == SC_PATH_TYPE_DF_NAME);
	assert(card.app[1]->path.len == sizeof(emrtd_aid));
	assert(memcmp(card.app[1]->path.value, emrtd_aid, sizeof(emrtd_aid)) == 0);
	sc_free_apps(&card);
	sc_release_context(ctx);
	puts("PASS eDO2 EF.DIR unknown-size read and tag-51 AID normalization");
	return 0;
}
