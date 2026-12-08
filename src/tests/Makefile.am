include $(top_srcdir)/win32/ltrc.inc

MAINTAINERCLEANFILES = $(srcdir)/Makefile.in
EXTRA_DIST = Makefile.mak edo2-pkcs11-lifecycle-atomic.sh

SUBDIRS = regression p11test fuzzing unittests
noinst_PROGRAMS = base64 lottery p15dump pintest prngtest edo2-validation edo2-select edo2-pkcs15-dir
check_PROGRAMS = edo2-auth-model pkcs11-tool-login-sequence
TESTS = edo2-validation edo2-select edo2-pkcs15-dir edo2-auth-model pkcs11-tool-login-sequence

pkcs11_tool_login_sequence_SOURCES = pkcs11-tool-login-sequence.c \
	$(top_srcdir)/src/tools/pkcs11-tool-login-sequence.c \
	$(top_srcdir)/src/tools/pkcs11_uri.c \
	$(top_srcdir)/src/tools/pkcs11-tool-login-sequence.h

if ENABLE_OPENSSL
check_PROGRAMS += edo2-pkcs11-verify
TESTS += edo2-pkcs11-verify

check_PROGRAMS += edo2-pkcs15-pin2
TESTS += edo2-pkcs15-pin2
edo2_pkcs15_pin2_SOURCES = edo2-pkcs15-pin2.c \
	$(top_srcdir)/src/libopensc/pkcs15-edo2.c
edo2_pkcs15_pin2_CFLAGS = $(AM_CFLAGS) $(OPTIONAL_OPENSSL_CFLAGS) \
	-ffunction-sections -fdata-sections
edo2_pkcs15_pin2_LDFLAGS = -Wl,--gc-sections \
	-Wl,--wrap=sc_pkcs15_read_certificate \
	-Wl,--wrap=sc_edo2_pace_is_established
edo2_pkcs15_pin2_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la $(OPTIONAL_OPENSSL_LIBS)

edo2_pkcs11_verify_SOURCES = edo2-pkcs11-verify.c \
	$(top_srcdir)/src/pkcs11/pkcs11-global.c \
	$(top_srcdir)/src/pkcs11/pkcs11-session.c \
	$(top_srcdir)/src/pkcs11/pkcs11-object.c \
	$(top_srcdir)/src/pkcs11/misc.c \
	$(top_srcdir)/src/pkcs11/slot.c \
	$(top_srcdir)/src/pkcs11/mechanism.c \
	$(top_srcdir)/src/pkcs11/openssl.c \
	$(top_srcdir)/src/pkcs11/framework-pkcs15.c \
	$(top_srcdir)/src/pkcs11/framework-pkcs15init.c \
	$(top_srcdir)/src/pkcs11/debug.c \
	$(top_srcdir)/src/pkcs11/pkcs11-display.c
edo2_pkcs11_verify_CFLAGS = $(AM_CFLAGS) $(OPENPACE_CFLAGS) \
	$(OPTIONAL_OPENSSL_CFLAGS) $(OPENSC_PKCS11_PTHREAD_CFLAGS)
edo2_pkcs11_verify_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la \
	$(OPENPACE_LIBS) $(OPTIONAL_OPENSSL_LIBS) $(PTHREAD_LIBS)

check_PROGRAMS += edo2-pkcs11-slots
TESTS += edo2-pkcs11-slots
edo2_pkcs11_slots_SOURCES = edo2-pkcs11-slots.c \
	$(top_srcdir)/src/libopensc/pcsc-event-counter.h \
	$(top_srcdir)/src/pkcs11/pkcs11-global.c \
	$(top_srcdir)/src/pkcs11/pkcs11-session.c \
	$(top_srcdir)/src/pkcs11/pkcs11-object.c \
	$(top_srcdir)/src/pkcs11/misc.c \
	$(top_srcdir)/src/pkcs11/slot.c \
	$(top_srcdir)/src/pkcs11/mechanism.c \
	$(top_srcdir)/src/pkcs11/openssl.c \
	$(top_srcdir)/src/pkcs11/framework-pkcs15.c \
	$(top_srcdir)/src/pkcs11/framework-pkcs15init.c \
	$(top_srcdir)/src/pkcs11/debug.c \
	$(top_srcdir)/src/pkcs11/pkcs11-display.c
edo2_pkcs11_slots_CFLAGS = $(AM_CFLAGS) $(OPENPACE_CFLAGS) \
	$(OPTIONAL_OPENSSL_CFLAGS) $(OPENSC_PKCS11_PTHREAD_CFLAGS) -DOPENSC_EDO2_PKCS11_TEST \
	-ffunction-sections -fdata-sections
edo2_pkcs11_slots_LDFLAGS = -Wl,--gc-sections \
	-Wl,--wrap=sc_edo2_set_pin1_reference \
	-Wl,--wrap=sc_edo2_set_pin2_reference \
	-Wl,--wrap=sc_edo2_set_identity_key_reference \
	-Wl,--wrap=sc_edo2_set_personal_key_reference \
	-Wl,--wrap=sc_pkcs15_edo2_find_identity_auth \
	-Wl,--wrap=sc_pkcs15_edo2_find_personal_signature_pin \
	-Wl,--wrap=sc_pkcs15_edo2_find_personal_signature_objects \
	-Wl,--wrap=sc_pkcs15_edo2_is_identity_auth_key \
	-Wl,--wrap=sc_edo2_pin1_is_authenticated \
	-Wl,--wrap=sc_edo2_pace_generation \
	-Wl,--wrap=sc_detect_card_presence \
	-Wl,--wrap=sc_connect_card \
	-Wl,--wrap=card_detect -Wl,--wrap=sc_lock -Wl,--wrap=sc_unlock \
	-Wl,--wrap=sc_edo2_pace_is_established -Wl,--wrap=sc_pkcs15_verify_pin \
	-Wl,--wrap=sc_notify_init -Wl,--wrap=sc_notify_close \
	-Wl,--wrap=sc_edo2_auto_pace_from_config_after_app \
	-Wl,--wrap=sc_pkcs15_search_objects -Wl,--wrap=sc_edo2_end_pace
edo2_pkcs11_slots_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la \
	$(OPENPACE_LIBS) $(OPTIONAL_OPENSSL_LIBS) $(PTHREAD_LIBS)

endif

if ENABLE_EDO2_LIFECYCLE_TEST
check_PROGRAMS += edo2-pkcs11-lifecycle
TESTS += edo2-pkcs11-lifecycle edo2-pkcs11-lifecycle-atomic.sh
edo2_pkcs11_lifecycle_SOURCES = edo2-pkcs11-lifecycle.c \
	$(top_srcdir)/src/pkcs11/pkcs11-session.c \
	$(top_srcdir)/src/pkcs11/pkcs11-object.c \
	$(top_srcdir)/src/pkcs11/misc.c \
	$(top_srcdir)/src/pkcs11/mechanism.c \
	$(top_srcdir)/src/pkcs11/openssl.c \
	$(top_srcdir)/src/pkcs11/debug.c \
	$(top_srcdir)/src/pkcs11/pkcs11-display.c
edo2_pkcs11_lifecycle_LDADD = $(OPTIONAL_OPENSSL_LIBS)
edo2_pkcs11_lifecycle_CFLAGS = $(AM_CFLAGS) -ffunction-sections -fdata-sections
edo2_pkcs11_lifecycle_LDFLAGS = -Wl,--gc-sections -Wl,--wrap=list_append -Wl,--wrap=calloc \
	-Wl,--wrap=sc_edo2_pace_generation -Wl,--wrap=sc_edo2_pin1_is_authenticated \
	-Wl,--wrap=sc_edo2_pin2_is_authenticated \
	-Wl,--wrap=sc_edo2_end_pace \
	-Wl,--wrap=sc_edo2_clear_pin1_authentication \
	-Wl,--wrap=sc_edo2_clear_pin2_authentication
endif

AM_CPPFLAGS = -I$(top_srcdir)/src
AM_CFLAGS = $(OPTIONAL_OPENSSL_CFLAGS)
LIBS = \
	$(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la

COMMON_SRC = sc-test.c
COMMON_INC = sc-test.h

base64_SOURCES = base64.c $(COMMON_SRC) $(COMMON_INC)
lottery_SOURCES = lottery.c $(COMMON_SRC) $(COMMON_INC)
p15dump_SOURCES = p15dump.c print.c $(COMMON_SRC) $(COMMON_INC)
pintest_SOURCES = pintest.c print.c $(COMMON_SRC) $(COMMON_INC)
prngtest_SOURCES = prngtest.c $(COMMON_SRC) $(COMMON_INC)
edo2_validation_SOURCES = edo2-validation.c $(top_srcdir)/src/libopensc/pkcs15-edo2.c
edo2_validation_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la
if ENABLE_OPENSSL
edo2_validation_LDADD += $(OPTIONAL_OPENSSL_LIBS)
endif
edo2_pkcs15_dir_SOURCES = edo2-pkcs15-dir.c $(top_srcdir)/src/libopensc/dir.c
edo2_pkcs15_dir_CPPFLAGS = $(AM_CPPFLAGS) -DEDO2_EF_DIR_FIXTURE='"$(abs_top_srcdir)/tests/edo2-ddo-offline/ef-dir.bin"'
edo2_pkcs15_dir_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la
edo2_select_SOURCES = edo2-select.c $(top_srcdir)/src/libopensc/card-edo2.c \
	$(top_srcdir)/src/libopensc/iso7816.c
edo2_select_CFLAGS = $(AM_CFLAGS) -ffunction-sections -fdata-sections
edo2_select_LDFLAGS = -Wl,--gc-sections -Wl,--wrap=sc_transmit_apdu -Wl,--wrap=send
edo2_select_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la

if ENABLE_SM
noinst_PROGRAMS += sm-fail-closed
TESTS += sm-fail-closed
sm_fail_closed_SOURCES = sm-fail-closed.c
sm_fail_closed_LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la
endif

if WIN32
base64_SOURCES += $(top_builddir)/win32/versioninfo.rc
lottery_SOURCES += $(top_builddir)/win32/versioninfo.rc
p15dump_SOURCES += $(top_builddir)/win32/versioninfo.rc
pintest_SOURCES += $(top_builddir)/win32/versioninfo.rc
prngtest_SOURCES += $(top_builddir)/win32/versioninfo.rc
edo2_select_SOURCES += $(top_builddir)/win32/versioninfo.rc
endif
