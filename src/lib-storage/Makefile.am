include $(top_srcdir)/Makefile.test.include

AUTOMAKE_OPTIONS += subdir-objects

SUBDIRS = list index

noinst_LTLIBRARIES = libstorage.la

AM_CPPFLAGS = \
	-I$(top_srcdir)/src/lib \
	-I$(top_srcdir)/src/lib-test \
	-I$(top_srcdir)/src/lib-auth-client \
	-I$(top_srcdir)/src/lib-dict \
	-I$(top_srcdir)/src/lib-sasl \
	-I$(top_srcdir)/src/lib-ssl-iostream \
	-I$(top_srcdir)/src/lib-fs \
	-I$(top_srcdir)/src/lib-master \
	-I$(top_srcdir)/src/lib-settings \
	-I$(top_srcdir)/src/lib-charset \
	-I$(top_srcdir)/src/lib-language \
	-I$(top_srcdir)/src/lib-mail \
	-I$(top_srcdir)/src/lib-smtp \
	-I$(top_srcdir)/src/lib-imap \
	-I$(top_srcdir)/src/lib-index \
	-I$(top_srcdir)/src/lib-var-expand \
	-I$(top_srcdir)/src/lib-url \
	-DPKG_RUNDIR=\""$(rundir)"\" \
	-DMODULEDIR=\""$(moduledir)"\"

libstorage_la_SOURCES = \
	fail-mail-storage.c \
	fail-mailbox.c \
	fail-mail.c \
	mail.c \
	mail-autoexpunge.c \
	mail-copy.c \
	mail-duplicate.c \
	mail-error.c \
	mail-namespace.c \
	mail-search.c \
	mail-search-args-cmdline.c \
	mail-search-args-imap.c \
	mail-search-args-simplify.c \
	mail-search-build.c \
	mail-search-mime.c \
	mail-search-mime-build.c \
	mail-search-mime-register.c \
	mail-search-parser.c \
	mail-search-parser-imap.c \
	mail-search-parser-cmdline.c \
	mail-search-register.c \
	mail-search-register-human.c \
	mail-search-register-imap.c \
	mail-storage.c \
	mail-storage-hooks.c \
	mail-storage-register.c \
	mail-storage-service.c \
	mail-storage-settings.c \
	mail-thread.c \
	mail-user.c \
	mailbox-attribute.c \
	mailbox-attribute-internal.c \
	mailbox-get.c \
	mailbox-guid-cache.c \
	mailbox-header.c \
	mailbox-keywords.c \
	mailbox-list.c \
	mailbox-list-notify.c \
	mailbox-list-register.c \
	mailbox-recent-flags.c \
	mailbox-search-result.c \
	mailbox-tree.c \
	mailbox-uidvalidity.c \
	mailbox-watch.c \
	lang-user.c \
	test-mail-storage-common.c

headers = \
	fail-mail-storage.h \
	mail-autoexpunge.h \
	mail-copy.h \
	mail-duplicate.h \
	mail-error.h \
	mail-namespace.h \
	mail-search.h \
	mail-search-build.h \
	mail-search-mime.h \
	mail-search-mime-build.h \
	mail-search-mime-register.h \
	mail-search-register.h \
	mail-thread.h \
	mail-storage.h \
	mail-search-parser.h \
	mail-search-parser-private.h \
	mail-storage-private.h \
	mail-storage-hooks.h \
	mail-storage-service.h \
	mail-storage-settings.h \
	mail-user.h \
	mailbox-attribute.h \
	mailbox-attribute-internal.h \
	mailbox-attribute-private.h \
	mailbox-guid-cache.h \
	mailbox-list.h \
	mailbox-list-iter.h \
	mailbox-list-private.h \
	mailbox-list-notify.h \
	mailbox-recent-flags.h \
	mailbox-search-result-private.h \
	mailbox-tree.h \
	mailbox-uidvalidity.h \
	mailbox-watch.h \
	lang-user.h \
	test-mail-storage-common.h

shlibs = \
	index/shared/libstorage_shared.la \
	index/dbox-multi/libstorage_dbox_multi.la \
	index/dbox-single/libstorage_dbox_single.la \
	index/dbox-common/libstorage_dbox_common.la \
	index/maildir/libstorage_maildir.la \
	index/mbox/libstorage_mbox.la \
	index/imapc/libstorage_imapc.la \
	../lib-imap-client/libimap_client.la \
	../lib-pop3-client/libpop3_client.la \
	index/pop3c/libstorage_pop3c.la \
	index/raw/libstorage_raw.la \
	list/libstorage_list.la \
	index/libstorage_index.la \
	../lib-index/libindex.la \
	../lib-language/liblanguage.la

libstorage_la_LIBADD = $(shlibs)
libstorage_la_DEPENDENCIES = $(shlibs)

test_programs = \
	test-dbox-file-append \
	test-mail-autoexpunge \
	test-mail-search-args-imap \
	test-mail-search-args-simplify \
	test-mail \
	test-mail-storage \
	test-mail-storage-corruption \
	test-maildir \
	test-mailbox-get \
	test-mailbox-guid-cache \
	test-mailbox-list \
	test-mailbox-list-index \
	test-index

test_libs = \
	$(top_builddir)/src/lib-var-expand/libvar_expand.la \
	$(top_builddir)/src/lib-test/libtest.la \
	$(top_builddir)/src/lib/liblib.la

test_mail_search_args_imap_SOURCES = test-mail-search-args-imap.c
test_mail_search_args_imap_LDADD = libstorage.la $(LIBDOVECOT)
test_mail_search_args_imap_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mail_search_args_simplify_SOURCES = test-mail-search-args-simplify.c
test_mail_search_args_simplify_LDADD = libstorage.la $(LIBDOVECOT)
test_mail_search_args_simplify_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mailbox_guid_cache_SOURCES = test-mailbox-guid-cache.c
test_mailbox_guid_cache_LDADD = libstorage.la $(LIBDOVECOT)
test_mailbox_guid_cache_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mailbox_get_SOURCES = test-mailbox-get.c
test_mailbox_get_LDADD = mailbox-get.lo $(test_libs)
test_mailbox_get_DEPENDENCIES = $(noinst_LTLIBRARIES) $(test_libs)

test_mail_SOURCES = test-mail.c
test_mail_LDADD = libstorage.la $(LIBDOVECOT)
test_mail_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_dbox_file_append_CPPFLAGS = $(AM_CPPFLAGS) \
	-I$(top_srcdir)/src/lib-storage/index \
	-I$(top_srcdir)/src/lib-storage/index/dbox-common \
	-I$(top_srcdir)/src/lib-storage/index/dbox-single
test_dbox_file_append_SOURCES = test-dbox-file-append.c
test_dbox_file_append_LDADD = libstorage.la $(LIBDOVECOT)
test_dbox_file_append_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mail_autoexpunge_SOURCES = test-mail-autoexpunge.c
test_mail_autoexpunge_LDADD = libstorage.la $(LIBDOVECOT)
test_mail_autoexpunge_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mail_storage_SOURCES = test-mail-storage.c
test_mail_storage_LDADD = libstorage.la $(LIBDOVECOT)
test_mail_storage_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mail_storage_corruption_SOURCES = test-mail-storage-corruption.c
test_mail_storage_corruption_LDADD = libstorage.la $(LIBDOVECOT)
test_mail_storage_corruption_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_maildir_CPPFLAGS = $(AM_CPPFLAGS) \
	-I$(top_srcdir)/src/lib-storage/index/maildir
test_maildir_SOURCES = test-maildir.c
test_maildir_LDADD = libstorage.la $(LIBDOVECOT)
test_maildir_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mailbox_list_SOURCES = test-mailbox-list.c
test_mailbox_list_LDADD = libstorage.la $(LIBDOVECOT)
test_mailbox_list_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_mailbox_list_index_SOURCES = test-mailbox-list-index.c
test_mailbox_list_index_LDADD = libstorage.la $(LIBDOVECOT)
test_mailbox_list_index_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

test_index_SOURCES = index/test-index.c
test_index_LDADD = libstorage.la $(LIBDOVECOT)
test_index_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)

fuzz_programs =

if USE_FUZZER
fuzz_programs += fuzz-mail-search-args-simplify

nodist_EXTRA_fuzz_mail_search_args_simplify_SOURCES = force-cxx-linking.cxx

fuzz_mail_search_args_simplify_CPPFLAGS = $(FUZZER_CPPFLAGS)
fuzz_mail_search_args_simplify_LDFLAGS = $(FUZZER_LDFLAGS)
fuzz_mail_search_args_simplify_SOURCES = fuzz-mail-search-args-simplify.c
fuzz_mail_search_args_simplify_LDADD = libstorage.la $(LIBDOVECOT)
fuzz_mail_search_args_simplify_DEPENDENCIES = libstorage.la $(LIBDOVECOT_DEPS)
endif

noinst_PROGRAMS += $(fuzz_programs)

EXTRA_DIST = fuzz-mail-search-args-simplify.dict

pkginc_libdir=$(pkgincludedir)
pkginc_lib_HEADERS = $(headers)
noinst_HEADERS = $(test_headers)
