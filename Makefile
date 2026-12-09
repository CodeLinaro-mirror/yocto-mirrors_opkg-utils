SBOM_DIR = src/opkg-create-sbom

UTILS = \
	arfile.py \
	opkg-build \
	opkg-buildpackage \
	opkg-compare-indexes \
	opkg-diff \
	opkg-extract-file \
	opkg-feed \
	$(SBOM_DIR)/opkg-create-sbom \
	opkg-list-fields \
	opkg-make-index \
	opkg-show-deps \
	opkg-unbuild \
	opkg.py \
	update-alternatives

SUPPORT_FILES = $(SBOM_DIR)/opkg-create-sbom.awk \
	$(SBOM_DIR)/opkg-create-sbom-spdx-list.tsv

MAN_BUILDDIR = build/man
MANPAGES = $(MAN_BUILDDIR)/opkg-build.1 $(MAN_BUILDDIR)/opkg-create-sbom.1

DESTDIR =
PREFIX ?= /usr/local
bindir ?= $(PREFIX)/bin
mandir ?= $(PREFIX)/man

.SUFFIXES: .1

$(MAN_BUILDDIR)/%.1: % | $(MAN_BUILDDIR)
	pod2man -r "" -c "opkg-utils Documentation" $< $@

all: $(UTILS) $(SUPPORT_FILES) $(MANPAGES)

$(MAN_BUILDDIR)/opkg-create-sbom.1: $(SBOM_DIR)/opkg-create-sbom | $(MAN_BUILDDIR)
	pod2man -r "" -c "opkg-utils Documentation" "$<" "$@"

$(MAN_BUILDDIR):
	mkdir -p "$@"

install-utils: $(UTILS) $(SUPPORT_FILES)
	install -d $(DESTDIR)$(bindir)
	install -m 755 $(UTILS) $(DESTDIR)$(bindir)
	install -m 644 $(SUPPORT_FILES) $(DESTDIR)$(bindir)

install-docs: $(MANPAGES)
	install -d $(DESTDIR)$(mandir)
	for m in $(MANPAGES); \
	do \
		install -d $(DESTDIR)$(mandir)/man$${m##*.}; \
		install -m 644 "$$m" $(DESTDIR)$(mandir)/man$${m##*.}/; \
	done

install: install-utils install-docs

test-sbom:
	./tests/testOpkgCreateSbom.sh

clean:
	rm -f $(MANPAGES)

.PHONY: install install-utils install-docs all test-sbom clean
