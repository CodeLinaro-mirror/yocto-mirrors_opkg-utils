UTILS = \
	arfile.py \
	opkg-build \
	opkg-buildpackage \
	opkg-compare-indexes \
	opkg-diff \
	opkg-extract-file \
	opkg-feed \
	opkg-list-fields \
	opkg-make-index \
	opkg-show-deps \
	opkg-unbuild \
	opkg.py \
	update-alternatives

MAN_BUILDDIR = build/man
MANPAGES = $(MAN_BUILDDIR)/opkg-build.1

DESTDIR =
PREFIX ?= /usr/local
bindir ?= $(PREFIX)/bin
mandir ?= $(PREFIX)/man

.SUFFIXES: .1

$(MAN_BUILDDIR)/%.1: % | $(MAN_BUILDDIR)
	pod2man -r "" -c "opkg-utils Documentation" $< $@

all: $(UTILS) $(MANPAGES)

$(MAN_BUILDDIR):
	mkdir -p "$@"

install-utils: $(UTILS)
	install -d $(DESTDIR)$(bindir)
	install -m 755 $(UTILS) $(DESTDIR)$(bindir)

install-docs: $(MANPAGES)
	install -d $(DESTDIR)$(mandir)
	for m in $(MANPAGES); \
	do \
		install -d $(DESTDIR)$(mandir)/man$${m##*.}; \
		install -m 644 "$$m" $(DESTDIR)$(mandir)/man$${m##*.}/; \
	done

install: install-utils install-docs

clean:
	rm -f $(MANPAGES)

.PHONY: install install-utils install-docs all clean
