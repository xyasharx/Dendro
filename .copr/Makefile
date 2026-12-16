SHELL := /usr/bin/bash
.ONESHELL:

PKGNAME := dendro
SRCNAME := Dendro
VERSION := $(shell awk '/^Version:[[:space:]]*/ { print $$2; exit }' dendro.spec)

.PHONY: srpm

srpm:
	set -euo pipefail
	test -n "$(VERSION)"
	test -n "$(outdir)"
	if [[ ! "$(VERSION)" =~ ^[0-9A-Za-z._~+-]+$$ ]]; then
		printf 'Invalid spec version: %s\n' "$(VERSION)" >&2
		exit 2
	fi
	if ! command -v rpmbuild >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
		dnf install -y rpm-build curl
	fi
	rm -rf rpmbuild
	trap 'rm -rf rpmbuild' EXIT
	install -d rpmbuild/SOURCES rpmbuild/SPECS "$(outdir)"
	# Download the upstream Source0 declared in dendro.spec so the SRPM source
	# checksum matches the spec URL (required by fedora-review).
	curl --fail --silent --show-error --location --retry 3 --retry-delay 2 \
		--proto '=https' --proto-redir '=https' --tlsv1.2 \
		--connect-timeout 30 --max-time 300 \
		-o "rpmbuild/SOURCES/$(PKGNAME)-$(VERSION).tar.gz" \
		"https://github.com/xyasharx/$(SRCNAME)/archive/refs/tags/v$(VERSION).tar.gz"
	cp dendro.spec rpmbuild/SPECS/
	rpmbuild -D "_topdir $(CURDIR)/rpmbuild" -bs rpmbuild/SPECS/dendro.spec
	install -m 0644 rpmbuild/SRPMS/*.src.rpm "$(outdir)/"
