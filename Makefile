# poke build helpers.
#
#   make               build poke for this machine into bin/
#   make cross         build for Linux, macOS and Windows (amd64, arm64) into bin/
#   make release       cross, plus bin/checksums.txt for a GitHub release (install.sh checks it)
#   make test          run the tests
#   make clean         remove bin/
#
# To install, use the binary itself: bin/poke install (see poke install -h).

GO      ?= go
PKG     := ./cmd/poke
BIN     := bin
# Releases pass VERSION=v<VERSION file>; local builds say they are not one.
VERSION ?= v$(strip $(shell cat VERSION 2>/dev/null || echo 0.0.0))-dev
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath

PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

ifeq ($(OS),Windows_NT)
  HOST_OS := windows
  EXE     := .exe
else
  HOST_OS := $(shell uname -s | tr A-Z a-z)
  EXE     :=
endif

# Name of a cross-built binary: bin/poke-<os>-<arch>[.exe].
cross_name = $(BIN)/poke-$(subst /,-,$(1))$(if $(findstring windows,$(1)),.exe,)
CROSS_BINS := $(foreach p,$(PLATFORMS),$(call cross_name,$(p)))

.PHONY: all build cross release test clean help
.DEFAULT_GOAL := build

all: build

build:
	$(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BIN)/poke$(EXE) $(PKG)

cross: $(CROSS_BINS)

# One rule per platform. GOOS, GOARCH and CGO_ENABLED are exported to the
# recipe as environment variables, which works whatever shell make uses.
define CROSS_RULE
$(call cross_name,$(1)): export GOOS := $(word 1,$(subst /, ,$(1)))
$(call cross_name,$(1)): export GOARCH := $(word 2,$(subst /, ,$(1)))
$(call cross_name,$(1)): export CGO_ENABLED := 0
.PHONY: $(call cross_name,$(1))
$(call cross_name,$(1)):
	$(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $$@ $(PKG)
endef
$(foreach p,$(PLATFORMS),$(eval $(call CROSS_RULE,$(p))))

# Release assets: the cross binaries and their SHA-256 sums, in the layout
# install.sh downloads (poke-<os>-<arch>[.exe] and checksums.txt).
release: cross
	cd $(BIN) && sha256sum $(notdir $(CROSS_BINS)) > checksums.txt

test:
	$(GO) test ./...

help:
	@sed -n '3,10s/^# \{0,1\}//p' $(firstword $(MAKEFILE_LIST))

ifeq ($(HOST_OS),windows)
clean:
	powershell -NoProfile -Command "if (Test-Path '$(BIN)') { Remove-Item -Recurse -Force '$(BIN)' }"
else
clean:
	rm -f $(BIN)/poke $(BIN)/poke-* $(BIN)/checksums.txt
	-rmdir $(BIN) 2>/dev/null
endif
