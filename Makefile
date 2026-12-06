# poke build, install and release helpers.
#
#   make               build poke for this machine into bin/
#   make cross         build for Linux, macOS and Windows (amd64, arm64) into bin/
#   make test          run the tests
#   make clean         remove bin/
#   make install       build and install poke, adding its directory to PATH if needed
#   make uninstall     remove what make install added
#   make setcap        (Linux) let the installed poke use raw sockets, netlink and eBPF without sudo
#
# Install locations (override on the command line):
#   Linux and macOS: BINDIR, default $(HOME)/.local/bin. For a system-wide
#                    install: sudo make install BINDIR=/usr/local/bin
#   Windows:         INSTALL_DIR, default %LOCALAPPDATA%\Programs\poke,
#                    added to the user PATH. Needs GNU make (for example from
#                    Git Bash, MSYS2, or winget install GnuWin32.Make).

GO      ?= go
PKG     := ./cmd/poke
BIN     := bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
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

.PHONY: all build cross test clean install uninstall setcap help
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

test:
	$(GO) test ./...

help:
	@sed -n '3,16s/^# \{0,1\}//p' $(firstword $(MAKEFILE_LIST))

ifeq ($(HOST_OS),windows)
# ---------------------------------------------------------------- Windows

INSTALL_DIR ?= $(LOCALAPPDATA)\Programs\poke
PS := powershell -NoProfile -ExecutionPolicy Bypass -Command

clean:
	$(PS) "if (Test-Path '$(BIN)') { Remove-Item -Recurse -Force '$(BIN)' }"

install: build
	$(PS) "$$d = '$(INSTALL_DIR)'; \
	  New-Item -ItemType Directory -Force -Path $$d | Out-Null; \
	  Copy-Item -Force '$(BIN)\poke.exe' (Join-Path $$d 'poke.exe'); \
	  $$p = [Environment]::GetEnvironmentVariable('Path', 'User'); \
	  $$parts = @($$p -split ';' | Where-Object { $$_ }); \
	  if ($$parts -notcontains $$d) { \
	    [Environment]::SetEnvironmentVariable('Path', (($$parts + $$d) -join ';'), 'User'); \
	    Write-Host ('Added ' + $$d + ' to your user PATH. Open a new terminal to use poke.') \
	  }; \
	  Write-Host ('Installed ' + (Join-Path $$d 'poke.exe'))"

uninstall:
	$(PS) "$$d = '$(INSTALL_DIR)'; \
	  if (Test-Path (Join-Path $$d 'poke.exe')) { Remove-Item -Force (Join-Path $$d 'poke.exe') }; \
	  if ((Test-Path $$d) -and -not (Get-ChildItem $$d)) { Remove-Item -Force $$d }; \
	  $$p = [Environment]::GetEnvironmentVariable('Path', 'User'); \
	  $$parts = @($$p -split ';' | Where-Object { $$_ -and $$_ -ne $$d }); \
	  [Environment]::SetEnvironmentVariable('Path', ($$parts -join ';'), 'User'); \
	  Write-Host ('Uninstalled poke from ' + $$d + ' and removed it from your user PATH')"

setcap:
	@echo "setcap is Linux only; on Windows run poke from an elevated terminal."

else
# ---------------------------------------------------------- Linux, macOS

BINDIR ?= $(HOME)/.local/bin
# Lines that make install adds to shell startup files end with this marker,
# so make uninstall can find and remove exactly those lines.
MARKER := \# added by poke make install

clean:
	rm -f $(BIN)/poke $(BIN)/poke-*
	-rmdir $(BIN) 2>/dev/null

install: build
	@mkdir -p "$(BINDIR)"
	install -m 0755 $(BIN)/poke "$(BINDIR)/poke"
	@case ":$$PATH:" in \
	  *":$(BINDIR):"*) ;; \
	  *) case "$$(basename "$${SHELL:-sh}")" in \
	       zsh)  rc="$$HOME/.zshrc" ;; \
	       bash) if [ "$(HOST_OS)" = darwin ]; then rc="$$HOME/.bash_profile"; else rc="$$HOME/.bashrc"; fi ;; \
	       *)    rc="$$HOME/.profile" ;; \
	     esac; \
	     if ! grep -qF '$(MARKER)' "$$rc" 2>/dev/null; then \
	       echo 'export PATH="$(BINDIR):$$PATH" $(MARKER)' >> "$$rc"; \
	       echo "Added $(BINDIR) to PATH in $$rc. Open a new shell to use poke."; \
	     fi ;; \
	esac
	@echo "Installed $(BINDIR)/poke"
	@if [ "$(HOST_OS)" = linux ] && [ "$$(id -u)" != 0 ]; then \
	  echo "poke needs privileges for most checks: run it with sudo, or once: make setcap"; \
	fi

uninstall:
	rm -f "$(BINDIR)/poke"
	@for rc in "$$HOME/.zshrc" "$$HOME/.bashrc" "$$HOME/.bash_profile" "$$HOME/.profile"; do \
	  if [ -f "$$rc" ] && grep -qF '$(MARKER)' "$$rc"; then \
	    grep -vF '$(MARKER)' "$$rc" > "$$rc.poke-tmp"; \
	    cat "$$rc.poke-tmp" > "$$rc"; \
	    rm -f "$$rc.poke-tmp"; \
	    echo "Removed the PATH line from $$rc"; \
	  fi; \
	done
	@echo "Uninstalled poke from $(BINDIR)"

setcap:
	@if [ "$(HOST_OS)" != linux ]; then echo "setcap is Linux only; on macOS run poke with sudo."; exit 0; fi; \
	sudo setcap cap_net_raw,cap_net_admin,cap_bpf,cap_perfmon+ep "$(BINDIR)/poke" && \
	echo "$(BINDIR)/poke can now use raw sockets, netlink and eBPF without sudo"

endif
