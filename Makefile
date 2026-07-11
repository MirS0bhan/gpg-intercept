# Makefile for gpgintercept — LD_PRELOAD library for transparent
# on-open GPG decryption.
#
# Usage:
#   make            # builds gpgintercept.so
#   make debug      # builds with -g -O0 for debugging
#   make clean
#   make test       # quick smoke test (non-PGP file passthrough)
#   make install    # copies gpgintercept.so to ~/.local/lib
#
# Requires: gcc, pkg-config, libgpgme-dev
#   sudo apt install build-essential pkg-config libgpgme-dev

TARGET   := gpgintercept.so
SRC      := gpgintercept.c

CC       := gcc
CFLAGS   := -shared -fPIC -Wall -Wextra -O2
DEBUG_CFLAGS := -shared -fPIC -Wall -Wextra -g -O0 -DDEBUG_BUILD

GPGME_CFLAGS := $(shell pkg-config --cflags gpgme)
GPGME_LIBS   := $(shell pkg-config --libs gpgme)

LDLIBS   := $(GPGME_LIBS) -ldl -lpthread

PREFIX   := $(HOME)/.local/lib
GLOBAL_PREFIX := /usr/local/lib
GLOBAL_TARGET := $(GLOBAL_PREFIX)/$(TARGET)
LD_PRELOAD_FILE := /etc/ld.so.preload

.PHONY: all debug clean test install install-global uninstall-global check-deps check-root

all: check-deps $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(GPGME_CFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

debug: check-deps
	$(CC) $(DEBUG_CFLAGS) $(GPGME_CFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

check-deps:
	@command -v $(CC) >/dev/null 2>&1 || { \
		echo "error: gcc not found. Install with: sudo apt install build-essential"; exit 1; }
	@pkg-config --exists gpgme || { \
		echo "error: gpgme dev headers not found. Install with: sudo apt install libgpgme-dev"; exit 1; }

check-root:
	@[ "$$(id -u)" = "0" ] || { \
		echo "error: install-global/uninstall-global need root (they write $(LD_PRELOAD_FILE))."; \
		echo "       run: sudo make install-global"; exit 1; }

test: $(TARGET)
	@echo "--- smoke test: non-PGP file should pass through unmodified ---"
	@echo "hello world" > /tmp/gpgintercept_test.txt
	@LD_PRELOAD=./$(TARGET) cat /tmp/gpgintercept_test.txt
	@rm -f /tmp/gpgintercept_test.txt
	@echo "--- OK if 'hello world' printed above ---"
	@echo ""
	@echo "To test real decryption:"
	@echo "  gpg -c yourfile        # or gpg -e -r <key> yourfile"
	@echo "  LD_PRELOAD=./$(TARGET) GPGINTERCEPT_DEBUG=1 cat yourfile.gpg"

install: $(TARGET)
	mkdir -p $(PREFIX)
	cp $(TARGET) $(PREFIX)/$(TARGET)
	@echo "Installed to $(PREFIX)/$(TARGET)"
	@echo "Use with: LD_PRELOAD=$(PREFIX)/$(TARGET) cat somefile.gpg"
	@echo ""
	@echo "This is per-command opt-in (nothing changes unless you set"
	@echo "LD_PRELOAD yourself). For system-wide auto-preload on every"
	@echo "process, see: sudo make install-global (read its warning first)."

# --- system-wide preload (opt-in, separate from `install` on purpose) ---
#
# This copies the library to a stable root-owned path and adds it to
# /etc/ld.so.preload, which the dynamic linker loads into EVERY
# dynamically-linked process on the system from that point forward --
# not just shells where you've set LD_PRELOAD. That includes your
# desktop session, system services, everything.
#
# Risks specific to THIS library if installed this way:
#   - Any crash, hang, or gpgme/gpg-agent misbehavior inside it can
#     break `open()` for every program on the system, including tools
#     you'd need to fix or remove the preload entry.
#   - The false-positive detection surface (however narrow) now applies
#     to every file every program on your system ever opens, not just
#     ones you deliberately ran under LD_PRELOAD.
#   - If gpg-agent/pinentry isn't reachable in some context (e.g. a
#     system service with no session bus), decrypt attempts fail --
#     the code falls back to the original file rather than blocking,
#     but that fallback path now runs constantly, system-wide.
#
# Existing /etc/ld.so.preload contents (if any) are preserved and
# backed up once, not overwritten, and the entry is only appended if
# not already present.

install-global: check-root $(TARGET)
	@echo "Pre-flight check: does the library actually load, not just exit 0?"
	@echo "(ld.so treats a broken LD_PRELOAD entry as a non-fatal warning, so"
	@echo " checking the exit code alone is not enough -- we check stderr.)"
	@preflight_out=$$(LD_PRELOAD=./$(TARGET) /bin/true 2>&1); \
	if echo "$$preflight_out" | grep -qi "cannot be preloaded\|cannot open shared object"; then \
		echo "error: $(TARGET) failed to load standalone:"; \
		echo "$$preflight_out"; \
		echo "       refusing to install into $(LD_PRELOAD_FILE) -- fix the build first."; \
		exit 1; \
	fi
	@echo "Pre-flight OK."
	mkdir -p $(GLOBAL_PREFIX)
	cp $(TARGET) $(GLOBAL_TARGET)
	chmod 644 $(GLOBAL_TARGET)
	@postcopy_out=$$(LD_PRELOAD=$(GLOBAL_TARGET) /bin/true 2>&1); \
	if echo "$$postcopy_out" | grep -qi "cannot be preloaded\|cannot open shared object"; then \
		echo "error: $(GLOBAL_TARGET) failed to load from its installed path:"; \
		echo "$$postcopy_out"; \
		echo "       removing it, refusing to touch $(LD_PRELOAD_FILE)."; \
		rm -f $(GLOBAL_TARGET); exit 1; \
	fi
	@if [ -f $(LD_PRELOAD_FILE) ] && [ ! -f $(LD_PRELOAD_FILE).gpgintercept.bak ]; then \
		cp $(LD_PRELOAD_FILE) $(LD_PRELOAD_FILE).gpgintercept.bak; \
		echo "Backed up existing $(LD_PRELOAD_FILE) -> $(LD_PRELOAD_FILE).gpgintercept.bak"; \
	fi
	@touch $(LD_PRELOAD_FILE)
	@if grep -qxF "$(GLOBAL_TARGET)" $(LD_PRELOAD_FILE) 2>/dev/null; then \
		echo "$(GLOBAL_TARGET) is already in $(LD_PRELOAD_FILE), nothing to add."; \
	else \
		echo "$(GLOBAL_TARGET)" >> $(LD_PRELOAD_FILE); \
		echo "Added $(GLOBAL_TARGET) to $(LD_PRELOAD_FILE)."; \
	fi
	@echo ""
	@echo "*** SYSTEM-WIDE PRELOAD IS NOW ACTIVE for all NEW processes. ***"
	@echo "Existing running processes are unaffected until they restart."
	@echo "" | cat >/dev/null && ls /tmp >/dev/null && echo "  post-install sanity: echo+ls both ran cleanly"
	@echo "To undo: sudo make uninstall-global"

uninstall-global: check-root
	@if [ -f $(LD_PRELOAD_FILE) ]; then \
		grep -vxF "$(GLOBAL_TARGET)" $(LD_PRELOAD_FILE) > $(LD_PRELOAD_FILE).tmp || true; \
		mv $(LD_PRELOAD_FILE).tmp $(LD_PRELOAD_FILE); \
		echo "Removed $(GLOBAL_TARGET) from $(LD_PRELOAD_FILE)."; \
	fi
	rm -f $(GLOBAL_TARGET)
	@echo "Removed $(GLOBAL_TARGET)."
	@echo "Original backup (if any) still at $(LD_PRELOAD_FILE).gpgintercept.bak"

clean:
	rm -f $(TARGET)
