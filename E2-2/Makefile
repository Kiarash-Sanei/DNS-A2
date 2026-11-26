CC ?= cc
CPPFLAGS ?=
CFLAGS ?= -std=c11 -O0 -g -Wall -Wextra -Wpedantic -fno-stack-protector
LDFLAGS ?=
LDLIBS ?=

BUILD ?= build
PROGRAMS := $(BUILD)/challenge1 $(BUILD)/challenge2

.PHONY: all clean asan
.DELETE_ON_ERROR:

all: $(PROGRAMS)

$(BUILD):
	mkdir -p "$@"

$(BUILD)/%: src/%.c Makefile | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIE $(LDFLAGS) $< -pie -Wl,-z,norelro $(LDLIBS) -o $@

asan:
	$(MAKE) BUILD="$(BUILD)/asan" CFLAGS="$(CFLAGS) -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="$(LDFLAGS) -fsanitize=address,undefined" all

clean:
	$(RM) $(PROGRAMS) $(BUILD)/asan/challenge1 $(BUILD)/asan/challenge2
