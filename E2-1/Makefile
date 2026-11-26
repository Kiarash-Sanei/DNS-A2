CC      ?= gcc
CFLAGS  ?= -ggdb -O0 -std=c99 -D_GNU_SOURCE -fno-stack-protector -no-pie -Wno-format-security
BUILD   ?= build
RM      := rm -f

PROGRAMS := $(BUILD)/target1 $(BUILD)/target2 $(BUILD)/target3

.PHONY: all install clean

all: $(PROGRAMS)

$(BUILD):
	mkdir -p "$@"

$(BUILD)/target1: target1.c | $(BUILD)
	$(CC) $(CFLAGS) -z execstack $< -o $@

$(BUILD)/target2: target2.c | $(BUILD)
	$(CC) $(CFLAGS) -z execstack $< -o $@

$(BUILD)/target3: target3.c gadgets.S | $(BUILD)
	$(CC) $(CFLAGS) -z noexecstack $^ -o $@

install: all
	install -o root -g root -m 0755 $(PROGRAMS) /tmp/
	chmod 4755 /tmp/target1 /tmp/target2 /tmp/target3

clean:
	rm -rf "$(BUILD)"
