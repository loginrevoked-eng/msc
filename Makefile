CC      ?= cc
CFLAGS  ?= -std=gnu11 -Wall -Wextra -O2
CPPFLAGS += -Ipool
LDLIBS  := -luv -lpcre2-8

BIN     := maui
BUILD   := build
SRCS    := $(wildcard *.c) $(wildcard pool/*.c)
OBJS    := $(addprefix $(BUILD)/,$(SRCS:.c=.o))
DEPS    := $(OBJS:.o=.d)

.PHONY: all clean

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

clean:
	rm -rf $(BUILD) $(BIN)

-include $(DEPS)