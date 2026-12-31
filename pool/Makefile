CC       ?= gcc
CFLAGS   ?= -D_DEFAULT_SOURCE -std=c11 -O2 -Wall -Wextra -Wpedantic -I../log
DEPFLAGS  = -MMD -MP

BUILD_DIR = build
SRCS      = pool.c deser.c shard.c
OBJS      = $(SRCS:%.c=$(BUILD_DIR)/%.o)
DEPS      = $(OBJS:.o=.d)

.PHONY: all clean

all: $(OBJS)

$(BUILD_DIR)/%.o: %.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
