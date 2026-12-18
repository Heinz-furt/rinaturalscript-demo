CC = gcc
CFLAGS = -O2 -Wall -Wextra -Isrc -Wshadow -Wconversion -MMD -MP
SRCS = src/main.c src/arm64_enc.c src/elf64.c
OBJS = $(SRCS:.c=.o)
TARGET = rtsc
BIN = rts_bin

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

test: $(TARGET)
	@for f in tests/*.rts; do \
		echo "--- Menguji $$f ---"; \
		./$(TARGET) "$$f" $(BIN) && chmod +x $(BIN) && ./$(BIN) || exit 1; \
	done

clean:
	rm -f $(OBJS) $(TARGET) $(BIN)

.PHONY: all test clean

DEPS := $(wildcard src/*.d)
-include $(DEPS)
