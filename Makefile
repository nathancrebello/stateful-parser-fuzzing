# Makefile for Stateful Config Parser
# Supports both normal compilation and AFL++ instrumented builds

CC = gcc
AFL_CC = afl-clang-fast
CFLAGS = -Wall -Wextra -g -O0
AFL_CFLAGS = -Wall -Wextra -g -O0

# Targets
TARGET = parser
FUZZ_TARGET = harness

# Source files
PARSER_SRC = parser.c
HARNESS_SRC = harness.c

.PHONY: all clean parser parser_fuzzed test

# Default target - build normal version
all: parser

# Normal build (for testing without fuzzing)
parser: $(PARSER_SRC) $(HARNESS_SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(PARSER_SRC) $(HARNESS_SRC)
	@echo "Built normal version: ./$(TARGET)"
	@echo "Run with: ./$(TARGET) < test_inputs/valid_simple.txt"

# AFL++ instrumented build (for fuzzing)
parser_fuzzed: $(PARSER_SRC) $(HARNESS_SRC)
	@if ! command -v $(AFL_CC) &> /dev/null; then \
		echo "Error: $(AFL_CC) not found. Install AFL++ first."; \
		echo "Falling back to afl-gcc..."; \
		afl-gcc $(AFL_CFLAGS) -o $(FUZZ_TARGET) $(PARSER_SRC) $(HARNESS_SRC); \
	else \
		$(AFL_CC) $(AFL_CFLAGS) -o $(FUZZ_TARGET) $(PARSER_SRC) $(HARNESS_SRC); \
	fi
	@echo "Built AFL++ instrumented version: ./$(FUZZ_TARGET)"
	@echo "Run fuzzer with: afl-fuzz -i test_inputs -o findings ./$(FUZZ_TARGET)"

# Test with sample inputs
test: parser
	@echo "Testing with valid_simple.txt..."
	@./$(TARGET) < test_inputs/valid_simple.txt
	@echo ""
	@echo "Testing with valid_complex.txt..."
	@./$(TARGET) < test_inputs/valid_complex.txt

# Clean build artifacts
clean:
	rm -f $(TARGET) $(FUZZ_TARGET)
	rm -rf findings
	@echo "Cleaned build artifacts"
