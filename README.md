# Stateful Parser Fuzzing Demo

A C configuration parser with intentional state-dependent security bugs, demonstrating why stateful fuzzing is necessary.

## State Machine

```
INIT → HEADER → SECTION → VALUES → DATA → DONE
```

## The 3 Bugs

### Bug 1: Buffer Overflow (STATE_VALUES)
- **Requires**: INIT→HEADER→SECTION→VALUES + key named `overflow_target`
- **Location**: parser.c:249-261
- **Trigger**: `test_inputs/trigger_overflow.txt`

### Bug 2: Null Pointer Dereference
- **Requires**: Invalid state jump (HEADER→DATA, skipping SECTION)
- **Location**: parser.c:337-348
- **Trigger**: `test_inputs/trigger_null.txt`

### Bug 3: Use-After-Free
- **Requires**: Complete parse→DONE→re-enter SECTION
- **Location**: parser.c:357-367
- **Trigger**: `test_inputs/trigger_uaf.txt`

## Quick Start

### Build and Test
```bash
make clean
make parser

# Test crashes
./parser < test_inputs/trigger_overflow.txt  # Bug 1
./parser < test_inputs/trigger_null.txt      # Bug 2
./parser < test_inputs/trigger_uaf.txt       # Bug 3
```

### Prove State Dependencies
```bash
# These DON'T crash (same payloads, wrong states)
./parser < test_inputs/bug1_no_state.txt         # Bug 1 without proper states
./parser < test_inputs/valid_simple.txt          # Bug 2 with valid states
./parser < test_inputs/bug4_no_done_state.txt    # Bug 3 without DONE state
```

## AFL++ Fuzzing

### Build and Run
```bash
make clean
make parser_fuzzed

AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
  afl-fuzz -i test_inputs -o afl_output -m none -- ./harness
```

### Fuzzing Results

After 4 hours 46 minutes:
- **Total executions**: 101,000+
- **Total crashes**: 615 (23 unique)
- **All 3 bugs found**

**Discovery times:**
- Bug 2 (Null Pointer): 6 seconds
- Bug 3 (Use-After-Free): 5 minutes
- Bug 1 (Buffer Overflow): 83,720 executions (~19 minutes)

**Key insight**: Bug 1 required 83,720 executions to discover - nearly 84,000 different inputs before AFL++ found the right combination of state sequence (INIT→HEADER→SECTION→VALUES) plus the specific key name. With only 6 states, this demonstrates exponential growth in the search space. Real protocols like USB have 100+ states, making the problem exponentially harder.

## Why This Matters

Traditional coverage-guided fuzzers struggle with state-dependent bugs because:
- Code coverage ≠ state coverage
- Bugs hide behind valid multi-step protocol sequences
- Exponential growth in state combinations

This validates the need for state-aware fuzzing approaches like FuzzUSB, HFL, and other hybrid fuzzing techniques.

## Project Structure

```
parser.c              - Main parser with 3 bugs
harness.c             - AFL++ fuzzing harness
Makefile              - Build targets
test_inputs/          - Test cases (crashes + non-crashes)
```