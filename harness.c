/*
 * AFL++ Fuzzing Harness for Stateful Config Parser
 *
 * This harness reads input from stdin (as AFL++ requires) and feeds it
 * line-by-line to the parser. AFL++ will mutate the input to explore
 * different code paths and discover the state-dependent bugs.
 *
 * Build with: make parser_fuzzed
 * Run with AFL++: afl-fuzz -i test_inputs -o findings ./harness
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Parser interface */
typedef struct Parser Parser;
Parser* parser_create(void);
void parser_destroy(Parser *p);
int parser_feed_line(Parser *p, const char *line);
void parser_print_state(Parser *p);

#define MAX_INPUT_SIZE (64 * 1024)  /* 64KB max input */
#define MAX_LINE_LENGTH 256

int main(int argc, char **argv) {
    /* Read input from stdin (AFL++ requirement) */
    char *input_buffer = (char*)malloc(MAX_INPUT_SIZE);
    if (!input_buffer) {
        fprintf(stderr, "Failed to allocate input buffer\n");
        return 1;
    }

    size_t bytes_read = fread(input_buffer, 1, MAX_INPUT_SIZE - 1, stdin);
    input_buffer[bytes_read] = '\0';

    /* Create parser instance */
    Parser *parser = parser_create();
    if (!parser) {
        fprintf(stderr, "Failed to create parser\n");
        free(input_buffer);
        return 1;
    }

    /* Feed input line by line to the parser */
    char *line = strtok(input_buffer, "\n");
    while (line != NULL) {
        /* Feed line to parser - this is where bugs will be triggered */
        int result = parser_feed_line(parser, line);

        if (result < 0) {
            /* Parser error - not necessarily a crash */
            fprintf(stderr, "Parser error on line: %s\n", line);
        }

        line = strtok(NULL, "\n");
    }

    /* Print final parser state (optional, for debugging) */
    #ifdef DEBUG
    parser_print_state(parser);
    #endif

    /* Cleanup */
    parser_destroy(parser);
    free(input_buffer);

    return 0;
}
