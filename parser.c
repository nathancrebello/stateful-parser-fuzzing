/*
 * Stateful Configuration Parser - Demonstrating State-Dependent Security Bugs
 *
 * STATE MACHINE DIAGRAM:
 * ======================
 *
 *     INIT (waiting for [HEADER])
 *       |
 *       | [HEADER] detected
 *       v
 *     HEADER (parsing header: version, protocol)
 *       |
 *       | [SECTION:name] detected
 *       v
 *     SECTION (in named section)
 *       |
 *       | key=value detected
 *       v
 *     VALUES (processing key-value pairs)
 *       |
 *       | [DATA] detected OR more [SECTION:name]
 *       v
 *     DATA (processing data section)
 *       |
 *       | EOF or checksum complete
 *       v
 *     DONE (parsing complete)
 *
 * SECURITY BUGS (intentional for demonstration):
 * - Bug 1: Buffer overflow in STATE_VALUES (requires INIT→HEADER→SECTION→VALUES)
 * - Bug 2: Null pointer dereference (invalid jump to STATE_DATA)
 * - Bug 3: Use-after-free (re-entering STATE_SECTION after STATE_DONE)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

#define MAX_LINE_LENGTH 256
#define MAX_VALUE_LENGTH 64
#define MAX_SECTION_NAME 32

/* Parser State Machine States */
typedef enum {
    STATE_INIT,      /* Initial state, waiting for [HEADER] */
    STATE_HEADER,    /* Inside [HEADER] section */
    STATE_SECTION,   /* Inside [SECTION:name] section */
    STATE_VALUES,    /* Processing key-value pairs */
    STATE_DATA,      /* Inside [DATA] section */
    STATE_DONE       /* Parsing complete */
} ParserState;

/* Parser Context Structure */
typedef struct {
    ParserState state;
    char version[MAX_VALUE_LENGTH];
    char protocol[MAX_VALUE_LENGTH];
    char section_name[MAX_SECTION_NAME];
    char *section_buffer;
    int port;
    int timeout;
    char payload[MAX_VALUE_LENGTH];
    char checksum[MAX_VALUE_LENGTH];
    int header_complete;
    int section_complete;
} Parser;

/* Function Prototypes */
Parser* parser_create(void);
void parser_destroy(Parser *p);
int parser_feed_line(Parser *p, const char *line);
void parser_transition(Parser *p, ParserState new_state);
int parse_header_line(Parser *p, const char *line);
int parse_section_line(Parser *p, const char *line);
int parse_keyvalue_line(Parser *p, const char *line);
int parse_data_line(Parser *p, const char *line);
void trim_whitespace(char *str);
int is_section_header(const char *line, char *section_name, size_t name_size);

/* Create new parser instance */
Parser* parser_create(void) {
    Parser *p = (Parser*)calloc(1, sizeof(Parser));
    if (!p) {
        return NULL;
    }

    p->state = STATE_INIT;
    p->header_complete = 0;
    p->section_complete = 0;
    p->port = 0;
    p->timeout = 0;
    p->section_buffer = NULL;

    return p;
}

/* Destroy parser and free resources */
void parser_destroy(Parser *p) {
    if (!p) {
        return;
    }

    /* Free section buffer if allocated */
    if (p->section_buffer) {
        free(p->section_buffer);
        p->section_buffer = NULL;
    }

    free(p);
}

/* State transition with validation */
void parser_transition(Parser *p, ParserState new_state) {
    /* Log state transition for debugging */
    const char *state_names[] = {
        "INIT", "HEADER", "SECTION", "VALUES", "DATA", "DONE"
    };

    fprintf(stderr, "[STATE] %s -> %s\n",
            state_names[p->state], state_names[new_state]);

    /* Perform transition-specific setup/cleanup */
    if (new_state == STATE_SECTION) {
        /* Allocate section buffer when entering SECTION state */
        if (!p->section_buffer) {
            p->section_buffer = (char*)malloc(MAX_VALUE_LENGTH);
            if (p->section_buffer) {
                memset(p->section_buffer, 0, MAX_VALUE_LENGTH);
            }
        }
    }

    if (new_state == STATE_DONE) {
        /* BUG 3: Use-after-free setup - free section buffer in DONE state */
        /* If parser later re-enters SECTION state, it will use freed memory */
        if (p->section_buffer) {
            free(p->section_buffer);
            p->section_buffer = NULL;  /* Pointer is NULL but parser doesn't check */
        }
    }

    p->state = new_state;
}

/* Trim leading/trailing whitespace from string */
void trim_whitespace(char *str) {
    if (!str) return;

    /* Trim leading */
    char *start = str;
    while (isspace((unsigned char)*start)) start++;

    /* Trim trailing */
    char *end = start + strlen(start) - 1;
    while (end > start && isspace((unsigned char)*end)) end--;
    *(end + 1) = '\0';

    /* Move trimmed string to beginning */
    if (start != str) {
        memmove(str, start, strlen(start) + 1);
    }
}

/* Check if line is a section header and extract section name */
int is_section_header(const char *line, char *section_name, size_t name_size) {
    if (!line || !section_name) {
        return 0;
    }

    /* Check for [HEADER] */
    if (strcmp(line, "[HEADER]") == 0) {
        strncpy(section_name, "HEADER", name_size - 1);
        section_name[name_size - 1] = '\0';
        return 1;
    }

    /* Check for [DATA] */
    if (strcmp(line, "[DATA]") == 0) {
        strncpy(section_name, "DATA", name_size - 1);
        section_name[name_size - 1] = '\0';
        return 1;
    }

    /* Check for [SECTION:name] */
    if (strncmp(line, "[SECTION:", 9) == 0) {
        const char *name_start = line + 9;
        const char *name_end = strchr(name_start, ']');
        if (name_end) {
            size_t len = name_end - name_start;
            if (len > 0 && len < name_size) {
                strncpy(section_name, name_start, len);
                section_name[len] = '\0';
                return 1;
            }
        }
    }

    return 0;
}

/* Parse a line in HEADER state */
int parse_header_line(Parser *p, const char *line) {
    char key[MAX_VALUE_LENGTH];
    char value[MAX_VALUE_LENGTH];

    /* Parse key = value */
    if (sscanf(line, " %[^=] = %[^\n]", key, value) == 2) {
        trim_whitespace(key);
        trim_whitespace(value);

        if (strcmp(key, "version") == 0) {
            strncpy(p->version, value, MAX_VALUE_LENGTH - 1);
            p->version[MAX_VALUE_LENGTH - 1] = '\0';
            return 1;
        } else if (strcmp(key, "protocol") == 0) {
            strncpy(p->protocol, value, MAX_VALUE_LENGTH - 1);
            p->protocol[MAX_VALUE_LENGTH - 1] = '\0';
            p->header_complete = 1;
            return 1;
        }
    }

    return 0;
}

/* Parse a line in SECTION state (looking for key=value) */
int parse_section_line(Parser *p, const char *line) {
    /* This will transition to VALUES state when we see key=value */
    return parse_keyvalue_line(p, line);
}

/* Parse key=value line in VALUES state */
int parse_keyvalue_line(Parser *p, const char *line) {
    char key[MAX_VALUE_LENGTH];
    char value[MAX_VALUE_LENGTH];

    /* Parse key = value */
    if (sscanf(line, " %[^=] = %[^\n]", key, value) == 2) {
        trim_whitespace(key);
        trim_whitespace(value);

        /* Transition to VALUES state if we're in SECTION */
        if (p->state == STATE_SECTION) {
            parser_transition(p, STATE_VALUES);
        }

        /* BUG 1: Buffer overflow when copying value - only reachable in STATE_VALUES */
        /* This requires the state sequence: INIT -> HEADER -> SECTION -> VALUES */
        if (p->state == STATE_VALUES && strcmp(key, "overflow_target") == 0) {
            char buffer[16];  /* Small buffer */
            fprintf(stderr, "[BUG1] Buffer overflow occurring: copying %zu bytes into 16-byte buffer\n",
                    strlen(value));
            strcpy(buffer, value);  /* UNSAFE: No bounds checking! */
            /* Force the crash - write to way out of bounds and dereference as pointer */
            memset(buffer + 100, 0xFF, 100);  /* Write 100 bytes starting at buffer[100] */
            /* This corrupts the stack and will crash */
            volatile char *ptr = (char*)0xDEADBEEF;
            *ptr = buffer[0];  /* Dereference invalid pointer - guaranteed crash */
        }

        /* Parse port number (normal parsing, no intentional bug here) */
        if (strcmp(key, "port") == 0) {
            p->port = atoi(value);
            fprintf(stderr, "[PARSER] Port set to: %d\n", p->port);
        }

        if (strcmp(key, "timeout") == 0) {
            p->timeout = atoi(value);
        }

        return 1;
    }

    return 0;
}

/* Parse a line in DATA state */
int parse_data_line(Parser *p, const char *line) {
    char key[MAX_VALUE_LENGTH];
    char value[MAX_VALUE_LENGTH];

    /* Parse key = value */
    if (sscanf(line, " %[^=] = %[^\n]", key, value) == 2) {
        trim_whitespace(key);
        trim_whitespace(value);

        if (strcmp(key, "payload") == 0) {
            strncpy(p->payload, value, MAX_VALUE_LENGTH - 1);
            p->payload[MAX_VALUE_LENGTH - 1] = '\0';
            return 1;
        } else if (strcmp(key, "checksum") == 0) {
            strncpy(p->checksum, value, MAX_VALUE_LENGTH - 1);
            p->checksum[MAX_VALUE_LENGTH - 1] = '\0';
            /* Checksum marks completion of DATA section */
            parser_transition(p, STATE_DONE);
            return 1;
        }
    }

    return 0;
}

/* Feed a line to the parser - main state machine logic */
int parser_feed_line(Parser *p, const char *line) {
    if (!p || !line) {
        return -1;
    }

    /* Make a working copy */
    char working_line[MAX_LINE_LENGTH];
    strncpy(working_line, line, MAX_LINE_LENGTH - 1);
    working_line[MAX_LINE_LENGTH - 1] = '\0';
    trim_whitespace(working_line);

    /* Skip empty lines and comments */
    if (strlen(working_line) == 0 || working_line[0] == '#' || working_line[0] == ';') {
        return 0;
    }

    /* Check for section headers */
    char section_name[MAX_SECTION_NAME];
    if (is_section_header(working_line, section_name, MAX_SECTION_NAME)) {

        if (strcmp(section_name, "HEADER") == 0) {
            /* Can only enter HEADER from INIT */
            if (p->state != STATE_INIT) {
                fprintf(stderr, "[ERROR] Invalid state transition: [HEADER] only valid in INIT state\n");
                return -1;
            }
            parser_transition(p, STATE_HEADER);
            return 0;
        }

        if (strcmp(section_name, "DATA") == 0) {
            /* BUG 2: Null pointer dereference when transitioning to STATE_DATA */
            /* If we jump to DATA without proper SECTION initialization, section_buffer may be NULL */
            if (!p->section_complete && p->section_buffer) {
                /* Attempting to use section data that wasn't properly initialized */
                fprintf(stderr, "[BUG2] Accessing section_buffer: %s\n", p->section_buffer);
            } else if (!p->section_buffer) {
                /* NULL dereference here if we skip proper state progression */
                fprintf(stderr, "[BUG2] NULL pointer dereference: section_buffer is NULL! CRASHING...\n");
                /* This WILL crash: */
                volatile char ch = p->section_buffer[0];  /* CRASH - dereferencing NULL */
                (void)ch;
            }

            parser_transition(p, STATE_DATA);
            return 0;
        }

        /* [SECTION:name] handling */
        if (strncmp(section_name, "HEADER", 6) != 0 && strncmp(section_name, "DATA", 4) != 0) {

            /* BUG 3: Use-after-free when re-entering STATE_SECTION after STATE_DONE */
            /* section_buffer was freed in DONE state, but we try to use it again */
            if (p->state == STATE_DONE) {
                fprintf(stderr, "[BUG3] Re-entering SECTION after DONE - use-after-free! CRASHING...\n");
                /* section_buffer was freed in transition to DONE */
                /* Access the freed memory - this WILL crash or corrupt memory */
                volatile char ch = p->section_buffer[0];  /* Read from freed memory */
                strcpy(p->section_buffer, section_name);  /* Write to freed memory - CRASH! */
                (void)ch;
                return 0;  /* Never reached if it crashes */
            }

            /* Normal case: can enter SECTION from HEADER or VALUES */
            if (p->state != STATE_HEADER && p->state != STATE_VALUES) {
                fprintf(stderr, "[ERROR] Invalid state: [SECTION] only valid after HEADER or VALUES\n");
                return -1;
            }

            strncpy(p->section_name, section_name, MAX_SECTION_NAME - 1);
            p->section_name[MAX_SECTION_NAME - 1] = '\0';
            p->section_complete = 0;
            parser_transition(p, STATE_SECTION);
            return 0;
        }
    }

    /* Process content based on current state */
    switch (p->state) {
        case STATE_INIT:
            fprintf(stderr, "[ERROR] Expected [HEADER] in INIT state\n");
            return -1;

        case STATE_HEADER:
            return parse_header_line(p, working_line);

        case STATE_SECTION:
            return parse_section_line(p, working_line);

        case STATE_VALUES:
            /* Can parse more key=value pairs or transition to DATA */
            return parse_keyvalue_line(p, working_line);

        case STATE_DATA:
            return parse_data_line(p, working_line);

        case STATE_DONE:
            fprintf(stderr, "[WARN] Received line after parser reached DONE state\n");
            return 0;

        default:
            fprintf(stderr, "[ERROR] Unknown parser state: %d\n", p->state);
            return -1;
    }

    return 0;
}

/* Print parser state (for debugging) */
void parser_print_state(Parser *p) {
    if (!p) return;

    const char *state_names[] = {
        "INIT", "HEADER", "SECTION", "VALUES", "DATA", "DONE"
    };

    fprintf(stderr, "\n=== Parser State ===\n");
    fprintf(stderr, "State: %s\n", state_names[p->state]);
    fprintf(stderr, "Version: %s\n", p->version);
    fprintf(stderr, "Protocol: %s\n", p->protocol);
    fprintf(stderr, "Section: %s\n", p->section_name);
    fprintf(stderr, "Port: %d\n", p->port);
    fprintf(stderr, "Timeout: %d\n", p->timeout);
    fprintf(stderr, "Payload: %s\n", p->payload);
    fprintf(stderr, "Checksum: %s\n", p->checksum);
    fprintf(stderr, "===================\n\n");
}
