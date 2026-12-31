#ifndef MAUI_ARGS_H

#include <stdbool.h>
#include <stddef.h>
#define MAUI_ARGS_H

typedef struct
{
    const char *cidr;    // default "0.0.0.0/0" if not given
    const char *ports;   // default "80" if not given
    size_t max_conn;     // default 512 if not given
    const char *path;    // default "/" if not given
    const char *pat;     // default NULL (no match) if not given
} maui_args_t;

// returns false and prints usage to stderr on bad input
bool maui_args_parse(maui_args_t *a, int argc, char **argv);

#endif
