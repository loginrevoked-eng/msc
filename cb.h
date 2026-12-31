#ifndef MAUI_CB_H
#define MAUI_CB_H

#include <stdbool.h>

#include "conn.h"

typedef struct
{
    const char *path; // HTTP path to GET, e.g. "/"
    const char *pat;  // PCRE2 pattern to match against the response, NULL = none
} cb_opts_t;

// call once, before any connmgr_connect. Not thread-safe to call twice.
bool cb_init(const cb_opts_t *opts);
void cb_shutdown(void); // frees the compiled pattern

extern const maui_conn_cbs_t cbs;

// fires once, the moment this conn's state matches the pattern
typedef void (*cb_on_match_fn)(maui_conn_t *c, void *match_ud);

// one per connection, pass as ud to connmgr_connect; cb.c frees it on close.
// on_match and match_ud are this conn's own, either may be NULL.
void *cb_ud_new(cb_on_match_fn on_match, void *match_ud);

#endif
