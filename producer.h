#ifndef MAUI_PRODUCER_H
#define MAUI_PRODUCER_H

#include "mgr.h"
#include "pool.h"

typedef struct
{
    maui_connmgr_t *mgr;
    maui_pool_t *pool;     // must already be compiled
    int backoff_ms;        // sleep when queue is full-ish, 0 = default
} producer_cfg_t;

// runs on the loop you give it (new thread or caller's own).
// drains pool into mgr via connmgr_on_new_entry, then connmgr_stop(mgr).
void producer_run(void *arg); // arg is producer_cfg_t*, matches uv_thread_cb

#endif
