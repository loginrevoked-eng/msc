#include "producer.h"

#include <uv.h>

void producer_run(void *arg)
{
    producer_cfg_t *cfg = arg;
    maui_connmgr_t *m = cfg->mgr;
    maui_pool_t *pool = cfg->pool;
    int backoff = cfg->backoff_ms > 0 ? cfg->backoff_ms : 5;

    uint8_t ip[4];
    uint16_t port;

    while (maui_pool_next_asu8arr(pool, ip, &port))
    {
        peer_t peer = {
            .ip = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
                  ((uint32_t)ip[2] << 8) | (uint32_t)ip[3],
            .port = port,
        };

        int rc;
        while ((rc = connmgr_on_new_entry(m, peer)) == UV_ENOMEM)
        {
            uv_sleep((unsigned int)backoff); // queue alloc under pressure, retry
        }
        if (rc == UV_ECANCELED)
        {
            return; // manager is stopping, no point finishing the scan
        }
    }
    connmgr_stop(m);
}
