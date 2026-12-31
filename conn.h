#ifndef MAUI_CONN_H
#define MAUI_CONN_H

#include <stddef.h>
#include <stdint.h>
#include <uv.h>

typedef struct maui_conn maui_conn_t;

typedef struct
{
    void (*on_connect)(maui_conn_t *c);
    // return bytes consumed (<= len)
    size_t (*on_recv)(maui_conn_t *c, const uint8_t *data, size_t len);
    // last call ever, err = 0 if you closed it
    void (*on_close)(maui_conn_t *c, int err);
} maui_conn_cbs_t;

struct maui_conn
{
    uv_tcp_t tcp;
    uv_connect_t connect_req;
    uv_write_t write_req;
    struct sockaddr_in peer;
    uint8_t rx[4096];
    size_t rx_len;
    uint8_t tx[4096];
    size_t tx_len;
    size_t tx_inflight;
    int connected;
    int err;
    const maui_conn_cbs_t *cbs; // must outlive the conn
    void *ud;                   // yours, we don't touch it
    void *owner;                // set by mgr
    void (*on_free)(maui_conn_t *c);
};

maui_conn_t *maui_conn_new(uv_loop_t *loop, const maui_conn_cbs_t *cbs,
                           void *ud);
int maui_conn_connect(maui_conn_t *c, const struct sockaddr_in *peer);
int maui_conn_send(maui_conn_t *c, const void *data, size_t len);
void maui_conn_close(maui_conn_t *c, int err);

#endif

