#include "conn.h"

#include <stdlib.h>
#include <string.h>

static void flush(maui_conn_t *c);

static void on_handle_close(uv_handle_t *h)
{
    maui_conn_t *c = h->data;
    if (c->cbs->on_close)
    {
        c->cbs->on_close(c, c->err);
    }
    if (c->on_free)
    {
        c->on_free(c);
    }
    free(c);
}

void maui_conn_close(maui_conn_t *c, int err)
{
    if (!uv_is_closing((uv_handle_t *)&c->tcp))
    {
        c->err = err;
        uv_close((uv_handle_t *)&c->tcp, on_handle_close);
    }
}

maui_conn_t *maui_conn_new(uv_loop_t *loop, const maui_conn_cbs_t *cbs,
                           void *ud)
{
    maui_conn_t *c = calloc(1, sizeof *c);
    if (c == NULL)
    {
        return NULL;
    }
    if (uv_tcp_init(loop, &c->tcp) != 0)
    {
        free(c);
        return NULL;
    }
    c->tcp.data = c;
    c->cbs = cbs;
    c->ud = ud;
    return c;
}

static void on_alloc(uv_handle_t *h, size_t suggested, uv_buf_t *buf)
{
    maui_conn_t *c = h->data;
    (void)suggested;
    *buf = uv_buf_init((char *)c->rx + c->rx_len,
                       (unsigned int)(sizeof c->rx - c->rx_len));
}

static void on_read(uv_stream_t *s, ssize_t n, const uv_buf_t *buf)
{
    maui_conn_t *c = s->data;
    (void)buf;
    if (n < 0)
    {
        maui_conn_close(c, (int)n);
        return;
    }
    if (n == 0)
    {
        return;
    }
    c->rx_len += (size_t)n;
    size_t used = c->cbs->on_recv
                      ? c->cbs->on_recv(c, c->rx, c->rx_len)
                      : c->rx_len;
    c->rx_len -= used;
    memmove(c->rx, c->rx + used, c->rx_len);
}

static void on_write(uv_write_t *req, int status)
{
    maui_conn_t *c = req->handle->data;
    if (status < 0)
    {
        maui_conn_close(c, status);
        return;
    }
    c->tx_len -= c->tx_inflight;
    memmove(c->tx, c->tx + c->tx_inflight, c->tx_len);
    c->tx_inflight = 0;
    flush(c);
}

static void flush(maui_conn_t *c)
{
    if (!c->connected || c->tx_inflight || !c->tx_len ||
        uv_is_closing((uv_handle_t *)&c->tcp))
    {
        return;
    }
    uv_buf_t buf = uv_buf_init((char *)c->tx, (unsigned int)c->tx_len);
    c->tx_inflight = c->tx_len;
    int rc = uv_write(&c->write_req, (uv_stream_t *)&c->tcp, &buf, 1,
                      on_write);
    if (rc != 0)
    {
        maui_conn_close(c, rc);
    }
}

int maui_conn_send(maui_conn_t *c, const void *data, size_t len)
{
    if (uv_is_closing((uv_handle_t *)&c->tcp))
    {
        return UV_EPIPE;
    }
    if (len > sizeof c->tx - c->tx_len)
    {
        return UV_ENOBUFS;
    }
    memcpy(c->tx + c->tx_len, data, len);
    c->tx_len += len;
    flush(c);
    return 0;
}

static void on_connected(uv_connect_t *req, int status)
{
    maui_conn_t *c = req->handle->data;
    if (status == 0)
    {
        status = uv_read_start(req->handle, on_alloc, on_read);
    }
    if (status != 0)
    {
        maui_conn_close(c, status);
        return;
    }
    c->connected = 1;
    if (c->cbs->on_connect)
    {
        c->cbs->on_connect(c);
    }
    flush(c);
}

int maui_conn_connect(maui_conn_t *c, const struct sockaddr_in *peer)
{
    c->peer = *peer;
    return uv_tcp_connect(&c->connect_req, &c->tcp,
                          (const struct sockaddr *)&c->peer, on_connected);
}

