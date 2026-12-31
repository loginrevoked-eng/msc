#ifndef MAUI_SHARD_H
#define MAUI_SHARD_H

#include "pool.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef struct
{
    uint8_t *data;
    uint32_t len;
}
maui_shard_t;

typedef struct
{
    maui_shard_t *items;
    size_t        count;
}
maui_shard_list_t;

uint32_t maui_pool_into_shards(maui_pool_t *pool, uint32_t count, maui_shard_list_t *out);
void     maui_pool_shards_clear(maui_shard_list_t *list);

#endif
