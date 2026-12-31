#include "shard.h"
#include "deser.h"
#include "log.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

static bool push_range(maui_ip_range_list_t *list, uint32_t start, uint32_t end)
{
    if (list->count >= list->cap)
    {
        size_t new_cap = (list->cap == 0) ? 16 : (list->cap * 2);
        maui_ip_range_t *tmp = (maui_ip_range_t *)realloc(list->items, new_cap * sizeof(maui_ip_range_t));
        if (!tmp)
        {
            return false;
        }
        list->items = tmp;
        list->cap   = new_cap;
    }

    list->items[list->count].start      = start;
    list->items[list->count].end        = end;
    list->items[list->count].prefix_idx = 0;
    list->count++;
    return true;
}

void maui_pool_shards_clear(maui_shard_list_t *list)
{
    if (!list)
    {
        return;
    }

    if (list->items)
    {
        for (size_t i = 0; i < list->count; i++)
        {
            free(list->items[i].data);
        }
        free(list->items);
    }

    list->items = NULL;
    list->count = 0;
}

uint32_t maui_pool_into_shards(maui_pool_t *pool, uint32_t count, maui_shard_list_t *out)
{
    if (!pool || count == 0 || !out)
    {
        LOG_ERROR("maui_pool_into_shards: invalid arguments");
        return 0;
    }

    memset(out, 0, sizeof(maui_shard_list_t));

    if (!pool->compiled && !maui_pool_compile(pool))
    {
        LOG_ERROR("maui_pool_into_shards: pool failed to compile");
        return 0;
    }

    if (pool->total_ips == 0 || pool->ranges.count == 0 || pool->ports.count == 0)
    {
        LOG_ERROR("maui_pool_into_shards: empty pool");
        return 0;
    }

    maui_shard_t *shards = (maui_shard_t *)calloc(count, sizeof(maui_shard_t));
    if (!shards)
    {
        LOG_ERROR("maui_pool_into_shards: out of memory allocating %u shard descriptors", count);
        return 0;
    }

    out->items = shards;
    out->count = 0;

    uint64_t base_quota = pool->total_ips / count;
    uint64_t remainder  = pool->total_ips % count;

    size_t range_idx   = 0;
    uint64_t cur_ip    = pool->ranges.items[0].start;
    uint64_t range_end = pool->ranges.items[0].end;

    for (uint32_t n = 0; n < count; n++)
    {
        uint64_t quota = base_quota + (n < remainder ? 1ULL : 0ULL);

        maui_ip_range_list_t node_ranges = {0};
        uint64_t assigned                = 0;

        while (assigned < quota && range_idx < pool->ranges.count)
        {
            uint64_t avail = (range_end - cur_ip) + 1ULL;
            uint64_t need  = quota - assigned;

            if (avail <= need)
            {
                if (!push_range(&node_ranges, (uint32_t)cur_ip, (uint32_t)range_end))
                {
                    free(node_ranges.items);
                    maui_pool_shards_clear(out);
                    return 0;
                }

                assigned += avail;
                range_idx++;

                if (range_idx < pool->ranges.count)
                {
                    cur_ip    = pool->ranges.items[range_idx].start;
                    range_end = pool->ranges.items[range_idx].end;
                }
            }
            else
            {
                uint64_t split_end = cur_ip + need - 1ULL;
                if (!push_range(&node_ranges, (uint32_t)cur_ip, (uint32_t)split_end))
                {
                    free(node_ranges.items);
                    maui_pool_shards_clear(out);
                    return 0;
                }

                assigned += need;
                cur_ip    = split_end + 1ULL;
            }
        }

        if (node_ranges.count == 0)
        {
            free(node_ranges.items);
            LOG_WARN("maui_pool_into_shards: shard %u received 0 IPs (more shards than IPs)", n);
            continue;
        }

        maui_pool_t shard_pool = {
            .raw_start     = node_ranges.items[0].start,
            .raw_end       = node_ranges.items[node_ranges.count - 1].end,
            .ranges        = node_ranges,
            .ports         = pool->ports,
            .total_ips     = assigned,
            .total_targets = assigned * (uint64_t)pool->ports.count,
            .seed          = pool->seed + (uint64_t)n,
            .cursor        = 0,
            .compiled      = true
        };

        uint32_t dump_len = maui_pool_dump_size(&shard_pool);
        uint8_t *buf      = (uint8_t *)malloc(dump_len);
        if (!buf)
        {
            free(node_ranges.items);
            maui_pool_shards_clear(out);
            LOG_ERROR("maui_pool_into_shards: out of memory allocating %u bytes for shard %u", dump_len, n);
            return 0;
        }

        uint32_t written = maui_pool_dump(&shard_pool, buf, dump_len);
        free(node_ranges.items);

        if (written == 0)
        {
            free(buf);
            maui_pool_shards_clear(out);
            return 0;
        }

        size_t idx = out->count++;
        out->items[idx].data = buf;
        out->items[idx].len  = written;

        LOG_DEBUG("Serialized shard %zu/%u in memory (%u bytes, %" PRIu64 " targets)",
                  idx + 1, count, written, shard_pool.total_targets);
    }

    return (uint32_t)out->count;
}
