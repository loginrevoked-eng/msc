#ifndef MAUI_DESER_H
#define MAUI_DESER_H

#include "pool.h"
#include <stdint.h>
#include <stdbool.h>

uint32_t maui_pool_dump_size(const maui_pool_t *pool);
uint32_t maui_pool_dump(maui_pool_t *pool, uint8_t *out, uint32_t cap);
bool     maui_pool_parse(maui_pool_t *pool, const uint8_t *buf, uint32_t len);

#endif
