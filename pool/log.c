#include "log.h"

#include <stdarg.h>
#include <string.h>

log_level_t g_log_level = LOG_LVL_INFO;

static const char *lvl_str(log_level_t lvl)
{
    switch (lvl)
    {
    case LOG_LVL_TRACE: return "TRACE";
    case LOG_LVL_DEBUG: return "DEBUG";
    case LOG_LVL_INFO:  return "INFO";
    case LOG_LVL_WARN:  return "WARN";
    case LOG_LVL_ERROR: return "ERROR";
    }
    return "?";
}

void log_write(log_level_t lvl, const char *file, int line,
               const char *fmt, ...)
{
    if (lvl < g_log_level)
    {
        return;
    }

    const char *base = strrchr(file, '/');
    base = base ? base + 1 : file;

    fprintf(stderr, "[%s] %s:%d: ", lvl_str(lvl), base, line);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);

    fputc('\n', stderr);
}
