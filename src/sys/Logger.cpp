/*
 * ============================================================================
 * FAMHOTSPOT — Logger.cpp
 * ----------------------------------------------------------------------------
 * See Logger.h. Fixed ring buffer, no heap, no blocking.
 * ============================================================================
 */

#include "pch.h"

#include "sys/Logger.h"

Logger &Logger::instance()
{
    static Logger s_instance;
    return s_instance;
}

void Logger::log(const char *fmt, ...)
{
    char line[LOG_LINE_LEN];
    va_list args;
    va_start(args, fmt);
    vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);

    // Strip a trailing newline if present (the ring stores bare lines).
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[--len] = '\0';
    }

    memcpy(m_ring[m_head], line, len + 1);
    m_head = (m_head + 1) % LOG_RING_LINES;
    if (m_count < LOG_RING_LINES) {
        m_count++;
    }
    if (m_total < 0xFFFFFFFFUL) {
        m_total++;
    }
}

bool Logger::lineAt(uint32_t index, char *out, size_t out_sz) const
{
    if (index >= m_count) {
        return false;
    }
    // Oldest retained line sits at (head - count) mod ring size.
    uint32_t start = (m_head + LOG_RING_LINES - m_count) % LOG_RING_LINES;
    uint32_t slot = (start + index) % LOG_RING_LINES;
    snprintf(out, out_sz, "%s", m_ring[slot]);
    return true;
}

void Logger::clear()
{
    memset(m_ring, 0, sizeof(m_ring));
    m_count = 0;
    m_head = 0;
    m_total = 0;
}