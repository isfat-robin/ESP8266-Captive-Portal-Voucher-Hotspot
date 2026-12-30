/*
 * ============================================================================
 * FAMHOTSPOT — Logger  (lightweight ring-buffer log, architecture.md §3)
 * ----------------------------------------------------------------------------
 * A fixed-size ring of log lines in RAM. Unlike the Serial log (which is
 * lost on reset and unreadable after the fact), this keeps the last N lines
 * so the admin dashboard can show recent device activity without a serial
 * terminal. Deliberately tiny:
 *
 *   • Fixed ring of LOG_RING_LINES lines × LOG_LINE_LEN bytes (static BSS).
 *   • log() copies a formatted line in; oldest lines are overwritten.
 *   • No heap, no blocking, no ISR concerns (called from loop()/handlers).
 *
 * RAM cost: LOG_RING_LINES × LOG_LINE_LEN. With 16 × 96 = 1.5 KB — within
 * the documented budget (the Phase-12 "deliberate cut" is now lifted with a
 * minimal implementation, as the architecture spec calls for a Logger).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

class Logger
{
public:
    // Append one formatted line (printf-style) to the ring.
    void log(const char *fmt, ...);

    // Read line `index` (0 = oldest retained, count()-1 = newest) into `out`.
    // Returns false when index is out of range.
    bool lineAt(uint32_t index, char *out, size_t out_sz) const;

    // Number of lines currently retained.
    uint32_t count() const { return m_count; }

    // Total lines written since boot (saturating counter, for display).
    uint32_t totalWritten() const { return m_total; }

    // Clear the ring (admin "clear log" action).
    void clear();

    static Logger &instance();

private:
    // Ring shrunk to 8×80 (640 B): the heap is tight, and 8 recent lines is
    // enough for the diagnostic view.
    static const uint32_t LOG_RING_LINES = 8;
    static const uint16_t LOG_LINE_LEN = 80;

    char m_ring[LOG_RING_LINES][LOG_LINE_LEN];
    uint32_t m_count;   // lines retained (<= LOG_RING_LINES)
    uint32_t m_head;    // next write slot (ring index)
    uint32_t m_total;   // total lines written since boot
};