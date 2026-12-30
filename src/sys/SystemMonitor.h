/*
 * ============================================================================
 * FAMHOTSPOT — Wi-Fi Hotspot Gateway
 * ----------------------------------------------------------------------------
 * SystemMonitor — lightweight non-blocking scheduler (Phase 4)
 * ----------------------------------------------------------------------------
 * Responsibilities:
 *   1. Runs from main.cpp loop() every ~1 s using millis() delta tracking
 *      (non-blocking — no timers, no allocations).
 *   2. Every hour: triggers VoucherEngine::compact() to clean up stale
 *      used/inactive entries and logs the removed count.
 *   3. Every 5 minutes: prints free-heap usage (throttled to prevent console
 *      flooding).
 *   4. Tracks uptime in seconds (DDd HH:MM:SS formatting helper).
 *
 * Footprint: a handful of counters + timestamps (~40 B RAM).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

class SystemMonitor
{
public:
    SystemMonitor();
    ~SystemMonitor();

    // Start the scheduler. Must be called after VoucherEngine is ready.
    void begin();

    // Called from loop() — non-blocking, does at most one scheduled action
    // per invocation.
    void loop();

    // Uptime in whole seconds since begin().
    uint32_t uptimeSeconds() const { return m_uptime_s; }

    // Lowest free-heap value seen since boot (sampled from loop() and at
    // request dispatch/response hand-off, where transient allocations peak).
    uint32_t minFreeHeap() const { return m_min_heap; }
    void sampleHeap() {
        const uint32_t h = ESP.getFreeHeap();
        if (h < m_min_heap) m_min_heap = h;
    }

    // Format uptime as "DDd HH:MM:SS" into out (out_sz bytes).
    static void formatUptime(uint32_t seconds, char *out, size_t out_sz);

    static SystemMonitor &instance();

private:
    uint32_t m_uptime_s;        // seconds since begin()
    uint32_t m_last_tick_ms;    // millis() of last loop() call
    uint32_t m_last_compact_ms; // millis() of last compaction
    uint32_t m_last_heap_ms;    // millis() of last heap report
    uint32_t m_last_trial_ms;   // millis() of last PAYM trial expiry check
    uint32_t m_min_heap;        // lowest ESP.getFreeHeap() seen (diagnostics)
    bool     m_started;

    // Cadences
    static constexpr uint32_t TICK_INTERVAL_MS       = 1000UL;         // 1 s
    static constexpr uint32_t COMPACT_INTERVAL_MS    = 3600UL * 1000UL; // 1 h
    static constexpr uint32_t HEAP_REPORT_INTERVAL_MS = 300UL * 1000UL; // 5 min
    static constexpr uint32_t TRIAL_EXPIRE_INTERVAL_MS = 3000UL;        // 3 s

    // Disallow copy/move
    SystemMonitor(const SystemMonitor &) = delete;
    SystemMonitor &operator=(const SystemMonitor &) = delete;
};