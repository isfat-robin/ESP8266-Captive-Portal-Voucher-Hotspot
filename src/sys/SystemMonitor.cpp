/*
 * ============================================================================
 * FAMHOTSPOT — Wi-Fi Hotspot Gateway
 * ----------------------------------------------------------------------------
 * SystemMonitor.cpp — lightweight non-blocking scheduler (Phase 4)
 * ----------------------------------------------------------------------------
 * See SystemMonitor.h. Pure millis()-delta scheduling; no heap, no timers.
 * ============================================================================
 */

#include "pch.h"

#include "sys/SystemMonitor.h"
#include "business/VoucherEngine.h"

SystemMonitor::SystemMonitor()
    : m_uptime_s(0)
    , m_last_tick_ms(0)
    , m_last_compact_ms(0)
    , m_last_heap_ms(0)
    , m_last_trial_ms(0)
    , m_min_heap(0xFFFFFFFFu)
    , m_started(false)
{
}

SystemMonitor::~SystemMonitor()
{
}

SystemMonitor &SystemMonitor::instance()
{
    static SystemMonitor s_instance;
    return s_instance;
}

void SystemMonitor::begin()
{
    const uint32_t now = millis();
    m_last_tick_ms = now;
    m_last_compact_ms = now;
    m_last_heap_ms = now;
    m_last_trial_ms = now;
    m_uptime_s = 0;
    m_min_heap = ESP.getFreeHeap();
    m_started = true;
    Serial.println(F("[MONITOR] System monitor started (interval=1s, "
                     "compact=hourly, heap-report=5min)"));
}

void SystemMonitor::loop()
{
    if (!m_started) {
        return;
    }

    const uint32_t now = millis();

    // Track the real low-water mark of free heap (the /admin/api/status
    // "min_free_heap" field used to report the cont stack by mistake).
    sampleHeap();

    // 1 s tick — accumulate uptime.
    if (now - m_last_tick_ms >= TICK_INTERVAL_MS) {
        m_last_tick_ms += TICK_INTERVAL_MS;
        ++m_uptime_s;
    }

    // Auto-suspend expired free payment-trial (PAYM-) vouchers (3 s cadence;
    // the loop is a cheap scan of at most 300 entries, most skipped).
    if ((uint32_t)(now - m_last_trial_ms) >= TRIAL_EXPIRE_INTERVAL_MS) {
        m_last_trial_ms = now;
        VoucherEngine::instance().expireFreeTrials();
    }

    // Hourly voucher compaction.
    if (now - m_last_compact_ms >= COMPACT_INTERVAL_MS) {
        m_last_compact_ms = now;
        const uint32_t removed = VoucherEngine::instance().compact();
        Serial.printf("[MONITOR] Compact complete: removed %lu expired/used "
                      "voucher(s)\n", (unsigned long)removed);
    }

    // Throttled heap report (every 5 minutes) — includes low-water mark.
    if (now - m_last_heap_ms >= HEAP_REPORT_INTERVAL_MS) {
        m_last_heap_ms = now;
        Serial.printf("[MONITOR] Heap free: %u bytes (min %u) · uptime: ",
                      (unsigned)ESP.getFreeHeap(),
                      (unsigned)m_min_heap);
        char up[24];
        formatUptime(m_uptime_s, up, sizeof(up));
        Serial.println(up);
    }
}

void SystemMonitor::formatUptime(uint32_t seconds, char *out, size_t out_sz)
{
    const uint32_t days = seconds / 86400UL;
    const uint32_t hh = (seconds % 86400UL) / 3600UL;
    const uint32_t mm = (seconds % 3600UL) / 60UL;
    const uint32_t ss = seconds % 60UL;
    snprintf(out, out_sz, "%ud %02u:%02u:%02u",
             (unsigned)days, (unsigned)hh, (unsigned)mm, (unsigned)ss);
}