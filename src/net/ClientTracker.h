/*
 * ============================================================================
 * FAMHOTSPOT — ClientTracker  (Phase 11: connected clients + MAC mapping)
 * ----------------------------------------------------------------------------
 * Maintains a small RAM table of currently-associated SoftAP clients:
 *   • Populated from the SDK's wifi_softap_get_station_info() linked list
 *     (bssid + assigned IP per station) and refreshed by the connect /
 *     disconnect Wi-Fi events (MAC known at connect time; IP learned from
 *     the SDK poll).
 *   • Provides MAC <-> IP lookups so the DNS blocklist (AdminAuth) can
 *     refuse queries from blocked devices even though DNS only sees IPs.
 *
 * Fixed table (CLIENT_MAX_STATIONS = 16 entries × 12 B ≈ 192 B), no dynamic
 * allocation. The SDK list is walked at most once per loop() pass with a
 * 2 s throttle (wifi_softap_free_station_info() must always pair with the
 * walk, or the SDK leaks memory).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

#ifndef CLIENT_MAX_STATIONS
// 8 slots: the SoftAP caps clients at 4, so 8 covers concurrent clients plus a
// quick reconnect (stale entry) and saves 8 x 80 B of BSS vs 16 — WPA2 mode
// needs every byte of free heap.
#define CLIENT_MAX_STATIONS 8
#endif

// Best-effort friendly device name reported by the portal page (from the
// browser's User-Agent). ESP8266 lwIP does not expose DHCP hostnames.
#define CLIENT_NAME_MAX 16

struct ClientRecord {
    uint8_t  mac[6];      // station MAC
    uint32_t ip;          // assigned IPv4, (uint32_t)IPAddress representation
    uint32_t last_seen_ms;
    uint32_t connected_ms; // millis() when this association was first seen
    bool     valid;       // slot occupied
    char     name[CLIENT_NAME_MAX + 1]; // friendly device name ("" = unknown)
};

// Bounded client history entry (architecture.md §4 — /config/clients.json).
// One row per connect event; the table is a fixed ring that overwrites the
// oldest entry. History is for the admin "recent clients" view only — it is
// NOT used for enforcement.
struct ClientHistoryEntry {
    uint8_t  mac[6];
    uint32_t first_seen_epoch;   // Unix epoch (0 = unknown / pre-NTP)
    uint32_t last_seen_epoch;    // Unix epoch of the most recent connect
    uint16_t connect_count;      // how many times this MAC has connected
};

class ClientTracker
{
public:
    ClientTracker();

    // Called from the AP connect/disconnect events (MAC known there).
    void onStationConnected(const uint8_t mac[6]);
    void onStationDisconnected(const uint8_t mac[6]);

    // Non-blocking: throttled SDK poll that refreshes IPs. Call from loop().
    // force=true bypasses the 2 s throttle (used right before a voucher
    // redeem when a just-joined station has not been polled yet).
    void refresh(bool force = false);

    // Lookups.
    bool ipForMac(const uint8_t mac[6], uint32_t &ip_out) const;
    bool macForIp(uint32_t ip, uint8_t mac_out[6]) const;
    // True when the station is currently associated (valid record), even if
    // its DHCP lease/IP has not been learned yet (record.ip == 0).
    bool isAssociated(const uint8_t mac[6]) const;

    // Store the device-reported friendly name for the station holding `ip`.
    // Input is sanitized (printable ASCII, quotes/backslashes/HTML chars
    // dropped, max CLIENT_NAME_MAX chars). Returns false if no station matches.
    bool setNameForIp(uint32_t ip, const char *name);

    // Store the device-reported name keyed by MAC (the DHCP option 12 hostname
    // sniffer calls this). Creates the station record if the connect event has
    // not landed yet. Same sanitize + priority rules as setNameForIp.
    bool setNameForMac(const uint8_t mac[6], const char *name);

    // Indexed access for the admin API (NULL when out of range).
    const ClientRecord *entryAt(uint32_t index) const;
    uint32_t count() const;

    // --- bounded history (architecture.md §4) --------------------------------
    // Load /config/clients.json on boot; append on every connect. Persistence
    // is DEFERRED to loop() — the connect/disconnect callbacks run in the
    // SDK system context (not a task), where flash writes are unsafe, so the
    // callbacks only set a dirty flag and loop() does the actual save.
    void begin();   // load history from disk (call once after LittleFS mount)
    void loop();    // deferred persistence — call from loop()
    uint32_t historyCount() const { return m_hist_count; }
    const ClientHistoryEntry *historyAt(uint32_t index) const;

    static ClientTracker &instance();

private:
    ClientRecord *findOrCreate(const uint8_t mac[6]);
    void recordHistory(const uint8_t mac[6]);
    bool saveHistory() const;
    void maybeSaveHistory();   // loop(): save only when dirty (throttled)

    ClientRecord m_table[CLIENT_MAX_STATIONS];
    uint32_t m_last_poll_ms;

    // A portal poll can arrive in the short window after DHCP assigns an IP but
    // before refresh() has copied it into m_table (the station record exists
    // with ip == 0). Remember the reported name here and attach it as soon as
    // refresh() learns the IP, instead of dropping it and leaving "Unknown
    // device" for devices that only make one early request.
    struct PendingName {
        uint32_t ip;
        uint32_t at_ms;
        char     name[CLIENT_NAME_MAX + 1];
    };
    static const uint8_t NAME_PENDING_MAX = 2;
    PendingName m_pending[NAME_PENDING_MAX];
    void applyPendingName(uint32_t ip, ClientRecord &r);
    void clearPendingName(uint32_t ip);

    // Bounded history ring (fixed RAM, no dynamic allocation).
    static const uint8_t CLIENT_HISTORY_MAX = 8;
    ClientHistoryEntry m_history[CLIENT_HISTORY_MAX];
    uint8_t m_hist_count;    // entries stored (<= CLIENT_HISTORY_MAX)
    uint8_t m_hist_head;     // next write slot (ring)
    bool m_fs_ok;            // LittleFS available for history persistence?
    bool m_hist_dirty;       // RAM updated — save pending (set in callbacks)
};