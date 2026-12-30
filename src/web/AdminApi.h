/*
 * ============================================================================
 * FAMHOTSPOT — AdminApi  (Phases 10+11: admin dashboard backend)
 * ----------------------------------------------------------------------------
 * Serves the admin single-page app (data/admin.html) and its JSON API.
 * All /admin/... API endpoints except login require a valid session cookie
 * (see AdminAuth). Routes:
 *
 *   GET  /admin                  -> admin.html (login page when no cookie)
 *   POST /admin/api/login        -> { password } -> sets session cookie
 *   POST /admin/api/logout       -> revokes the session cookie
 *   GET  /admin/api/status       -> system stats (heap, uptime, DNS, clients)
 *   GET  /admin/api/clients      -> connected clients (MAC/IP/session)
 *   GET  /admin/api/vouchers     -> ?status&limit (list)
 *   POST /admin/api/vouchers     -> generate (?package_id&count)
 *   DELETE /admin/api/vouchers   -> ?id=5[,10,15]
 *   PATCH /admin/api/vouchers    -> ?id=5&action=revoke|activate
 *   GET  /admin/api/packages     -> package list
 *   POST /admin/api/packages     -> replace package table (JSON body)
 *   GET  /admin/api/payment      -> payment settings
 *   POST /admin/api/payment      -> update payment settings (JSON body)
 *   GET  /admin/api/sessions     -> live sessions
 *   POST /admin/api/sessions/terminate -> ?ip=x.x.x.x
 *   GET  /admin/api/blocked      -> MAC blocklist
 *   POST /admin/api/blocked      -> ?mac=..&action=block|unblock
 *   GET  /admin/api/report       -> usage statistics
 *   POST /admin/api/password     -> change admin password
 *   GET  /admin/api/backup       -> download all configs as one JSON
 *   POST /admin/api/restore      -> replace configs from uploaded JSON
 *   GET  /admin/api/network/status -> STA + SoftAP state (SSID/IP/RSSI/open)
 *   GET  /admin/api/wifi-scan    -> nearby networks sorted by signal strength
 *   POST /admin/api/network/test -> temporarily try STA creds (no save)
 *   POST /admin/api/network/save -> persist STA creds (+ optional reconnect)
 *   POST /admin/api/hotspot/change -> persist SoftAP creds + restart AP
 *
 * Auth model: cookie "famadmin=<32-hex token>". The login page is served
 * without a cookie; API calls without a valid cookie get 401.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <ESPAsyncWebServer.h>

class AdminApi
{
public:
    AdminApi();

    // Register all /admin* routes on the shared WebPortal server instance
    // (the server object is owned by WebPortal; AdminApi only registers).
    // Kept for call-site compatibility — routing is handled by dispatch()
    // through the portal's single catch-all handler (heap saving).
    void begin(AsyncWebServer &server);

    // Dispatch a /admin* request. Returns true when the path+method matched
    // a known admin page/API route and a response was sent; false lets the
    // portal fall back to its default handler.
    bool dispatch(AsyncWebServerRequest *request);

    // Request-body collector for the JSON-body endpoints (packages replace +
    // restore). Keeps a transient heap buffer only while the body arrives;
    // the matching handler frees it via an RAII guard.
    void collectBody(AsyncWebServerRequest *request, uint8_t *data, size_t len,
                     size_t index, size_t total);

    // Non-blocking: must be called from loop() — services a deferred reboot
    // scheduled by the restore endpoint (waits for the HTTP response to
    // flush before restarting the chip).
    void poll();

    static AdminApi &instance();

private:
    // --- auth gate -----------------------------------------------------------
    // Extracts the famadmin cookie token. Returns false when missing/invalid.
    bool requireAuth(AsyncWebServerRequest *request);

    // Deferred-reboot deadline (millis()); 0 = none pending.
    uint32_t m_reboot_at;
    // Deferred factory-reset deadline (millis()); when due, poll() wipes every
    // /config file and restarts. 0 = none pending.
    uint32_t m_reset_at;
    // Deferred hotspot on/off/restart apply (so the HTTP reply flushes first).
    uint32_t m_ap_toggle_at;
    bool     m_ap_toggle_on;
    // Deferred STA reconnect after a settings/static-IP change.
    uint32_t m_sta_apply_at;
    // Safety re-enable deadline when the hotspot is disabled without uplink.
    uint32_t m_ap_recovery_at;

    // --- handlers --------------------------------------------------------------
    void handleAdminPage(AsyncWebServerRequest *request);
    void handleLogin(AsyncWebServerRequest *request);
    void handleLogout(AsyncWebServerRequest *request);

    void handleStatus(AsyncWebServerRequest *request);
    void handleClients(AsyncWebServerRequest *request);

    void handleVoucherList(AsyncWebServerRequest *request);
    void handleVoucherCreate(AsyncWebServerRequest *request);
    void handleVoucherDelete(AsyncWebServerRequest *request);
    void handleVoucherPatch(AsyncWebServerRequest *request);

    void handlePackagesGet(AsyncWebServerRequest *request);
    void handlePackagesSet(AsyncWebServerRequest *request);

    void handlePaymentGet(AsyncWebServerRequest *request);
    void handlePaymentSet(AsyncWebServerRequest *request);

    void handleSessionsGet(AsyncWebServerRequest *request);
    void handleSessionTerminate(AsyncWebServerRequest *request);
    void handleClientAuthorize(AsyncWebServerRequest *request);

    void handleBlockedGet(AsyncWebServerRequest *request);
    void handleBlockedSet(AsyncWebServerRequest *request);

    void handleReport(AsyncWebServerRequest *request);
    void handlePassword(AsyncWebServerRequest *request);

    void handleBackup(AsyncWebServerRequest *request);
    void handleRestore(AsyncWebServerRequest *request);

    // --- Captive portal settings / system settings / storage ----------------
    void handlePortalGet(AsyncWebServerRequest *request);  // GET  /admin/api/portal
    void handlePortalSet(AsyncWebServerRequest *request);  // POST /admin/api/portal
    void handleSettingsGet(AsyncWebServerRequest *request); // GET /admin/api/settings
    void handleSettingsSet(AsyncWebServerRequest *request); // POST /admin/api/settings
    void handleStorage(AsyncWebServerRequest *request);     // GET  /admin/api/storage
    void handleStorageAction(AsyncWebServerRequest *request); // POST /admin/api/storage
    void handleSystemReboot(AsyncWebServerRequest *request);  // POST /admin/api/system/reboot
    void handleSystemReset(AsyncWebServerRequest *request);   // POST /admin/api/system/reset

    // --- Network / Hotspot Manager -----------------------------------------
    void handleNetworkStatus(AsyncWebServerRequest *request); // GET  /admin/api/network/status
    void handleNetworkScan(AsyncWebServerRequest *request);   // GET  /admin/api/wifi-scan
    void handleNetworkTest(AsyncWebServerRequest *request);   // POST /admin/api/network/test (arm)
    void handleNetworkTestStatus(AsyncWebServerRequest *r);   // GET  /admin/api/network/test (poll)
    void handleNetworkSave(AsyncWebServerRequest *request);   // POST /admin/api/network/save
    void handleHotspotChange(AsyncWebServerRequest *request); // POST /admin/api/hotspot/change

    // --- Client history (architecture.md §4) --------------------------------
    void handleClientHistory(AsyncWebServerRequest *request); // GET /admin/api/clients/history

    // --- Ring log (architecture.md §3 — Logger) ------------------------------
    void handleLog(AsyncWebServerRequest *request);   // GET /admin/api/log

    // --- WiFi scan state machine (suspend-safe) ------------------------------
    // WiFi.scanNetworks() (sync) calls esp_suspend(), which must NOT run in
    // the async-web-server request context — it hangs/wdt-crashes the box.
    // So the POST handler only sets a flag; poll() (loop/task context) starts
    // the ASYNC scan and, once complete, snapshots the results into a static
    // buffer that the GET handler serves. State:
    //   0 idle | 1 start-requested | 2 async scan running | 3 results ready
    void startScanRequest();          // POST handler: arm the scan, reply 202
    void pollScan();                  // poll(): advance the state machine

    enum ScanState : uint8_t {
        SCAN_IDLE = 0,
        SCAN_REQUESTED,
        SCAN_RUNNING,
        SCAN_READY
    };
    ScanState m_scan_state;
    struct ScanEntry { char bssid[18]; char ssid[33]; int32_t channel; int32_t rssi; uint8_t enc; };
    static const uint8_t SCAN_MAX = 20;
    // Scan snapshots live on the heap only while results are recent (freed
    // after SCAN_TTL_MS or on the next scan) — a permanent 1.28 KB BSS table
    // was one of the biggest avoidable static allocations.
    ScanEntry *m_scan_recs;
    uint8_t m_scan_count;
    uint32_t m_scan_expire_at;
    uint32_t m_scan_started_at;   // millis() when the current attempt began
    uint8_t  m_scan_retries;      // automatic retries for an empty/failed scan
    static const uint8_t  SCAN_MAX_RETRIES = 1;
    static const uint32_t SCAN_TTL_MS = 120000UL;
    static const uint32_t SCAN_TIMEOUT_MS = 12000UL;
    void freeScanRecs();

    // --- Network "Test connection" state machine (non-blocking) -------------
    // Request handlers run in the SYS context; calling delay()/blocking loops
    // there crashes the chip (observed Exception 9 inside delay()). So the
    // POST handler only arms the test and poll() (loop context) drives the
    // WiFi connect/disconnect and restores the saved STA credentials.
    enum NetTestState : uint8_t {
        NETTEST_IDLE = 0,
        NETTEST_REQUESTED,   // disconnect old link, begin test connect
        NETTEST_RUNNING,     // waiting up to NETTEST_TIMEOUT_MS for WL_CONNECTED
        NETTEST_RESTORE,     // short cooldown, then restore saved STA link
        NETTEST_DONE         // result available for GET polling
    };
    NetTestState m_nettest_state;
    bool     m_nettest_begun;       // WiFi.begin() issued for the attempt
    bool     m_nettest_ok;          // result: connected?
    bool     m_nettest_auto_on;     // saved auto-reconnect flag
    uint32_t m_nettest_at;          // millis() of the current phase
    uint32_t m_nettest_waited_ms;   // time spent waiting for WL_CONNECTED
    int      m_nettest_status;      // WiFi.status() when the test ended
    char     m_nettest_ssid[64];    // test SSID (never persisted)
    char     m_nettest_psk[64];     // test PSK (never persisted)
    static const uint32_t NETTEST_TIMEOUT_MS = 8000UL;
    void pollNetTest();             // poll(): advance the state machine

    // Disallow copy/move
    AdminApi(const AdminApi &) = delete;
    AdminApi &operator=(const AdminApi &) = delete;
};