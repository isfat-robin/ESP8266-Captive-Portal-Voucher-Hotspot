/*
 * ============================================================================
 * FAMHOTSPOT — WebPortal.h  (Phase 3+4: captive portal + voucher API)
 * ----------------------------------------------------------------------------
 * Serves the captive portal over HTTP from the ESP8266 itself:
 *   • GET /                       -> /index.html from LittleFS (inline CSS/JS),
 *                                   or a minimal fallback page if the FS is
 *                                   empty / fails to mount.
 *   • POST /auth                  -> real voucher validation via VoucherEngine:
 *                                   lookup, mark-used, package TTL, AuthState
 *                                   authentication for the client IP.
 *   • GET  /status                -> JSON { authenticated, remaining_seconds,
 *                                   session_active } for the client polling
 *                                   loop in index.html.
 *   • GET  /api/packages          -> current package list (JSON) for the
 *                                   portal's dynamic package cards.
 *   • POST /admin/vouchers        -> generate N vouchers for a package
 *                                   (?package_id=1&count=10, 1..50).
 *   • GET  /admin/vouchers        -> list vouchers (?status=all|active|used,
 *                                   &limit=50).
 *   • DELETE /admin/vouchers      -> delete one (?id=5) or many
 *                                   (?id=5,10,15) vouchers permanently.
 *   • PATCH  /admin/vouchers      -> revoke/activate (?id=5&action=revoke).
 *   • GET  /admin/report          -> usage summary statistics (JSON).
 *   • GET  /generate_204,
 *     /hotspot-detect.html,
 *     /canonical.html             -> serve the full portal page instead of
 *                                   returning 204; this triggers the browser's
 *                                   automatic "Sign in to network" captive-banner
 *
 * Implementation notes:
 *   • ESPAsyncWebServer (ESPAsyncTCP based) — fully non-blocking, so DNS,
 *     NAPT and HTTP all share loop() cooperatively.
 *   • HTML/CSS/JS live in LittleFS (data/ partition), NOT PROGMEM: the page
 *     is ~5 KB and streaming it from flash costs no IRAM/RAM.
 *   • LittleFS is mounted in begin(); if the mount or the file is missing we
 *     fall back to a tiny hardcoded page so the portal is never a dead end.
 *   • DELETE and PATCH are registered as explicit method routes (ESPAsyncWebServer
 *     distinguishes them; the /admin/vouchers URI carries three methods).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <ESPAsyncWebServer.h>

class WebPortal
{
public:
    WebPortal();
    ~WebPortal();

    // Mount LittleFS and register all HTTP handlers on port 80.
    // Must be called AFTER the SoftAP has an IP (WiFi.softAPIP() != 0).
    // Does NOT open the listening socket — call startServer() for that.
    bool begin();

    // Open the HTTP listener. Called at the end of setup() once all
    // subsystems (packages, vouchers, sessions, ...) are initialized.
    bool startServer();

    static WebPortal& instance();

private:
    // --- route handlers -----------------------------------------------------
    // Single catch-all dispatcher (registered via server.onNotFound) — replaces
    // ~15 per-route AsyncCallbackWebHandler heap objects for the portal and
    // ~36 for the admin API (several KB of heap saved at boot).
    void dispatch(AsyncWebServerRequest *request);

    void handleRoot(AsyncWebServerRequest *request);
    void handleAuth(AsyncWebServerRequest *request);
    void handleFreeTrial(AsyncWebServerRequest *request); // POST /api/free-trial
    void handleFreeTrialStatus(AsyncWebServerRequest *request); // GET /api/free-trial
    void handleStatus(AsyncWebServerRequest *request);
    void handleProbe(AsyncWebServerRequest *request);   // 204 probes
    void handleLogout(AsyncWebServerRequest *request);  // POST /logout (Phase 6)

    // Phase 4 — package list for the portal cards
    void handlePackages(AsyncWebServerRequest *request);     // GET /api/packages
    void handlePaymentInfo(AsyncWebServerRequest *request);  // GET /api/payment
    void handlePortalInfo(AsyncWebServerRequest *request);   // GET /api/portal

    // Minimal in-FLASH page used when LittleFS is unavailable.
    void sendFallbackPage(AsyncWebServerRequest *request);

    AsyncWebServer m_server;
    bool m_fs_ok = false;       // LittleFS mounted?
    bool m_started = false;     // server.begin() done?

    // --- voucher /auth brute-force limiter (per source IP) ------------------
    // Portal clients are untrusted by design (no login before a voucher), so
    // /auth guesses must be rate-limited per IP. Fixed table, no heap.
    struct AuthAttempt {
        uint32_t ip;             // client IP (0 = free slot)
        uint32_t window_start_ms;
        uint16_t count;
    };
    static const int AUTH_RATE_MAX_IPS = 16;
    static const uint32_t AUTH_RATE_WINDOW_MS = 60000UL;  // 60 s
    static const uint16_t AUTH_RATE_MAX = 8;              // 8 guesses / min
    AuthAttempt m_auth_attempts[AUTH_RATE_MAX_IPS];

    // Returns true if the attempt is ALLOWED, false if rate-limited. Records
    // the attempt either way.
    bool authRateLimit(uint32_t ip);

    // Disallow copy/move (owns the listening socket)
    WebPortal(const WebPortal &) = delete;
    WebPortal &operator=(const WebPortal &) = delete;
};