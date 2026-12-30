/*
 * ============================================================================
 * FAMHOTSPOT — Main Entry Point
 * ----------------------------------------------------------------------------
 * Phase 1:  NAT proof of concept (STA + SoftAP + NAPT, dashboard)
 * Phase 2a: DNS-based soft enforcement — unauthenticated hotspot clients get
 *           the captive-portal IP for every DNS query; authenticated clients
 *           (AuthState) are forwarded to the upstream resolver.
 * Phase 3:  Captive portal UI (WebPortal + data/index.html on LittleFS).
 * Phase 4:  Voucher engine (real code validation, package TTLs, CRUD API),
 *           configurable packages (/config/packages.json), SystemMonitor.
 * Phase 5:  SessionManager — 16-entry session table, 30 s expiry sweep,
 *           5-min storage sync, reboot-safe re-auth.
 * Phase 8:  PaymentManager — bKash/Nagad/WhatsApp settings on LittleFS.
 * Phase 10: AdminAuth — SHA-256 password hash, login rate limiting, session
 *           cookies; MAC blocklist (enforced in the DNS path).
 * Phase 11: AdminApi — full admin dashboard backend (/admin/... API).
 * ----------------------------------------------------------------------------
 * Build:  pio run          (PlatformIO, env: nodemcuv2)
 * FS:     pio run -t uploadfs   (portal + admin pages on LittleFS)
 * Test:   connect a phone to the hotspot -> captive portal opens automatically;
 *         redeem a voucher -> DNS forwards normally for the package TTL.
 * ============================================================================
 */

#include <Arduino.h>

// --- Component includes ---
#include "config.h"           // build-time constants (SERIAL_BAUD etc.)
#include "core/Config.h"
#include "core/TimeManager.h"
#include "net/NetworkManager.h"
#include "net/DnsDhcpManager.h"
#include "net/ClientTracker.h"
#include "auth/AuthState.h"
#include "auth/AdminAuth.h"
#include "web/WebPortal.h"
#include "web/AdminApi.h"
#include "business/PackageManager.h"
#include "business/VoucherEngine.h"
#include "business/PaymentManager.h"
#include "business/PortalManager.h"
#include "sys/SystemMonitor.h"
#include "sys/SessionManager.h"

// ---------------------------------------------------------------------------
// Heap diagnostics — prints free heap + largest free block after each init
// step so heap regressions are immediately visible in the boot log.
// ---------------------------------------------------------------------------

static void log_heap(const char *step)
{
    Serial.printf("[HEAP] %-18s free=%5u  maxblk=%5u\n", step,
                  (unsigned)ESP.getFreeHeap(),
                  (unsigned)ESP.getMaxFreeBlockSize());
}

// ---------------------------------------------------------------------------
// setup() — runs once on boot / reset
// ---------------------------------------------------------------------------

void setup()
{
    // 1) Serial diagnostics
    Serial.begin(SERIAL_BAUD);
    delay(50);
    Serial.println();
    Serial.println(F("=== FAMHOTSPOT boot — Phase 11: full stack ==="));
    Serial.printf("[MAIN] Boot sequence starting... free heap=%u bytes\n",
                  (unsigned)ESP.getFreeHeap());
    log_heap("boot");

    // 2) Load persistent config (defaults if absent)
    Config cfg;
    if (!cfg.load()) {
        Serial.println(F("[CONFIG] Config loaded (defaults applied — no "
                         "previous config found)"));
        cfg.save();   // overwrite a missing/corrupt file with clean defaults
    } else {
        Serial.println(F("[CONFIG] Config loaded"));
    }
    log_heap("config");

    // Apply the UI/portal language early (also set again by Admin settings).
    setAppLanguage(cfg.settings.language);

    // 3) Network: STA + SoftAP + NAPT. DnsDhcpManager is started right after
    //    so the DNS responder is listening before any client traffic.
    NetworkManager &net = NetworkManager::instance();
    cfg.applyToNetworkManager(net);
    VoucherEngine::setClockDeny(cfg.settings.clock_deny);
    if (!net.begin()) {
        Serial.println(F("[MAIN] FATAL: NetworkManager::begin() failed"));
        for (;;) { delay(1000); } // halt; watchdog will reset
    }
    Serial.printf("[NET] SoftAP '%s' @ %s · NAPT active (%d table, %d ports)\n",
                  cfg.settings.ap_ssid, WiFi.softAPIP().toString().c_str(),
                  NAPT_TABLE_SIZE, NAPT_PORT_RANGE_SIZE);
    log_heap("network");

    // 4) DNS responder on UDP/53 — must run before clients browse.
    //    If the hotspot is disabled at boot the SoftAP has no IP yet; use the
    //    configured AP address so the DNS responder starts correctly once the
    //    hotspot is re-enabled.
    IPAddress ap_ip = WiFi.softAPIP();
    if (!ap_ip) {
        ap_ip = IPAddress(cfg.settings.ap_ip[0], cfg.settings.ap_ip[1],
                          cfg.settings.ap_ip[2], cfg.settings.ap_ip[3]);
    }
    DnsDhcpManager::instance().begin(ap_ip);
    Serial.printf("[DNS] Responder listening on port 53 · DHCP option 6 = %s\n",
                  ap_ip.toString().c_str());
    log_heap("dns");

    // 5) Captive portal + admin API — register routes now (mounts LittleFS
    //    and installs the single catch-all dispatcher). The listening socket
    //    itself is started at the very END of setup() (step 14) so no browser
    //    request can arrive while packages / vouchers / sessions / history are
    //    still loading — request header parsing allocates ~1.5-2 KB per
    //    connection and used to OOM-abort the chip during boot.
    WebPortal::instance().begin();
    log_heap("web server");

    // 6) Packages (Phase 4) — load /config/packages.json or write defaults.
    //    Must run before VoucherEngine (starter generation needs package IDs).
    PackageManager &pm = PackageManager::instance();
    pm.begin();
    log_heap("packages");

    // 7) Payment settings (Phase 8) — load /config/payments.json or defaults.
    PaymentManager::instance().begin();
    log_heap("payment");

    // 7b) Captive portal settings — load /config/portal.json or defaults.
    PortalManager::instance().begin();
    log_heap("portal");

    // 8) Voucher engine (Phase 4) — load /config/vouchers.json or generate
    //    starter vouchers (5 per package) on first boot.
    VoucherEngine &ve = VoucherEngine::instance();
    ve.begin((uint8_t)pm.count());
    log_heap("vouchers");

    // 9) Cross-wire: redeem() resolves package TTLs through the package table.
    ve.setPackageManager(&pm);
    VoucherEngine::setClockDeny(cfg.settings.clock_deny);

    // 10) Admin auth store (Phase 10) — password hash + MAC blocklist.
    AdminAuth::instance().begin();
    log_heap("admin auth");

    // 11) Session manager (Phase 5) — restores live sessions after reboot.
    SessionManager::instance().begin();
    log_heap("sessions");

    // 11b) Client history (architecture.md §4) — load /config/clients.json
    //      so the admin "recent clients" view survives reboots.
    ClientTracker::instance().begin();
    log_heap("client history");

    // 12) System monitor (Phase 4) — hourly compaction + heap reporting.
    SystemMonitor::instance().begin();
    log_heap("monitor");

    // 13) NTP clock (architecture.md §2) — reconstructs wall-clock time from
    //     the upstream router so voucher timestamps stay accurate across
    //     power cycles. Non-blocking; stays invalid on an AP-only boot.
    TimeManager::instance().begin();
    log_heap("time");

    // 14) Start listening on port 80 — only now that every subsystem is fully
    //     initialized and all boot-time heap has been claimed/released.
    WebPortal::instance().startServer();
    log_heap("http listen");

    // 13) Report baseline memory + status.
    Serial.printf("[MAIN] All systems online — uptime=0s · free heap=%u bytes\n",
                  (unsigned)ESP.getFreeHeap());
    net.print_status();
    Serial.printf("[STATUS] Clients:%u · DNS stats: total=%lu blocked=%lu "
                  "forwarded=%lu\n",
                  (unsigned)WiFi.softAPgetStationNum(),
                  (unsigned long)DnsDhcpManager::instance().queries_total(),
                  (unsigned long)DnsDhcpManager::instance().queries_blocked(),
                  (unsigned long)DnsDhcpManager::instance().queries_forwarded());
    Serial.println(F("[MAIN] init complete — connect a client and open any site"));
    Serial.println(F("[MAIN] admin dashboard: open /admin on the hotspot IP "
                     "(factory reset default http://192.168.4.1/admin)"));
    log_heap("init done");
}

// ---------------------------------------------------------------------------
// loop() — cooperative scheduling
// ---------------------------------------------------------------------------

void loop()
{
    NetworkManager::instance().loop();

    // Hotspot recovery: if the hotspot service is disabled in config but no
    // upstream uplink exists, the SoftAP is the only management path. Bring
    // it back after 30 s so the administrator is never locked out (runtime
    // only — the stored hotspot_enabled flag is not modified here). Re-check
    // periodically in case the STA link drops later.
    static uint32_t s_next_recovery = 30000UL;
    if ((int32_t)(millis() - s_next_recovery) >= 0) {
        s_next_recovery = millis() + 10000UL;
        if (!NetworkManager::instance().hotspot_enabled() &&
            !NetworkManager::instance().is_ap_running() &&
            !NetworkManager::instance().is_sta_connected()) {
            Serial.println(F("[MAIN] hotspot disabled but no uplink — "
                             "re-enabling SoftAP for admin recovery"));
            NetworkManager::instance().applyHotspotEnabled(true);
        }
    }

    // Drain short DNS bursts (phones fire A + AAAA + HTTPS sets back to back).
    // WiFiUDP buffers only 4 received packets per socket and the responder
    // shares one socket for client queries and upstream replies, so processing
    // a single packet per loop pass dropped replies under load (5 s slot
    // timeouts -> intermittent "no internet").
    for (int i = 0; i < 3; ++i) {
        DnsDhcpManager::instance().processNextRequest();
    }
    SessionManager::instance().loop();
    SystemMonitor::instance().loop();
    TimeManager::instance().loop();   // NTP re-sync check (once/min)
    ClientTracker::instance().loop(); // deferred clients.json persistence
    AdminApi::instance().poll();   // deferred reboot after restore
    delay(1);
}