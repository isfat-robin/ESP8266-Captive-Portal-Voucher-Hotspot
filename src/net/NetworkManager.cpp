/*
 * ============================================================================
 * FAMHOTSPOT — NetworkManager  (Phases 1 + 2a)
 * ----------------------------------------------------------------------------
 * Responsibilities:
 *   • Wi-Fi STA connection to the upstream router (credentials from Config)
 *   • SoftAP (hotspot) bring-up on the configured subnet (factory default
 *     192.168.4.0/24; configurable in Admin -> Settings, see config.h)
 *   • STA + SoftAP concurrent mode (dual-role, single radio)
 *   • REAL lwIP NAPT: ip_napt_init() + ip_napt_enable_no(SOFTAP_IF, 1)
 *     (the Phase-1 "NATManager" was a stub; Phase 2a wires the actual calls,
 *     matching the proven Phase1-NAT-PoC sketch)
 *   • Hard IP-layer enforcement through NetFilter (linker-wrapped ip4_input):
 *     unauthenticated/blocked clients never reach NAPT or the uplink, and
 *     NAPT replies stop as soon as a session expires or is revoked.
 *   • Automatic STA reconnection on upstream loss (5 s retry)
 *   • Wires Wi-Fi events into AuthState / DnsDhcpManager:
 *       – STA got IP      -> cache upstream DNS (DnsDhcpManager)
 *       – AP client leaves -> clear its auth entry (AuthState)
 *   • Heartbeat / status reporting over Serial
 *
 * Hardware: NodeMCU ESP8266 ESP-12E
 * ESP8266 Arduino Core 3.1.2 + lwIP2_LOW_MEMORY (NAPT features enabled)
 * ============================================================================
 */

#include "pch.h"

#include <lwip/napt.h>       // ip_napt_init / ip_napt_enable_no
#include <user_interface.h>  // SOFTAP_IF (SDK netif index)
#include <LwipDhcpServer.h>  // WiFi.softAPDhcpServer().set_dhcps_lease()

#include "net/NetworkManager.h"
#include "net/DnsDhcpManager.h"
#include "net/ClientTracker.h"
#include "net/DhcpNameSniffer.h"
#include "auth/AuthState.h"
#include "config.h"

// ---------------------------------------------------------------------------
// NAPT sizing (RAM budget: ~40 B per translation entry)
// ---------------------------------------------------------------------------
// NAPT sizing. Each translation entry is 24 B of HEAP (ip_napt_init calloc's
// the table dynamically). TCP entries live up to 30 min (20 s after FIN/RST),
// so this is the real limit on simultaneous connections per client: 24 was
// exhausted by a single Android phone (then new TCP flows were dropped and
// the phone alternated between "connected" and "no internet"). 64 entries
// (~1.6 KB total) cover a phone + laptop comfortably. The port-map table is
// unused by the firmware (4 slots instead of 10 saves ~96 B). WPA2 SoftAP
// mode is the tightest heap case, so keep an eye on this knob.
// ---------------------------------------------------------------------------
#ifndef NAPT_TABLE_SIZE
#define NAPT_TABLE_SIZE 64
#endif
#ifndef NAPT_PORT_RANGE_SIZE
#define NAPT_PORT_RANGE_SIZE 4
#endif

// ---------------------------------------------------------------------------
// Static state
// ---------------------------------------------------------------------------
static bool s_sta_connected = false;
static bool s_ap_running = false;
static uint32_t s_sta_last_disc = 0;
static uint32_t s_ap_started_at = 0;

// NAPT active flag (set by begin(); lwIP 2.x exposes no getter)
static bool s_napt_active = false;

// Event handler handles — MUST be kept alive: the core's event dispatcher
// erases any handler whose shared_ptr is not unique (i.e. one we dropped),
// so storing them here is what keeps the callbacks registered.
static WiFiEventHandler s_evt_got_ip;
static WiFiEventHandler s_evt_sta_disc;
static WiFiEventHandler s_evt_ap_conn;
static WiFiEventHandler s_evt_ap_disc;

// ---------------------------------------------------------------------------
// WiFi event handlers (core 3.1.2 typed event API)
// ---------------------------------------------------------------------------

static void on_sta_got_ip(const WiFiEventStationModeGotIP &evt)
{
    s_sta_connected = true;
    s_sta_last_disc = 0;
    Serial.printf("[NET] STA GOT IP: %s (gw %s)\n",
                  evt.ip.toString().c_str(), evt.gw.toString().c_str());

    // Cache the upstream resolver for the DNS forwarder (Phase 2a).
    DnsDhcpManager::instance().on_station_got_ip();

    // NAPT stays enabled across reconnects once initialised; just log.
    Serial.println(F("[NAT] upstream restored — NAPT remains active"));
}

static void on_sta_disconnected(const WiFiEventStationModeDisconnected &evt)
{
    s_sta_connected = false;
    s_sta_last_disc = millis();
    Serial.printf("[NET] STA disconnected (reason %d)\n", (int)evt.reason);
}

static void on_ap_sta_connected(const WiFiEventSoftAPModeStationConnected &evt)
{
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
             evt.mac[0], evt.mac[1], evt.mac[2],
             evt.mac[3], evt.mac[4], evt.mac[5]);
    Serial.printf("[AP] client connected: %s (aid %u)\n", mac, evt.aid);
    // Phase 11: track the MAC so the DNS blocklist can map IP -> MAC later.
    ClientTracker::instance().onStationConnected(evt.mac);
    // NOTE: no auth entry is created here — clients start unauthenticated
    // by definition. AuthState entries appear only after voucher redemption.
}

static void on_ap_sta_disconnected(const WiFiEventSoftAPModeStationDisconnected &evt)
{
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
             evt.mac[0], evt.mac[1], evt.mac[2],
             evt.mac[3], evt.mac[4], evt.mac[5]);
    Serial.printf("[AP] client disconnected: %s\n", mac);
    // Phase 11: drop the tracking record; IP-keyed AuthState/Session entries
    // expire via TTL (documented limitation — see network-design.md §4).
    ClientTracker::instance().onStationDisconnected(evt.mac);
}

// ---------------------------------------------------------------------------
// NetworkManager
// ---------------------------------------------------------------------------

NetworkManager::NetworkManager()
    : m_reconnect_attempts(0)
    , m_open_ap(true)   // default: open AP (captive-portal friendly)
{
    // Member declaration order (m_reconnect_attempts then m_open_ap) — the
    // initializer list above follows it to keep -Wreorder quiet.
    memset(m_sta_ssid, 0, sizeof(m_sta_ssid));
    memset(m_sta_psk, 0, sizeof(m_sta_psk));
    memset(m_ap_ssid, 0, sizeof(m_ap_ssid));
    memset(m_ap_psk, 0, sizeof(m_ap_psk));
    // Built-in defaults (used if main.cpp never calls set_ap_credentials).
    snprintf(m_ap_ssid, sizeof(m_ap_ssid), "%s", PHASE0_AP_SSID);
    snprintf(m_ap_psk, sizeof(m_ap_psk), "%s", PHASE0_AP_PSK);
    // Default captive-portal LAN: 192.168.4.1/24, pool .100-.200 (factory
    // reset default; see config.h). Config::applyToNetworkManager overrides
    // these with the saved settings at boot.
    m_ap_ip[0] = DEFAULT_AP_IP_A; m_ap_ip[1] = DEFAULT_AP_IP_B;
    m_ap_ip[2] = DEFAULT_AP_IP_C; m_ap_ip[3] = DEFAULT_AP_IP_D;
    m_ap_gw[0] = DEFAULT_AP_IP_A; m_ap_gw[1] = DEFAULT_AP_IP_B;
    m_ap_gw[2] = DEFAULT_AP_IP_C; m_ap_gw[3] = DEFAULT_AP_IP_D;
    m_ap_mask[0] = 255; m_ap_mask[1] = 255; m_ap_mask[2] = 255; m_ap_mask[3] = 0;
    m_dhcp_start_ip[0] = DEFAULT_AP_IP_A; m_dhcp_start_ip[1] = DEFAULT_AP_IP_B;
    m_dhcp_start_ip[2] = DEFAULT_AP_IP_C; m_dhcp_start_ip[3] = DEFAULT_DHCP_START;
    m_dhcp_end_ip[0] = DEFAULT_AP_IP_A; m_dhcp_end_ip[1] = DEFAULT_AP_IP_B;
    m_dhcp_end_ip[2] = DEFAULT_AP_IP_C; m_dhcp_end_ip[3] = DEFAULT_DHCP_END;
    memset(m_sta_ip, 0, sizeof(m_sta_ip));
    memset(m_sta_gw, 0, sizeof(m_sta_gw));
    memset(m_sta_mask, 0, sizeof(m_sta_mask));
    memset(m_sta_dns, 0, sizeof(m_sta_dns));
}

bool NetworkManager::begin()
{
    // 0) The SDK keeps its own station credentials in a flash sector that
    //    survives firmware AND filesystem uploads. The Arduino core boots with
    //    legacy persistence enabled, so WIFI_AP_STA would silently auto-connect
    //    to that stale SSID (reason 201 every 5 s) even when network.json has
    //    no STA credentials — hopping channels away from the SoftAP and making
    //    the hotspot intermittently unreachable. Our real STA config lives in
    //    LittleFS (network.json), so wipe the SDK copy once, turn SDK
    //    auto-connect off, and never write station creds back to flash.
    WiFi.persistent(true);
    if (!WiFi.mode(WIFI_AP_STA)) {
        Serial.println(F("[NET] FAILED to set WIFI_AP_STA mode"));
        return false;
    }

    // Keep the radio awake. The default modem sleep lets the STA interface
    // doze between DTIM beacons; in AP+STA mode that throttles downstream
    // traffic for hotspot clients (~2 Mbps download while uploads already ran
    // at full speed). NONE_SLEEP removes the sleep-induced RX stalls.
    if (!WiFi.setSleepMode(WIFI_NONE_SLEEP)) {
        Serial.println(F("[NET] WARN: setSleepMode(WIFI_NONE_SLEEP) failed"));
    }

    WiFi.disconnect(false, true);   // erase any stale SDK station credentials
    WiFi.setAutoConnect(false);     // no boot-time connect behind our back
    WiFi.persistent(false);         // WiFi.begin() updates the RAM config only

    // 2) Configure the AP subnet (default 192.168.4.x/24, or any configured
    //    /24-style LAN) and bring the SoftAP up unless the hotspot service is
    //    disabled in the saved configuration. The public-range 203.0.113.x
    //    scheme is available in Settings for Android captive-portal auto-popup.
    if (m_hotspot_enabled) {
        if (!startAP()) {
            return false;
        }
    } else {
        Serial.println(F("[NET] hotspot disabled in config — SoftAP not started"));
    }

    // 4) Register WiFi event handlers (typed API — the old
    //    WiFi.onEvent(System_Event_id_t,...) overload no longer exists).
    //    Handles are stored in statics so the core does not garbage-collect
    //    them (it erases non-unique handlers on every event dispatch).
    s_evt_got_ip   = WiFi.onStationModeGotIP(on_sta_got_ip);
    s_evt_sta_disc = WiFi.onStationModeDisconnected(on_sta_disconnected);
    s_evt_ap_conn  = WiFi.onSoftAPModeStationConnected(on_ap_sta_connected);
    s_evt_ap_disc  = WiFi.onSoftAPModeStationDisconnected(on_ap_sta_disconnected);

    // 5) Initialise REAL NAPT (lwIP 2.x). Done once; stays enabled across
    //    STA reconnects. Requires LWIP_FEATURES=1 (LWIP2_LOW_MEMORY).
    err_t err = ip_napt_init(NAPT_TABLE_SIZE, NAPT_PORT_RANGE_SIZE);
    if (err != ERR_OK) {
        Serial.printf("[NAT] ip_napt_init(%d,%d) FAILED (%d) — "
                      "check lwIP variant is v2 Lower Memory\n",
                      NAPT_TABLE_SIZE, NAPT_PORT_RANGE_SIZE, (int)err);
        return false;
    }
    err = ip_napt_enable_no(SOFTAP_IF, 1);
    if (err != ERR_OK) {
        Serial.printf("[NAT] ip_napt_enable_no(SOFTAP_IF) FAILED (%d)\n",
                      (int)err);
        return false;
    }
    s_napt_active = true;
    Serial.printf("[NAT] NAPT active: table=%d ports=%d (heap ~%d B)\n",
                  NAPT_TABLE_SIZE, NAPT_PORT_RANGE_SIZE,
                  NAPT_TABLE_SIZE * 24 + NAPT_PORT_RANGE_SIZE * 16);

    // 6) Start the STA connection (auto-reconnect enabled). Apply static-IP
    //    configuration first when configured; otherwise explicitly clear any
    //    previous static config so DHCP is used.
    WiFi.setAutoReconnect(true);
    if (strlen(m_sta_ssid) > 0) {
        applyStaConfig();
        Serial.printf("[NET] connecting STA to '%s' (%s) ...\n", m_sta_ssid,
                      m_sta_static ? "static IP" : "DHCP");
        WiFi.begin(m_sta_ssid, m_sta_psk);
    } else {
        Serial.println(F("[NET] no STA credentials configured — AP-only mode"));
        WiFi.disconnect(false, true);   // keep the station interface idle
    }

    print_status();
    return true;
}

void NetworkManager::loop()
{
    // Non-blocking STA retry every 5 s after a disconnect. Skipped while the
    // admin "test connection" flow owns the STA state (set_auto_reconnect).
    if (m_auto_reconnect && m_auto_connect && !s_sta_connected &&
        s_sta_last_disc > 0 &&
        millis() - s_sta_last_disc >= 5000) {
        reconnect_sta();
        s_sta_last_disc = 0; // one-shot
    }

    // Phase 11: throttled SDK poll that keeps client IPs fresh.
    ClientTracker::instance().refresh();
}

void NetworkManager::set_sta_credentials(const char *ssid, const char *psk)
{
    strncpy(m_sta_ssid, ssid ? ssid : "", sizeof(m_sta_ssid) - 1);
    strncpy(m_sta_psk, psk ? psk : "", sizeof(m_sta_psk) - 1);
    m_sta_ssid[sizeof(m_sta_ssid) - 1] = '\0';
    m_sta_psk[sizeof(m_sta_psk) - 1] = '\0';
}

void NetworkManager::set_ap_credentials(const char *ssid, const char *psk,
                                        bool open_ap)
{
    strncpy(m_ap_ssid, ssid ? ssid : "", sizeof(m_ap_ssid) - 1);
    strncpy(m_ap_psk, psk ? psk : "", sizeof(m_ap_psk) - 1);
    m_ap_ssid[sizeof(m_ap_ssid) - 1] = '\0';
    m_ap_psk[sizeof(m_ap_psk) - 1] = '\0';
    m_open_ap = open_ap;
}

void NetworkManager::set_ap_options(uint8_t channel, uint8_t max_clients)
{
    if (channel >= 1 && channel <= 13) {
        m_ap_channel = channel;
    }
    if (max_clients >= 1 && max_clients <= 4) {
        m_ap_max_clients = max_clients;
    }
}

void NetworkManager::set_ap_network(const uint8_t ip[4], const uint8_t gw[4],
                                    const uint8_t mask[4])
{
    if (ip) memcpy(m_ap_ip, ip, 4);
    if (gw) memcpy(m_ap_gw, gw, 4);
    if (mask) memcpy(m_ap_mask, mask, 4);
}

void NetworkManager::set_dhcp_pool(const uint8_t start_ip[4],
                                   const uint8_t end_ip[4])
{
    if (start_ip) memcpy(m_dhcp_start_ip, start_ip, 4);
    if (end_ip) memcpy(m_dhcp_end_ip, end_ip, 4);
}

void NetworkManager::set_sta_static(bool enabled, const uint8_t ip[4],
                                    const uint8_t gw[4], const uint8_t mask[4],
                                    const uint8_t dns[4])
{
    m_sta_static = enabled;
    memset(m_sta_ip, 0, sizeof(m_sta_ip));
    memset(m_sta_gw, 0, sizeof(m_sta_gw));
    memset(m_sta_mask, 0, sizeof(m_sta_mask));
    memset(m_sta_dns, 0, sizeof(m_sta_dns));
    if (ip) memcpy(m_sta_ip, ip, 4);
    if (gw) memcpy(m_sta_gw, gw, 4);
    if (mask) memcpy(m_sta_mask, mask, 4);
    if (dns) memcpy(m_sta_dns, dns, 4);
}

void NetworkManager::applyStaConfig()
{
    const bool has_ip = (m_sta_ip[0] | m_sta_ip[1] | m_sta_ip[2] | m_sta_ip[3]) != 0;
    if (m_sta_static && has_ip) {
        const bool has_dns =
            (m_sta_dns[0] | m_sta_dns[1] | m_sta_dns[2] | m_sta_dns[3]) != 0;
        const IPAddress ip(m_sta_ip[0], m_sta_ip[1], m_sta_ip[2], m_sta_ip[3]);
        const IPAddress gw(m_sta_gw[0], m_sta_gw[1], m_sta_gw[2], m_sta_gw[3]);
        const IPAddress mask(m_sta_mask[0], m_sta_mask[1], m_sta_mask[2],
                             m_sta_mask[3]);
        const IPAddress dns = has_dns
            ? IPAddress(m_sta_dns[0], m_sta_dns[1], m_sta_dns[2], m_sta_dns[3])
            : gw;
        const bool ok = WiFi.config(ip, gw, mask, dns);
        Serial.printf("[NET] STA static %s/%s gw %s dns %s (%s)\n",
                      ip.toString().c_str(), mask.toString().c_str(),
                      gw.toString().c_str(), dns.toString().c_str(),
                      ok ? "ok" : "FAILED");
    } else {
        // All-zero local/gateway/subnet => clear _useStaticIp and start DHCP.
        WiFi.config(0U, 0U, 0U);
        Serial.println(F("[NET] STA IP mode: DHCP"));
    }
}

bool NetworkManager::startAP()
{
    // Configure the AP subnet (full IP/gateway/mask). Must precede softAP().
    // softAPConfig() stops the SDK DHCP server and pre-loads a .100-.200 pool
    // for a .1 gateway; we override the lease explicitly below when valid.
    const IPAddress ap_ip(m_ap_ip[0], m_ap_ip[1], m_ap_ip[2], m_ap_ip[3]);
    const IPAddress gw(m_ap_gw[0], m_ap_gw[1], m_ap_gw[2], m_ap_gw[3]);
    const IPAddress mask(m_ap_mask[0], m_ap_mask[1], m_ap_mask[2], m_ap_mask[3]);
    if (!WiFi.softAPConfig(ap_ip, gw, mask)) {
        Serial.println(F("[NET] softAPConfig FAILED — check hotspot IP/mask"));
    }

    // Custom DHCP pool (validated in Config: same subnet, no AP IP, span <= 100).
    // softAPConfig() starts the DHCP server, and
    // DhcpServer::set_dhcps_lease() refuses to run while it is running — stop
    // it first, set the pool, then softAP() below restarts DHCP with it.
    {
        struct dhcps_lease lease;
        memset(&lease, 0, sizeof(lease));
        lease.enable = true;
        const IPAddress s(m_dhcp_start_ip[0], m_dhcp_start_ip[1],
                          m_dhcp_start_ip[2], m_dhcp_start_ip[3]);
        const IPAddress e(m_dhcp_end_ip[0], m_dhcp_end_ip[1],
                          m_dhcp_end_ip[2], m_dhcp_end_ip[3]);
        lease.start_ip.addr = s.v4();
        lease.end_ip.addr = e.v4();
        wifi_softap_dhcps_stop();
        if (!WiFi.softAPDhcpServer().set_dhcps_lease(&lease)) {
            Serial.println(F("[NET] DHCP pool rejected by SDK — using default"));
        }
    }

    // Bring up the SoftAP (open AP by default — captive portal banners pop
    // reliably on open networks). softAP() stops and restarts the DHCP server
    // with the lease configured above.
    bool ap_ok;
    if (m_open_ap) {
        ap_ok = WiFi.softAP(m_ap_ssid, NULL, m_ap_channel, 0,
                            m_ap_max_clients);        // open network
    } else {
        ap_ok = WiFi.softAP(m_ap_ssid, m_ap_psk, m_ap_channel, 0,
                            m_ap_max_clients);        // WPA2 network
    }
    if (!ap_ok) {
        Serial.println(F("[NET] SoftAP start FAILED"));
        return false;
    }
    s_ap_running = true;
    s_ap_started_at = millis();
    // Passive DHCP option-12 hostname sniffer (names without HTTP requests).
    DhcpNameSniffer::begin();
    // Keep the DNS responder's portal address in sync (AP IP may have changed).
    DnsDhcpManager::instance().set_ap_ip(WiFi.softAPIP());
    char ds[16], de[16];
    snprintf(ds, sizeof(ds), "%u.%u.%u.%u", m_dhcp_start_ip[0],
             m_dhcp_start_ip[1], m_dhcp_start_ip[2], m_dhcp_start_ip[3]);
    snprintf(de, sizeof(de), "%u.%u.%u.%u", m_dhcp_end_ip[0],
             m_dhcp_end_ip[1], m_dhcp_end_ip[2], m_dhcp_end_ip[3]);
    Serial.printf("[NET] SoftAP '%s' up @ %s/%s gw %s (%s) ch=%u max=%u "
                  "dhcp=%s-%s\n",
                  m_ap_ssid, WiFi.softAPIP().toString().c_str(),
                  mask.toString().c_str(), gw.toString().c_str(),
                  m_open_ap ? "OPEN — captive portal auto-pops" : "WPA2",
                  (unsigned)m_ap_channel, (unsigned)m_ap_max_clients,
                  ds, de);
    return true;
}

bool NetworkManager::restartAP()
{
    // Restart the SoftAP with the current credentials/options and custom
    // DHCP pool (applied before softAP() re-arms the DHCP server).
    WiFi.softAPdisconnect();
    delay(100);
    s_ap_running = false;
    return startAP();
}

bool NetworkManager::applyHotspotEnabled(bool on, bool force_restart)
{
    m_hotspot_enabled = on;
    if (on) {
        if (s_ap_running && !force_restart) {
            return true;
        }
        if (s_ap_running) {
            WiFi.softAPdisconnect();
            delay(100);
            s_ap_running = false;
        }
        return startAP();
    }
    // Stop the SoftAP + DHCP server; the STA uplink stays untouched.
    wifi_softap_dhcps_stop();
    WiFi.softAPdisconnect(false);
    s_ap_running = false;
    Serial.println(F("[NET] SoftAP stopped (hotspot disabled)"));
    return true;
}

void NetworkManager::reconnectNow()
{
    m_reconnect_attempts = 0;
    reconnect_sta();
}

void NetworkManager::reconnect_sta()
{
    if (strlen(m_sta_ssid) == 0) {
        return; // nothing configured — stay AP-only
    }
    Serial.printf("[NET] reconnecting STA to '%s' (attempt %u)\n",
                  m_sta_ssid, (unsigned)m_reconnect_attempts + 1);
    WiFi.disconnect();
    delay(100);
    applyStaConfig();
    WiFi.begin(m_sta_ssid, m_sta_psk);
    ++m_reconnect_attempts;
}

bool NetworkManager::is_sta_connected() const
{
    return s_sta_connected;
}

bool NetworkManager::is_ap_running() const
{
    return s_ap_running;
}

bool NetworkManager::is_napt_active() const
{
    return s_napt_active;
}

void NetworkManager::print_status()
{
    Serial.println(F("[NET] === Network Status ==="));
    Serial.printf("  Mode        : %s\n",
                  WiFi.getMode() == WIFI_AP_STA ? "STA + AP (dual-role)" :
                  WiFi.getMode() == WIFI_STA ? "STA only" :
                  WiFi.getMode() == WIFI_AP ? "AP only" : "OFF");
    Serial.printf("  STA IP      : %s\n", WiFi.localIP().toString().c_str());
    Serial.printf("  AP IP       : %s\n", WiFi.softAPIP().toString().c_str());
    Serial.printf("  AP Clients  : %u\n", WiFi.softAPgetStationNum());
    Serial.printf("  STA RSSI    : %d dBm\n", (int)WiFi.RSSI());
    Serial.printf("  Channel     : %u\n", (unsigned)WiFi.channel());
    Serial.printf("  NAPT        : %s\n",
                  s_napt_active ? "ENABLED" : "DISABLED");
    Serial.printf("  Auth table  : %d/%d entries\n",
                  AuthState::instance().count(), AUTH_MAX_CLIENTS);
    Serial.println(F("[NET] ======================="));
}

NetworkManager& NetworkManager::instance()
{
    static NetworkManager s_instance;
    return s_instance;
}

// ---------------------------------------------------------------------------
// NATManager — thin accessor kept for API compatibility with earlier phases.
// Phase 2a: real NAPT lives in NetworkManager::begin(); this wrapper only
// reports state so old call sites keep compiling.
// ---------------------------------------------------------------------------

NATManager::NATManager()
    : m_enabled(false)
{
}

bool NATManager::init()
{
    // NAPT is initialised by NetworkManager::begin() via ip_napt_init().
    m_enabled = s_napt_active;
    return m_enabled;
}

void NATManager::enable(bool enable)
{
    // lwIP NAPT has no per-client switch; per-client access is enforced at
    // the IP layer by NetFilter (see src/net/NetFilter.h). State follows the
    // global switch.
    m_enabled = enable;
    Serial.printf("[NAT] NAPT state: %s\n", enable ? "ENABLED" : "DISABLED");
}

bool NATManager::is_enabled() const
{
    return m_enabled;
}

NATManager& NATManager::instance()
{
    static NATManager s_instance;
    return s_instance;
}