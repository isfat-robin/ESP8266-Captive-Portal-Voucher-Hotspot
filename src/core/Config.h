/*
 * ============================================================================
 * FAMHOTSPOT — Config  (persistent configuration storage)
 * ----------------------------------------------------------------------------
 * Phase 2a note: this module was a non-compiling placeholder (missing
 * includes, undefined symbols, ArduinoJson v7-style API against a v6
 * library). It is repaired here — minimal, working, same file layout — so
 * the firmware builds. Full admin/package/payment features land in later
 * phases (see documentation/progress.md).
 *
 * Storage layout (LittleFS root):
 *   /config/network.json   — upstream SSID/pass, AP + LAN + STA-IP settings
 *
 * API kept source-compatible with main.cpp:
 *   Config cfg; cfg.load(); cfg.sta_ssid; cfg.sta_psk;
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <ESP8266WiFi.h>
#include "../config.h"

// ===========================================================================
// IPv4 helpers shared by Config / NetworkManager / AdminApi
// ===========================================================================
bool ip4FromString(const char *s, uint8_t out[4]);
void ip4ToString(const uint8_t in[4], char out[16]);
bool ip4MaskValid(const uint8_t mask[4]);
bool ip4InSubnet(const uint8_t ip[4], const uint8_t net[4], const uint8_t mask[4]);

// ===========================================================================
// Runtime configuration record (loaded from /config/network.json)
// ===========================================================================

struct NetworkSettings {
    char sta_ssid[64];   // upstream router SSID
    char sta_psk[64];    // upstream router password
    char ap_ssid[32];    // hotspot SSID
    char ap_psk[32];     // hotspot password (used when open_ap == false)
    bool open_ap;        // true = NO password: phones auto-pop the captive
                         // portal banner (WPA2/AP networks don't trigger it
                         // reliably — the OS treats them as trusted networks)
    uint8_t ap_channel;      // SoftAP channel 1..13 (STA+AP: STA channel wins)
    uint8_t ap_max_clients;  // SoftAP max associated stations 1..4 (core limit)
    uint8_t ap_ip[4];        // Hotspot LAN IP (the ESP's SoftAP address)
    uint8_t ap_gw[4];        // Gateway advertised to hotspot clients (usually = ap_ip)
    uint8_t ap_mask[4];      // Hotspot subnet mask (default 255.255.255.0)
    uint8_t dhcp_start_ip[4];// DHCP pool start (full IPv4, inside subnet)
    uint8_t dhcp_end_ip[4];  // DHCP pool end (full IPv4, span <= 100 addresses)
    bool hotspot_enabled;    // false = SoftAP service disabled (runtime toggle)
    bool auto_connect;       // auto-reconnect STA when the uplink drops
    bool clock_deny;         // clock-failure policy: true = deny voucher
                             // redemption/validity checks while NTP is invalid
    bool sta_static;         // true = static IP on upstream LAN (STA)
    uint8_t sta_ip[4];       // static STA IP (when sta_static)
    uint8_t sta_gw[4];       // static STA gateway
    uint8_t sta_mask[4];     // static STA subnet mask
    uint8_t sta_dns[4];      // static STA DNS (0.0.0.0 = use gateway)
    char language[8];        // UI/portal language: "en" or "bn" (default "en")
};

// Validate the LAN/STA IP fields of a NetworkSettings record. Returns false
// and writes a human-readable reason into err (when err != nullptr).
bool networkSettingsValidate(const NetworkSettings &s, char *err,
                             size_t err_cap);

// True when an IPv4 address is in a public (non-RFC1918 / non-CGNAT /
// non-link-local / non-loopback) range — Android's captive-portal auto-popup
// only works for such hotspot subnets (see config.h).
bool ip4IsPublicRange(const uint8_t ip[4]);

// Runtime language shared with WebPortal/AdminApi ("en" or "bn").
void setAppLanguage(const char *lang);
const char *appLanguage();

// Runtime hotspot operating mode, shared with WebPortal/AdminApi.
// true  = SoftAP is OPEN -> voucher mode (portal + packages + vouchers).
// false = SoftAP is WPA2 secured -> password/approval mode (no vouchers;
//         clients are approved/authorized by the admin only).
// Set by Config::load() and Config::set_ap() so it always reflects the last
// loaded/saved /config/network.json settings.
void setRuntimeOpenAp(bool open);
bool runtimeOpenAp();
// Convenience: true when voucher mode is off (WPA2 password mode).
inline bool runtimePasswordMode() { return !runtimeOpenAp(); }

class NetworkManager;

class Config
{
public:
    Config();

    // Mount LittleFS and load /config/network.json if present.
    // Returns true if a config file was loaded, false if defaults were used.
    bool load();

    // Persist the current settings to /config/network.json.
    bool save() const;

    // In-RAM settings (read directly by main.cpp / NetworkManager).
    NetworkSettings settings;

    // Convenience accessors used by main.cpp
    const char *sta_ssid() const { return settings.sta_ssid; }
    const char *sta_psk() const { return settings.sta_psk; }

    // Network Manager helpers (Network Manager admin feature).
    // set_sta/set_ap copy strings into the settings record with safe
    // snprintf (no strlcpy on core 3.1.2); applyToNetworkManager pushes the
    // current record into a NetworkManager instance (STA + AP credentials).
    void set_sta(const char *ssid, const char *psk);
    void set_ap(const char *ssid, const char *psk, bool open_flag);
    void set_ap_options(uint8_t channel, uint8_t max_clients);
    void set_ap_network(const uint8_t ip[4], const uint8_t gw[4],
                        const uint8_t mask[4]);
    void set_dhcp_pool(const uint8_t start_ip[4], const uint8_t end_ip[4]);
    void set_sta_static(bool enabled, const uint8_t ip[4], const uint8_t gw[4],
                        const uint8_t mask[4], const uint8_t dns[4]);
    void set_hotspot(bool enabled);
    void set_clock_policy(bool deny);
    void set_auto_connect(bool enabled);
    void set_language(const char *lang);
    bool applyToNetworkManager(NetworkManager &nm) const;

    // LittleFS mounted?
    bool fs_ready() const { return m_fs_ok; }

private:
    bool m_fs_ok = false;
};
