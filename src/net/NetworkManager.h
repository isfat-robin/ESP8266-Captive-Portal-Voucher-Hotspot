/*
 * ============================================================================
 * FAMHOTSPOT — NetworkManager.h  (Phases 1 + 2a)
 * ----------------------------------------------------------------------------
 * NetworkManager : STA + SoftAP + NAPT lifecycle and WiFi event wiring.
 * NATManager     : thin state accessor for the global NAPT switch (kept for
 *                  API compatibility; real init lives in NetworkManager).
 *
 * DnsDhcpManager moved to its own header: net/DnsDhcpManager.h
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <ESP8266WiFi.h>
#include "config.h"

// ===========================================================================
// NAPT sizing — also consumed by main.cpp for status logging (keeps the log
// string in sync with the actual compile-time table size).
// ===========================================================================
#ifndef NAPT_TABLE_SIZE
#define NAPT_TABLE_SIZE 64
#endif
#ifndef NAPT_PORT_RANGE_SIZE
#define NAPT_PORT_RANGE_SIZE 4
#endif

// ===========================================================================
// NetworkManager — STA + SoftAP + NAPT concurrent mode
// ===========================================================================

class NetworkManager
{
public:
    NetworkManager();
    ~NetworkManager() = default;

    // Initialise Wi-Fi in STA+AP mode, configure AP subnet, start SoftAP,
    // register event handlers, initialise NAPT, and kick off STA connect.
    bool begin();

    // Non-blocking STA reconnection every 5 s if upstream lost.
    void loop();

    // Set Station (upstream router) SSID / password (editable without rebuild).
    void set_sta_credentials(const char *ssid, const char *psk);

    // Configure the SoftAP credentials. open_ap == true brings the AP up with
    // NO password (required for reliable captive-portal banners on phones —
    // WPA2 networks are treated as "trusted" by iOS/Android and never pop the
    // sign-in window). open_ap == false uses ssid/psk (WPA2).
    void set_ap_credentials(const char *ssid, const char *psk, bool open_ap);
    void set_ap_options(uint8_t channel, uint8_t max_clients);
    // Full SoftAP LAN configuration: hotspot IP, advertised gateway (must
    // equal the IP), subnet mask, and full-IP DHCP pool (inside the subnet,
    // span <= 100 addresses). Defaults come from config.h (192.168.4.x/24).
    void set_ap_network(const uint8_t ip[4], const uint8_t gw[4],
                        const uint8_t mask[4]);
    void set_dhcp_pool(const uint8_t start_ip[4], const uint8_t end_ip[4]);
    // Optional static IPv4 configuration for the upstream STA interface.
    // enabled == false restores DHCP (WiFi.config(0,0,0)).
    void set_sta_static(bool enabled, const uint8_t ip[4],
                        const uint8_t gw[4], const uint8_t mask[4],
                        const uint8_t dns[4]);
    void set_auto_connect(bool enabled) { m_auto_connect = enabled; }
    bool auto_connect_enabled() const { return m_auto_connect; }
    // Configured hotspot service state (true = SoftAP should be running).
    void set_hotspot_enabled(bool enabled) { m_hotspot_enabled = enabled; }
    bool hotspot_enabled() const { return m_hotspot_enabled; }

    // Restart the SoftAP with the current credentials/options and re-arm the
    // SDK DHCP server. Used by the admin hotspot endpoints. Returns false if
    // the SDK refused to bring the AP up.
    bool restartAP();

    // Runtime enable/disable of the SoftAP service (STA link untouched).
    // force_restart = true restarts an already-running AP with the current
    // credentials/options/subnet/DHCP pool.
    bool applyHotspotEnabled(bool on, bool force_restart = false);

    // Drop the current STA link and reconnect with the current credentials +
    // static/DHCP IP configuration (used after admin network/static changes).
    void reconnectNow();

    // State queries
    bool is_sta_connected() const;
    bool is_ap_running() const;
    bool is_napt_active() const;

    // Temporarily suppress the 5 s auto-reconnect loop (used by the admin
    // "test connection" endpoint, which owns the STA state while it runs).
    void set_auto_reconnect(bool enabled) { m_auto_reconnect = enabled; }
    bool auto_reconnect_enabled() const { return m_auto_reconnect; }

    // Status over Serial
    void print_status();

    // Factory (single shared instance; main.cpp also keeps a direct object —
    // use whichever, they are independent. Prefer the factory for modules.)
    static NetworkManager &instance();

private:
    void reconnect_sta();
    void applyStaConfig();
    IPAddress apIP() const {
        return IPAddress(m_ap_ip[0], m_ap_ip[1], m_ap_ip[2], m_ap_ip[3]);
    }
    bool startAP();

    char m_sta_ssid[64];
    char m_sta_psk[64];
    char m_ap_ssid[32];
    char m_ap_psk[32];
    unsigned m_reconnect_attempts;
    bool m_open_ap;            // true = no password on the SoftAP
    bool m_auto_reconnect = true;  // admin test flow can pause the 5 s retry
    bool m_auto_connect = true;    // config policy: auto-reconnect STA at all
    uint8_t m_ap_channel = 1;      // SoftAP channel 1..13
    uint8_t m_ap_max_clients = 4;  // SDK softap_config.max_connection (max 4)
    uint8_t m_ap_ip[4];            // SoftAP LAN IP (default 192.168.4.1)
    uint8_t m_ap_gw[4];            // advertised gateway (= m_ap_ip)
    uint8_t m_ap_mask[4];          // subnet mask (default 255.255.255.0)
    uint8_t m_dhcp_start_ip[4];    // DHCP pool start (default .100)
    uint8_t m_dhcp_end_ip[4];      // DHCP pool end (default .200)
    bool m_sta_static = false;
    uint8_t m_sta_ip[4];
    uint8_t m_sta_gw[4];
    uint8_t m_sta_mask[4];
    uint8_t m_sta_dns[4];
    bool m_hotspot_enabled = true; // SoftAP service enabled?

    // Disallow copy/move
    NetworkManager(const NetworkManager &) = delete;
    NetworkManager &operator=(const NetworkManager &) = delete;
};

// ===========================================================================
// NATManager — accessor for the global lwIP NAPT switch
// ===========================================================================

class NATManager
{
public:
    NATManager();
    ~NATManager() = default;

    bool init();
    void enable(bool enable);
    bool is_enabled() const;

    static NATManager &instance();

private:
    bool m_enabled;
};