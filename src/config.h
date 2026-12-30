/*
 * ============================================================================
 *  FAMHOTSPOT — global configuration constants
 * ----------------------------------------------------------------------------
 *  This file holds build-time constants only. Runtime settings (router SSID,
 *  voucher store, packages, payment info, etc.) live in LittleFS JSON in
 *  later phases — never hardcoded, and editable without recompiling.
 *
 *  Phase 0 (hardware verification) uses only the diagnostic AP credentials
 *  below. No upstream router credentials are required at this stage.
 * ============================================================================
 */

#pragma once

// --- Serial ---------------------------------------------------------------
#define SERIAL_BAUD         115200

// --- Phase 0 diagnostic hotspot (placeholder — no NAT, no internet yet) ---
#define PHASE0_AP_SSID      "FAMHOTSPOT-Diag"
#define PHASE0_AP_PSK       "diag12345"        // >= 8 chars

// --- Hotspot subnet --------------------------------------------------------
// Factory default (first boot with an empty filesystem and after a factory
// reset): 192.168.4.1/24 with DHCP pool .100-.200. A factory reset deletes
// every /config file, so the device comes back up AP-only at 192.168.4.1
// with admin password "admin".
//
// Android's captive-portal auto-popup needs a non-RFC1918 subnet: Android's
// NetworkMonitor classifies a DNS answer in a private range (10/8,
// 172.16/12, 192.168/16) as "PRIVATE_IP" and never shows the "Sign in to
// network" notification. The public documentation range 203.0.113.0/24 is
// provided as a one-click preset in Admin -> Settings for that use case; it
// is not routed on the internet, so it cannot collide with real upstream
// destinations. The legacy 13-key config format and legacy last-octet API
// fields still use the 203.0.113.X prefix (see AP_IP_* below).
#define DEFAULT_AP_IP_A     192
#define DEFAULT_AP_IP_B     168
#define DEFAULT_AP_IP_C     4
#define DEFAULT_AP_IP_D     1
#define DEFAULT_DHCP_START  100
#define DEFAULT_DHCP_END    200

// Legacy public-range 203.0.113.x prefix (legacy config migration + legacy
// last-octet API compatibility only).
#define AP_IP_A             203
#define AP_IP_B             0
#define AP_IP_C             113
#define AP_IP_DEFAULT_OCTET 1
#define AP_IP               203, 0, 113, 1
#define AP_GATEWAY          203, 0, 113, 1
#define AP_SUBNET           255, 255, 255, 0

// --- Phase 0 heartbeat interval -------------------------------------------
#define HEARTBEAT_MS        10000

// --- Persistent config file (LittleFS) ------------------------------------
#define CONFIG_FILE_PATH    "/config/network.json"
