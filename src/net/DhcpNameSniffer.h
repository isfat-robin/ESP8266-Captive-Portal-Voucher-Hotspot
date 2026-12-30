/*
 * ============================================================================
 * FAMHOTSPOT — DhcpNameSniffer
 * ----------------------------------------------------------------------------
 * Learns client device names from DHCP option 12 (Hostname) without any HTTP
 * request from the device. A passive lwIP raw PCB on the SoftAP netif sees
 * every UDP datagram (including the DISCOVER/REQUEST broadcasts the core's
 * DHCP server answers on port 67); the callback parses option 12 and feeds
 * ClientTracker::setNameForMac(). It always returns 0 ("pass-through"), so
 * the real DHCP server is never modified, delayed or bypassed.
 *
 * Based on the proven Phase1-NAT-PoC sketch (same core 3.1.2 / lwIP2 build).
 * ============================================================================
 */

#pragma once

#include <stdint.h>

class DhcpNameSniffer
{
public:
    // Create and bind the passive raw PCB. Idempotent; safe to call again
    // after an AP restart. Call after the SoftAP has been started.
    static bool begin();

    static bool active();

private:
    DhcpNameSniffer() = delete;
};
