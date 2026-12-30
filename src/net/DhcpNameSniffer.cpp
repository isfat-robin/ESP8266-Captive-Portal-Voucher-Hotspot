/*
 * ============================================================================
 * FAMHOTSPOT — DhcpNameSniffer  (see header)
 * ============================================================================
 */

#include "pch.h"

#include <lwip/raw.h>
#include <lwip/pbuf.h>
#include <lwip/ip_addr.h>
#include <lwip/netif.h>
#include <lwip/prot/ip.h>
#include <lwip/prot/udp.h>
#include <user_interface.h>   // SOFTAP_IF

#include "net/DhcpNameSniffer.h"
#include "net/ClientTracker.h"

static struct raw_pcb *s_dhcp_name_pcb = nullptr;

// lwIP network context: parse in place, no heap, no Serial/String. The pbuf
// payload starts at the IPv4 header (raw PCB sees L3+). Every DHCP broadcast
// on the local link arrives as a single pbuf; chained packets are ignored.
static u8_t dhcpNameRecv(void *arg, struct raw_pcb *pcb, struct pbuf *p,
                         const ip_addr_t *addr)
{
    (void)arg; (void)pcb; (void)addr;
    if (p == nullptr || p->next != nullptr || p->tot_len < 244) {
        return 0;   // pass-through to the core DHCP server
    }
    const uint8_t *ip = (const uint8_t *)p->payload;
    if ((ip[0] >> 4) != 4) {
        return 0;
    }
    const uint8_t ihl = (uint8_t)((ip[0] & 0x0F) * 4);
    if (ihl < 20 || (uint16_t)ihl + 8 + 240 > p->tot_len) {
        return 0;
    }
    if (ip[9] != IP_PROTO_UDP) {
        return 0;
    }
    const uint8_t *udp = ip + ihl;
    const uint16_t dst_port = (uint16_t)(((uint16_t)udp[2] << 8) | udp[3]);
    if (dst_port != 67) {
        return 0;   // only BOOTPS (DHCP server) traffic
    }
    const uint8_t *bootp = udp + 8;
    const uint8_t *end = ip + p->tot_len;
    if (bootp[0] != 1) {
        return 0;   // BOOTREQUEST only (client -> server)
    }
    // Magic cookie 99.130.83.99 at BOOTP offset 236.
    if (bootp[236] != 0x63 || bootp[237] != 0x82 ||
        bootp[238] != 0x53 || bootp[239] != 0x63) {
        return 0;
    }

    const uint8_t *opts = bootp + 240;
    char hostname[CLIENT_NAME_MAX + 1];
    bool have_hostname = false;

    while (opts < end) {
        const uint8_t code = *opts;
        if (code == 0) {            // padding
            ++opts;
            continue;
        }
        if (code == 255) {          // end marker
            break;
        }
        if (opts + 1 >= end) {
            break;
        }
        const uint8_t len = opts[1];
        const uint8_t *val = opts + 2;
        if (val + len > end) {
            break;
        }
        // Option 12 = Hostname (any client->server message may carry it).
        if (code == 12 && len > 0) {
            size_t n = len;
            if (n > CLIENT_NAME_MAX) {
                n = CLIENT_NAME_MAX;
            }
            memcpy(hostname, val, n);
            hostname[n] = '\0';
            have_hostname = true;
        }
        opts += 2 + len;
    }

    if (have_hostname) {
        // Client MAC is the BOOTP chaddr field at offset 28 (first 6 bytes).
        ClientTracker::instance().setNameForMac(bootp + 28, hostname);
    }
    return 0;   // packet continues to the core DHCP server unchanged
}

bool DhcpNameSniffer::begin()
{
    if (s_dhcp_name_pcb != nullptr) {
        return true;
    }
    s_dhcp_name_pcb = raw_new(IP_PROTO_UDP);
    if (s_dhcp_name_pcb == nullptr) {
        Serial.println(F("[DHCP] hostname sniffer raw_new failed"));
        return false;
    }
    // Bind to the SoftAP netif: only AP-side UDP is inspected (the DHCP
    // server lives on the AP interface), so STA-side traffic is untouched.
    extern struct netif netif_git[2];
    raw_bind_netif(s_dhcp_name_pcb, &netif_git[SOFTAP_IF]);
    raw_recv(s_dhcp_name_pcb, dhcpNameRecv, nullptr);
    Serial.println(F("[DHCP] hostname sniffer active (option 12, passive)"));
    return true;
}

bool DhcpNameSniffer::active()
{
    return s_dhcp_name_pcb != nullptr;
}
