/*
 * ============================================================================
 * FAMHOTSPOT — Config.cpp
 * ----------------------------------------------------------------------------
 * Persistent network settings in /config/network.json.
 *
 * File format: line-based key=value text followed by a final crc32=XXXXXXXX
 * line. Two layouts are accepted:
 *   • legacy 13-key format (sta_ssid..clock_policy + ap_ip_octet/dhcp_start/
 *     dhcp_end last octets) — migrated in memory to full 203.0.113.x IPs
 *     (the legacy range those files were written for);
 *   • current format with full ap_ip/ap_gw/ap_mask/dhcp_start_ip/dhcp_end_ip,
 *     sta_* static-IP fields and language.
 * Factory defaults (no file / factory reset): 192.168.4.1/24, pool
 * 192.168.4.100-.200 (see config.h).
 * Atomic save: build in a transient heap buffer, write .tmp, verify, keep
 * the previous file as network.json.bak, then rename.
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>

#include "core/Config.h"
#include "net/NetworkManager.h"
#include "../config.h"

static const char *CONFIG_FILE_BAK = CONFIG_FILE_PATH ".bak";

// ---------------------------------------------------------------------------
// IPv4 helpers
// ---------------------------------------------------------------------------
bool ip4FromString(const char *s, uint8_t out[4])
{
    if (!s || !out) return false;
    while (*s == ' ' || *s == '\t') ++s;
    int a = -1, b = -1, c = -1, d = -1;
    char tail = 0;
    if (sscanf(s, "%d.%d.%d.%d%c", &a, &b, &c, &d, &tail) != 4) {
        return false;
    }
    if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 ||
        d < 0 || d > 255) {
        return false;
    }
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
    return true;
}

void ip4ToString(const uint8_t in[4], char out[16])
{
    if (!out) return;
    if (!in) {
        out[0] = '\0';
        return;
    }
    snprintf(out, 16, "%u.%u.%u.%u", (unsigned)in[0], (unsigned)in[1],
             (unsigned)in[2], (unsigned)in[3]);
}

static uint32_t ip4Word(const uint8_t ip[4])
{
    return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
           ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];
}

bool ip4MaskValid(const uint8_t mask[4])
{
    if (!mask) return false;
    const uint32_t m = ip4Word(mask);
    if (m == 0) return false;
    const uint32_t inv = ~m;
    if ((inv & (inv + 1UL)) != 0) return false;   // non-contiguous ones
    if (inv < 3UL) return false;                 // need >= 2 host bits
    return true;
}

bool ip4InSubnet(const uint8_t ip[4], const uint8_t net[4], const uint8_t mask[4])
{
    if (!ip || !net || !mask) return false;
    for (int i = 0; i < 4; ++i) {
        if ((ip[i] & mask[i]) != (net[i] & mask[i])) return false;
    }
    return true;
}

static void ip4NetworkBroadcast(const uint8_t ip[4], const uint8_t mask[4],
                                uint8_t net[4], uint8_t bcast[4])
{
    for (int i = 0; i < 4; ++i) {
        net[i] = ip[i] & mask[i];
        bcast[i] = net[i] | (uint8_t)~mask[i];
    }
}

bool ip4IsPublicRange(const uint8_t ip[4])
{
    if (!ip) return false;
    const uint8_t a = ip[0], b = ip[1];
    if (a == 0 || a == 10 || a == 127) return false;
    if (a >= 224) return false;                        // multicast/reserved
    if (a == 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a == 169 && b == 254) return false;            // link-local
    if (a == 172 && b >= 16 && b <= 31) return false;  // RFC1918
    if (a == 192 && b == 168) return false;            // RFC1918
    if (a == 192 && b == 0 && ip[2] == 0) return false;
    if (a == 198 && (b == 18 || b == 19)) return false;
    return true;
}

// ---------------------------------------------------------------------------
// App language (runtime, shared with WebPortal / AdminApi)
// ---------------------------------------------------------------------------
static char s_app_lang[4] = "en";

void setAppLanguage(const char *lang)
{
    if (lang && strcmp(lang, "bn") == 0) {
        snprintf(s_app_lang, sizeof(s_app_lang), "bn");
    } else {
        snprintf(s_app_lang, sizeof(s_app_lang), "en");
    }
}

const char *appLanguage()
{
    return s_app_lang;
}

// ---------------------------------------------------------------------------
// Runtime hotspot mode (open AP = voucher mode, WPA2 = password mode)
// ---------------------------------------------------------------------------
static bool s_runtime_open_ap = true;

void setRuntimeOpenAp(bool open)
{
    s_runtime_open_ap = open;
}

bool runtimeOpenAp()
{
    return s_runtime_open_ap;
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------
static bool ip4Unspecified(const uint8_t ip[4])
{
    return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
}

static bool fail(char *err, size_t cap, const char *msg)
{
    if (err && cap) snprintf(err, cap, "%s", msg);
    return false;
}

bool networkSettingsValidate(const NetworkSettings &s, char *err, size_t err_cap)
{
    if (err && err_cap) err[0] = '\0';

    // --- SoftAP LAN ---------------------------------------------------------
    if (!ip4MaskValid(s.ap_mask)) {
        return fail(err, err_cap, "Hotspot subnet mask is invalid (e.g. 255.255.255.0)");
    }
    if (ip4Unspecified(s.ap_ip) || s.ap_ip[0] == 127 || s.ap_ip[0] >= 224) {
        return fail(err, err_cap, "Hotspot IP is invalid");
    }
    uint8_t net[4], bcast[4];
    ip4NetworkBroadcast(s.ap_ip, s.ap_mask, net, bcast);
    if (memcmp(s.ap_ip, net, 4) == 0 || memcmp(s.ap_ip, bcast, 4) == 0) {
        return fail(err, err_cap, "Hotspot IP cannot be the network or broadcast address");
    }
    if (memcmp(s.ap_gw, s.ap_ip, 4) != 0) {
        return fail(err, err_cap, "Hotspot gateway must equal the hotspot IP (NAT/ARP requirement)");
    }
    if (!ip4InSubnet(s.ap_gw, s.ap_ip, s.ap_mask)) {
        return fail(err, err_cap, "Hotspot gateway is outside the hotspot subnet");
    }
    if (!ip4InSubnet(s.dhcp_start_ip, s.ap_ip, s.ap_mask) ||
        !ip4InSubnet(s.dhcp_end_ip, s.ap_ip, s.ap_mask)) {
        return fail(err, err_cap, "DHCP pool must be inside the hotspot subnet");
    }
    if (memcmp(s.dhcp_start_ip, net, 4) == 0 || memcmp(s.dhcp_end_ip, bcast, 4) == 0 ||
        memcmp(s.dhcp_start_ip, bcast, 4) == 0 || memcmp(s.dhcp_end_ip, net, 4) == 0) {
        return fail(err, err_cap, "DHCP pool cannot include network/broadcast addresses");
    }
    const uint32_t ds = ip4Word(s.dhcp_start_ip);
    const uint32_t de = ip4Word(s.dhcp_end_ip);
    if (ds >= de) {
        return fail(err, err_cap, "DHCP pool start must be less than pool end");
    }
    if ((de - ds) > 100UL) {
        return fail(err, err_cap, "DHCP pool span must be <= 100 addresses (SDK limit)");
    }
    const uint32_t apw = ip4Word(s.ap_ip);
    if (apw >= ds && apw <= de) {
        return fail(err, err_cap, "Hotspot IP must be outside the DHCP pool range");
    }
    if (ip4Word(s.ap_gw) >= ds && ip4Word(s.ap_gw) <= de) {
        return fail(err, err_cap, "Hotspot gateway must be outside the DHCP pool range");
    }

    // --- STA static IP (optional) ------------------------------------------
    if (s.sta_static) {
        if (!ip4MaskValid(s.sta_mask)) {
            return fail(err, err_cap, "Upstream static subnet mask is invalid");
        }
        if (ip4Unspecified(s.sta_ip) || s.sta_ip[0] == 127 || s.sta_ip[0] >= 224) {
            return fail(err, err_cap, "Upstream static IP is invalid");
        }
        uint8_t snet[4], sbcast[4];
        ip4NetworkBroadcast(s.sta_ip, s.sta_mask, snet, sbcast);
        if (memcmp(s.sta_ip, snet, 4) == 0 || memcmp(s.sta_ip, sbcast, 4) == 0) {
            return fail(err, err_cap, "Upstream static IP cannot be the network or broadcast address");
        }
        if (ip4Unspecified(s.sta_gw) || !ip4InSubnet(s.sta_gw, s.sta_ip, s.sta_mask)) {
            return fail(err, err_cap, "Upstream static gateway must be inside the same subnet");
        }
        if (memcmp(s.sta_gw, s.sta_ip, 4) == 0) {
            return fail(err, err_cap, "Upstream static gateway cannot equal the static IP");
        }
        if (!ip4Unspecified(s.sta_dns) && (s.sta_dns[0] == 127 || s.sta_dns[0] >= 224)) {
            return fail(err, err_cap, "Upstream static DNS is invalid (use 0.0.0.0 = gateway)");
        }
    }

    // --- language -----------------------------------------------------------
    if (s.language[0] != '\0' && strcmp(s.language, "en") != 0 &&
        strcmp(s.language, "bn") != 0) {
        return fail(err, err_cap, "Language must be en or bn");
    }
    return true;
}

// ---------------------------------------------------------------------------
// Integrity helpers
// ---------------------------------------------------------------------------
static uint32_t cfg_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFUL;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (uint8_t b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0xEDB88320UL & (uint32_t)(-(int32_t)(crc & 1)));
        }
    }
    return ~crc;
}

static bool cfg_ascii_printable(const char *s)
{
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p < 0x20 || *p > 0x7E) return false;
    }
    return true;
}

static void cfgDefaults(NetworkSettings &t)
{
    memset(&t, 0, sizeof(t));
    snprintf(t.ap_ssid, sizeof(t.ap_ssid), "%s", PHASE0_AP_SSID);
    snprintf(t.ap_psk, sizeof(t.ap_psk), "%s", PHASE0_AP_PSK);
    t.open_ap = true;
    t.ap_channel = 1;
    t.ap_max_clients = 4;
    // Factory defaults: 192.168.4.1/24, DHCP pool 192.168.4.100-.200
    // (also restored by Admin -> Settings -> Factory Reset).
    t.ap_ip[0] = DEFAULT_AP_IP_A;
    t.ap_ip[1] = DEFAULT_AP_IP_B;
    t.ap_ip[2] = DEFAULT_AP_IP_C;
    t.ap_ip[3] = DEFAULT_AP_IP_D;
    t.ap_gw[0] = DEFAULT_AP_IP_A;
    t.ap_gw[1] = DEFAULT_AP_IP_B;
    t.ap_gw[2] = DEFAULT_AP_IP_C;
    t.ap_gw[3] = DEFAULT_AP_IP_D;
    t.ap_mask[0] = 255;
    t.ap_mask[1] = 255;
    t.ap_mask[2] = 255;
    t.ap_mask[3] = 0;
    t.dhcp_start_ip[0] = DEFAULT_AP_IP_A;
    t.dhcp_start_ip[1] = DEFAULT_AP_IP_B;
    t.dhcp_start_ip[2] = DEFAULT_AP_IP_C;
    t.dhcp_start_ip[3] = DEFAULT_DHCP_START;
    t.dhcp_end_ip[0] = DEFAULT_AP_IP_A;
    t.dhcp_end_ip[1] = DEFAULT_AP_IP_B;
    t.dhcp_end_ip[2] = DEFAULT_AP_IP_C;
    t.dhcp_end_ip[3] = DEFAULT_DHCP_END;
    t.hotspot_enabled = true;
    t.auto_connect = true;
    t.clock_deny = false;
    t.sta_static = false;
    snprintf(t.language, sizeof(t.language), "en");
}

// Parse the file into out. Accepts legacy 13-key files as well as the full
// current format; requires a valid CRC32.
static bool cfg_parse(const char *buf, NetworkSettings &out)
{
    const char *crc_line = strstr(buf, "crc32=");
    if (!crc_line) return false;
    if (crc_line != buf && crc_line[-1] != '\n') return false;
    const uint32_t want = (uint32_t)strtoul(crc_line + 6, nullptr, 16);
    const uint32_t got = cfg_crc32((const uint8_t *)buf,
                                   (size_t)(crc_line - buf));
    if (want != got) {
        Serial.println(F("[CONFIG] checksum mismatch — file corrupt"));
        return false;
    }

    NetworkSettings t;
    cfgDefaults(t);

    uint16_t oldSeen = 0;
    uint8_t newSeen = 0;
    char line[160];
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (n >= sizeof(line)) return false;
        memcpy(line, p, n);
        line[n] = '\0';
        p = nl ? nl + 1 : p + n;
        if (n > 0 && line[n - 1] == '\r') line[n - 1] = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *key = line;
        const char *val = eq + 1;

        auto validBool = [](const char *v) {
            return strcmp(v, "1") == 0 || strcmp(v, "0") == 0;
        };
        auto validNum = [](const char *v, long lo, long hi, long &res) {
            if (!v[0]) return false;
            char *end = nullptr;
            long x = strtol(v, &end, 10);
            if (!end || *end || x < lo || x > hi) return false;
            res = x;
            return true;
        };
        auto parseIp = [](const char *v, uint8_t dst[4]) {
            return ip4FromString(v, dst);
        };

        if (strcmp(key, "sta_ssid") == 0) {
            if (!cfg_ascii_printable(val) || strlen(val) >= 64) return false;
            snprintf(t.sta_ssid, sizeof(t.sta_ssid), "%s", val);
            oldSeen |= 1u << 0;
        } else if (strcmp(key, "sta_psk") == 0) {
            if (!cfg_ascii_printable(val) || strlen(val) >= 64) return false;
            snprintf(t.sta_psk, sizeof(t.sta_psk), "%s", val);
            oldSeen |= 1u << 1;
        } else if (strcmp(key, "ap_ssid") == 0) {
            if (!cfg_ascii_printable(val) || val[0] == '\0' || strlen(val) >= 32)
                return false;
            snprintf(t.ap_ssid, sizeof(t.ap_ssid), "%s", val);
            oldSeen |= 1u << 2;
        } else if (strcmp(key, "ap_psk") == 0) {
            if (!cfg_ascii_printable(val) || strlen(val) >= 32) return false;
            snprintf(t.ap_psk, sizeof(t.ap_psk), "%s", val);
            oldSeen |= 1u << 3;
        } else if (strcmp(key, "open_ap") == 0) {
            if (!validBool(val)) return false;
            t.open_ap = (val[0] == '1');
            oldSeen |= 1u << 4;
        } else if (strcmp(key, "ap_channel") == 0) {
            long v;
            if (!validNum(val, 1, 13, v)) return false;
            t.ap_channel = (uint8_t)v;
            oldSeen |= 1u << 5;
        } else if (strcmp(key, "ap_max_clients") == 0) {
            long v;
            if (!validNum(val, 1, 4, v)) return false;
            t.ap_max_clients = (uint8_t)v;
            oldSeen |= 1u << 6;
        } else if (strcmp(key, "hotspot_enabled") == 0) {
            if (!validBool(val)) return false;
            t.hotspot_enabled = (val[0] == '1');
            oldSeen |= 1u << 10;
        } else if (strcmp(key, "auto_connect") == 0) {
            if (!validBool(val)) return false;
            t.auto_connect = (val[0] == '1');
            oldSeen |= 1u << 11;
        } else if (strcmp(key, "clock_policy") == 0) {
            if (strcmp(val, "deny") == 0) t.clock_deny = true;
            else if (strcmp(val, "allow") == 0) t.clock_deny = false;
            else return false;
            oldSeen |= 1u << 12;
        } else if (strcmp(key, "ap_ip_octet") == 0) {
            long v;
            if (!validNum(val, 1, 253, v)) return false;
            t.ap_ip[0] = AP_IP_A; t.ap_ip[1] = AP_IP_B;
            t.ap_ip[2] = AP_IP_C; t.ap_ip[3] = (uint8_t)v;
            t.ap_gw[0] = AP_IP_A; t.ap_gw[1] = AP_IP_B;
            t.ap_gw[2] = AP_IP_C; t.ap_gw[3] = (uint8_t)v;
            oldSeen |= 1u << 7;
        } else if (strcmp(key, "dhcp_start") == 0) {
            long v;
            if (!validNum(val, 2, 254, v)) return false;
            t.dhcp_start_ip[0] = AP_IP_A; t.dhcp_start_ip[1] = AP_IP_B;
            t.dhcp_start_ip[2] = AP_IP_C; t.dhcp_start_ip[3] = (uint8_t)v;
            oldSeen |= 1u << 8;
        } else if (strcmp(key, "dhcp_end") == 0) {
            long v;
            if (!validNum(val, 2, 254, v)) return false;
            t.dhcp_end_ip[0] = AP_IP_A; t.dhcp_end_ip[1] = AP_IP_B;
            t.dhcp_end_ip[2] = AP_IP_C; t.dhcp_end_ip[3] = (uint8_t)v;
            oldSeen |= 1u << 9;
        } else if (strcmp(key, "ap_ip") == 0) {
            if (!parseIp(val, t.ap_ip)) return false;
            newSeen |= 1u << 0;
        } else if (strcmp(key, "ap_gw") == 0) {
            if (!parseIp(val, t.ap_gw)) return false;
            newSeen |= 1u << 1;
        } else if (strcmp(key, "ap_mask") == 0) {
            if (!parseIp(val, t.ap_mask)) return false;
            newSeen |= 1u << 2;
        } else if (strcmp(key, "dhcp_start_ip") == 0) {
            if (!parseIp(val, t.dhcp_start_ip)) return false;
            newSeen |= 1u << 3;
        } else if (strcmp(key, "dhcp_end_ip") == 0) {
            if (!parseIp(val, t.dhcp_end_ip)) return false;
            newSeen |= 1u << 4;
        } else if (strcmp(key, "sta_static") == 0) {
            if (!validBool(val)) return false;
            t.sta_static = (val[0] == '1');
        } else if (strcmp(key, "sta_ip") == 0) {
            if (!parseIp(val, t.sta_ip)) return false;
        } else if (strcmp(key, "sta_gw") == 0) {
            if (!parseIp(val, t.sta_gw)) return false;
        } else if (strcmp(key, "sta_mask") == 0) {
            if (!parseIp(val, t.sta_mask)) return false;
        } else if (strcmp(key, "sta_dns") == 0) {
            if (!parseIp(val, t.sta_dns)) return false;
        } else if (strcmp(key, "language") == 0) {
            if (strcmp(val, "en") == 0 || strcmp(val, "bn") == 0) {
                snprintf(t.language, sizeof(t.language), "%s", val);
            } else {
                return false;
            }
        }
    }

    // Keys shared by both layouts (all except the three legacy IP/pool keys).
    const uint16_t coreMask = 0x1FFF & (uint16_t)~((1u << 7) | (1u << 8) | (1u << 9));
    if ((oldSeen & coreMask) != coreMask) {
        Serial.printf("[CONFIG] missing keys (old=0x%04X new=0x%02X)\n",
                      (unsigned)oldSeen, (unsigned)newSeen);
        return false;
    }
    if (newSeen != 0) {
        if ((newSeen & 0x1F) != 0x1F) {
            Serial.println(F("[CONFIG] incomplete IP/pool fields — invalid config"));
            return false;
        }
    } else {
        // Legacy 13-key format: every one of the original keys is required.
        if (oldSeen != 0x1FFF) {
            Serial.printf("[CONFIG] legacy file missing keys (mask=0x%04X)\n",
                          (unsigned)oldSeen);
            return false;
        }
    }
    char err[80];
    if (!networkSettingsValidate(t, err, sizeof(err))) {
        Serial.printf("[CONFIG] validation failed: %s\n", err);
        return false;
    }
    out = t;
    return true;
}

Config::Config()
{
    cfgDefaults(settings);
}

bool Config::load()
{
    if (!LittleFS.begin()) {
        Serial.println(F("[CONFIG] LittleFS mount failed — using defaults"));
        m_fs_ok = false;
        return false;
    }
    m_fs_ok = true;

    for (uint8_t attempt = 0; attempt < 2; ++attempt) {
        const char *path = (attempt == 0) ? CONFIG_FILE_PATH : CONFIG_FILE_BAK;
        if (!LittleFS.exists(path)) {
            continue;
        }
        File f = LittleFS.open(path, "r");
        if (!f) {
            if (attempt == 0) {
                Serial.println(F("[CONFIG] config file open failed — trying backup"));
            }
            continue;
        }
        const size_t fsz = f.size();
        if (fsz == 0 || fsz >= 2048) {
            f.close();
            if (attempt == 0) {
                Serial.println(F("[CONFIG] primary config invalid — trying backup"));
            }
            continue;
        }
        char *buf = (char *)malloc(fsz + 1);
        if (!buf) {
            f.close();
            continue;
        }
        const size_t n = f.readBytes(buf, fsz);
        f.close();
        buf[n] = '\0';
        const bool ok = (n > 0 && cfg_parse(buf, settings));
        free(buf);
        if (ok) {
            setRuntimeOpenAp(settings.open_ap);
            Serial.printf("[CONFIG] loaded %s (%u bytes)\n", path,
                          (unsigned)n);
            if (attempt == 1) {
                save();   // promote the backup back to the primary file
            }
            return true;
        }
        if (attempt == 0) {
            Serial.println(F("[CONFIG] primary config invalid — trying backup"));
        }
    }

    Serial.println(F("[CONFIG] no valid config — using defaults"));
    return false;
}

bool Config::save() const
{
    if (!m_fs_ok) {
        return false;
    }
    if (!cfg_ascii_printable(settings.sta_ssid) ||
        !cfg_ascii_printable(settings.sta_psk) ||
        !cfg_ascii_printable(settings.ap_ssid) ||
        !cfg_ascii_printable(settings.ap_psk) ||
        settings.ap_ssid[0] == '\0' ||
        strlen(settings.ap_ssid) >= 32 ||
        strlen(settings.sta_ssid) >= 64 ||
        strlen(settings.sta_psk) >= 64 ||
        strlen(settings.ap_psk) >= 32) {
        Serial.println(F("[CONFIG] save: refusing invalid credentials"));
        return false;
    }
    char verr[80];
    if (!networkSettingsValidate(settings, verr, sizeof(verr))) {
        Serial.printf("[CONFIG] save: invalid network settings (%s)\n", verr);
        return false;
    }

    // Worst-case serialized body: 2x64-char SSID/PSK + 2x32-char AP creds +
    // 9 dotted IPv4 fields + fixed keys/footer ≈ 630 bytes; 1024 leaves margin
    // while needing 1 KB less contiguous heap than the old 2048-byte buffer
    // (2048 failed with "save: low memory" while ~3 KB was still available).
    const size_t cap = 1024;
    char *body = (char *)malloc(cap + 1);
    if (!body) {
        Serial.println(F("[CONFIG] save: low memory"));
        return false;
    }
    char ip_ap[16], ip_gw[16], ip_mask[16], ip_ds[16], ip_de[16];
    char ip_sip[16], ip_sgw[16], ip_smask[16], ip_sdns[16];
    ip4ToString(settings.ap_ip, ip_ap);
    ip4ToString(settings.ap_gw, ip_gw);
    ip4ToString(settings.ap_mask, ip_mask);
    ip4ToString(settings.dhcp_start_ip, ip_ds);
    ip4ToString(settings.dhcp_end_ip, ip_de);
    ip4ToString(settings.sta_ip, ip_sip);
    ip4ToString(settings.sta_gw, ip_sgw);
    ip4ToString(settings.sta_mask, ip_smask);
    ip4ToString(settings.sta_dns, ip_sdns);
    const char *lang = (strcmp(settings.language, "bn") == 0) ? "bn" : "en";
    int n = snprintf(body, cap + 1,
        "sta_ssid=%s\n"
        "sta_psk=%s\n"
        "ap_ssid=%s\n"
        "ap_psk=%s\n"
        "open_ap=%u\n"
        "ap_channel=%u\n"
        "ap_max_clients=%u\n"
        "ap_ip=%s\n"
        "ap_gw=%s\n"
        "ap_mask=%s\n"
        "dhcp_start_ip=%s\n"
        "dhcp_end_ip=%s\n"
        "sta_static=%u\n"
        "sta_ip=%s\n"
        "sta_gw=%s\n"
        "sta_mask=%s\n"
        "sta_dns=%s\n"
        "hotspot_enabled=%u\n"
        "auto_connect=%u\n"
        "clock_policy=%s\n"
        "language=%s\n",
        settings.sta_ssid, settings.sta_psk, settings.ap_ssid,
        settings.ap_psk, settings.open_ap ? 1u : 0u,
        (unsigned)settings.ap_channel, (unsigned)settings.ap_max_clients,
        ip_ap, ip_gw, ip_mask, ip_ds, ip_de,
        settings.sta_static ? 1u : 0u,
        ip_sip, ip_sgw, ip_smask, ip_sdns,
        settings.hotspot_enabled ? 1u : 0u,
        settings.auto_connect ? 1u : 0u,
        settings.clock_deny ? "deny" : "allow", lang);
    if (n <= 0 || n >= (int)cap - 16) {
        free(body);
        Serial.println(F("[CONFIG] save: content invalid/too long"));
        return false;
    }
    const uint32_t crc = cfg_crc32((const uint8_t *)body, (size_t)n);
    n += snprintf(body + n, cap + 1 - (size_t)n, "crc32=%08lX\n",
                  (unsigned long)crc);
    if (n <= 0 || (size_t)n > cap) {
        free(body);
        Serial.println(F("[CONFIG] save: content invalid/too long"));
        return false;
    }

    const char *tmp = CONFIG_FILE_PATH ".tmp";
    bool wrote_ok = false;
    {
        File f = LittleFS.open(tmp, "w");
        if (f) {
            const size_t wrote = f.write((const uint8_t *)body, (size_t)n);
            f.close();
            wrote_ok = (wrote == (size_t)n);
        }
        if (!wrote_ok) {
            Serial.println(F("[CONFIG] save: write failed"));
            free(body);
            LittleFS.remove(tmp);
            return false;
        }
    }
    {
        bool same = false;
        File v = LittleFS.open(tmp, "r");
        if (v) {
            char chunk[96];
            size_t off = 0;
            same = true;
            while (off < (size_t)n) {
                size_t want = (size_t)n - off;
                if (want > sizeof(chunk)) want = sizeof(chunk);
                const size_t rn = v.readBytes(chunk, want);
                if (rn != want || memcmp(chunk, body + off, want) != 0) {
                    same = false;
                    break;
                }
                off += want;
            }
            v.close();
        }
        if (!same) {
            Serial.println(F("[CONFIG] save: verify failed"));
            free(body);
            LittleFS.remove(tmp);
            return false;
        }
    }
    free(body);
    if (LittleFS.exists(CONFIG_FILE_PATH)) {
        if (LittleFS.exists(CONFIG_FILE_BAK)) {
            LittleFS.remove(CONFIG_FILE_BAK);
        }
        LittleFS.rename(CONFIG_FILE_PATH, CONFIG_FILE_BAK);
    }
    if (!LittleFS.rename(tmp, CONFIG_FILE_PATH)) {
        Serial.println(F("[CONFIG] save: rename failed"));
        LittleFS.remove(tmp);
        if (!LittleFS.exists(CONFIG_FILE_PATH) &&
            LittleFS.exists(CONFIG_FILE_BAK)) {
            LittleFS.rename(CONFIG_FILE_BAK, CONFIG_FILE_PATH);
        }
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Setters / apply
// ---------------------------------------------------------------------------

void Config::set_sta(const char *ssid, const char *psk)
{
    snprintf(settings.sta_ssid, sizeof(settings.sta_ssid), "%s",
             ssid ? ssid : "");
    snprintf(settings.sta_psk, sizeof(settings.sta_psk), "%s",
             psk ? psk : "");
}

void Config::set_ap(const char *ssid, const char *psk, bool open_flag)
{
    snprintf(settings.ap_ssid, sizeof(settings.ap_ssid), "%s",
             ssid ? ssid : "");
    snprintf(settings.ap_psk, sizeof(settings.ap_psk), "%s",
             psk ? psk : "");
    settings.open_ap = open_flag;
    setRuntimeOpenAp(open_flag);
}

void Config::set_ap_options(uint8_t channel, uint8_t max_clients)
{
    if (channel >= 1 && channel <= 13) settings.ap_channel = channel;
    if (max_clients >= 1 && max_clients <= 4) settings.ap_max_clients = max_clients;
}

void Config::set_ap_network(const uint8_t ip[4], const uint8_t gw[4],
                            const uint8_t mask[4])
{
    if (ip) memcpy(settings.ap_ip, ip, 4);
    if (gw) memcpy(settings.ap_gw, gw, 4);
    if (mask) memcpy(settings.ap_mask, mask, 4);
}

void Config::set_dhcp_pool(const uint8_t start_ip[4], const uint8_t end_ip[4])
{
    if (start_ip) memcpy(settings.dhcp_start_ip, start_ip, 4);
    if (end_ip) memcpy(settings.dhcp_end_ip, end_ip, 4);
}

void Config::set_sta_static(bool enabled, const uint8_t ip[4],
                            const uint8_t gw[4], const uint8_t mask[4],
                            const uint8_t dns[4])
{
    settings.sta_static = enabled;
    memset(settings.sta_ip, 0, 4);
    memset(settings.sta_gw, 0, 4);
    memset(settings.sta_mask, 0, 4);
    memset(settings.sta_dns, 0, 4);
    if (ip) memcpy(settings.sta_ip, ip, 4);
    if (gw) memcpy(settings.sta_gw, gw, 4);
    if (mask) memcpy(settings.sta_mask, mask, 4);
    if (dns) memcpy(settings.sta_dns, dns, 4);
}

void Config::set_hotspot(bool enabled)
{
    settings.hotspot_enabled = enabled;
}

void Config::set_clock_policy(bool deny)
{
    settings.clock_deny = deny;
}

void Config::set_auto_connect(bool enabled)
{
    settings.auto_connect = enabled;
}

void Config::set_language(const char *lang)
{
    const char *v = (lang && strcmp(lang, "bn") == 0) ? "bn" : "en";
    snprintf(settings.language, sizeof(settings.language), "%s", v);
    setAppLanguage(v);
}

bool Config::applyToNetworkManager(NetworkManager &nm) const
{
    nm.set_sta_credentials(settings.sta_ssid, settings.sta_psk);
    nm.set_ap_credentials(settings.ap_ssid, settings.ap_psk, settings.open_ap);
    nm.set_ap_options(settings.ap_channel, settings.ap_max_clients);
    nm.set_ap_network(settings.ap_ip, settings.ap_gw, settings.ap_mask);
    nm.set_dhcp_pool(settings.dhcp_start_ip, settings.dhcp_end_ip);
    nm.set_sta_static(settings.sta_static, settings.sta_ip, settings.sta_gw,
                      settings.sta_mask, settings.sta_dns);
    nm.set_hotspot_enabled(settings.hotspot_enabled);
    nm.set_auto_connect(settings.auto_connect);
    return true;
}
