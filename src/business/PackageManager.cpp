/*
 * ============================================================================
 * FAMHOTSPOT — Wi-Fi Hotspot Gateway
 * ----------------------------------------------------------------------------
 * PackageManager.cpp — configurable internet packages (Phase 4)
 * ----------------------------------------------------------------------------
 * See PackageManager.h. Manual JSON (no ArduinoJson), atomic .tmp->rename
 * persistence, line-based tolerant parser (bad entries are skipped, the rest
 * of the file still loads).
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>

#include "business/PackageManager.h"

#define PACKAGES_JSON_PATH   "/config/packages.json"
#define PACKAGES_TMP_PATH    "/config/packages.json.tmp"

// ---------------------------------------------------------------------------
// Built-in defaults (only written when packages.json is missing/corrupt).
// Kept in flash (PROGMEM): 3 x sizeof(PackageDef) = 444 B saved from DRAM.
// applyDefaults() copies them with memcpy_P(); never dereference the array
// directly as RAM.
const PackageDef PackageManager::defaultPackages[PackageManager::DEFAULT_COUNT] PROGMEM = {
    { 1, "Basic",    120,  10,
      "2 hours of internet access",
      "Pay Tk 10 via bKash/Nagad, get voucher on WhatsApp." },
    { 2, "Standard", 360,  25,
      "6 hours of internet access",
      "Pay Tk 25 via bKash/Nagad, get voucher on WhatsApp." },
    { 3, "Premium",  1440, 50,
      "24 hours of internet access",
      "Pay Tk 50 via bKash/Nagad, get voucher on WhatsApp." },
};

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

PackageManager::PackageManager()
    : m_count(0)
    , m_fs_ok(false)
{
    memset(m_table, 0, sizeof(m_table));
}

PackageManager::~PackageManager()
{
}

PackageManager &PackageManager::instance()
{
    static PackageManager s_instance;
    return s_instance;
}

bool PackageManager::begin()
{
    // LittleFS is mounted earlier by Config::load(); begin() is idempotent.
    m_fs_ok = LittleFS.begin();
    if (!m_fs_ok) {
        Serial.println(F("[PACKAGES] LittleFS unavailable — using built-in defaults"));
        applyDefaults();
        return false;
    }

    if (loadFromFile() && m_count > 0) {
        Serial.printf("[PACKAGES] Loaded %lu packages from %s\n",
                      (unsigned long)m_count, PACKAGES_JSON_PATH);
        return true;
    }

    // Missing / unreadable / empty file → persist defaults so the store exists.
    Serial.println(F("[PACKAGES] No package file found — writing defaults"));
    applyDefaults();
    if (!writeToFile(PACKAGES_JSON_PATH, m_table, m_count)) {
        Serial.println(F("[PACKAGES] WARNING: could not persist default packages"));
    } else {
        Serial.printf("[PACKAGES] Defaults written to %s\n", PACKAGES_JSON_PATH);
    }
    return m_fs_ok;
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

const PackageDef *PackageManager::getById(uint8_t id) const
{
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].id == id) {
            return &m_table[i];
        }
    }
    return nullptr;
}

const PackageDef *PackageManager::entryAt(uint32_t index) const
{
    if (index >= m_count) {
        return nullptr;
    }
    return &m_table[index];
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

void PackageManager::applyDefaults()
{
    m_count = 0;
    for (uint8_t i = 0; i < DEFAULT_COUNT && i < PACKAGE_MAX_PACKAGES; ++i) {
        memcpy_P(&m_table[m_count++], &defaultPackages[i], sizeof(PackageDef));
    }
}

bool PackageManager::writeToFile(const char *path, const PackageDef *pkgs,
                                 uint32_t n) const
{
    // Build + write the document by STREAMING it straight into the tmp file
    // (no multi-KB static buffer), then swap atomically:
    //   1) write <path>.tmp
    //   2) remove stale target (if any)
    //   3) rename tmp -> target
    const char *tmp = PACKAGES_TMP_PATH;
    {
        File f = LittleFS.open(tmp, "w");
        if (!f) {
            Serial.println(F("[PACKAGES] save: tmp open failed"));
            return false;
        }
        f.printf("{\n  \"schema_version\": 1,\n  \"packages\": [\n");
        for (uint32_t i = 0; i < n; ++i) {
            // save() already rejected control characters, quotes and
            // backslashes, so the fields can be written verbatim.
            f.printf("    {\"id\":%u,\"name\":\"%s\",\"ttl_minutes\":%lu,"
                     "\"price_taka\":%u,\"description\":\"%s\","
                     "\"instructions\":\"%s\"}%s\n",
                     pkgs[i].id, pkgs[i].name,
                     (unsigned long)pkgs[i].ttl_minutes,
                     (unsigned)pkgs[i].price_taka,
                     pkgs[i].description, pkgs[i].instructions,
                     (i + 1 < n) ? "," : "");
        }
        f.printf("  ]\n}\n");
        f.close();
    }

    if (LittleFS.exists(path)) {
        LittleFS.remove(path);
    }
    if (!LittleFS.rename(tmp, path)) {
        Serial.println(F("[PACKAGES] save: rename failed"));
        LittleFS.remove(tmp);
        return false;
    }
    return true;
}

bool PackageManager::save(const PackageDef *newPkgs, uint32_t count)
{
    if (!newPkgs || count == 0 || count > PACKAGE_MAX_PACKAGES) {
        return false;
    }

    // Validate + copy into the RAM table first.
    auto validText = [](const char *s, bool required) {
        if (!s) return false;
        if (required && s[0] == '\0') return false;
        for (const char *p = s; *p; ++p) {
            const unsigned char c = (unsigned char)*p;
            if (c < 0x20 || c == '"' || c == '\\') return false;
        }
        return true;
    };
    // Validate in place (no stack copy of the 8-entry table: 1.1 KB of stack
    // + the caller's handler frame overflowed the 4 KB cont stack), then
    // persist and commit to the RAM table only after the write succeeded.
    for (uint32_t i = 0; i < count; ++i) {
        if (newPkgs[i].id == 0 || newPkgs[i].id > 250) {
            return false;
        }
        if (strlen(newPkgs[i].name) == 0 || strlen(newPkgs[i].name) >= 32) {
            return false;
        }
        if (strlen(newPkgs[i].description) >= sizeof(newPkgs[i].description) ||
            strlen(newPkgs[i].instructions) >= sizeof(newPkgs[i].instructions)) {
            return false;   // byte limits: 39 / 63 (field buffers are 40 / 64)
        }
        if (!validText(newPkgs[i].name, true) ||
            !validText(newPkgs[i].description, false) ||
            !validText(newPkgs[i].instructions, false)) {
            return false;
        }
        // ttl_minutes == 0 means UNLIMITED; otherwise up to 10 years.
        if (newPkgs[i].ttl_minutes > PACKAGE_TTL_MINUTES_MAX) {
            return false;
        }
        if (newPkgs[i].price_taka == 0 || newPkgs[i].price_taka > 65535) {
            return false;
        }
    }

    if (!m_fs_ok || !writeToFile(PACKAGES_JSON_PATH, newPkgs, count)) {
        return false;
    }

    memcpy(m_table, newPkgs, sizeof(PackageDef) * count);
    m_count = count;
    Serial.printf("[PACKAGES] Saved %lu packages to %s\n",
                  (unsigned long)count, PACKAGES_JSON_PATH);
    return true;
}

// ---------------------------------------------------------------------------
// Loading (tolerant line-based parser — no ArduinoJson)
// ---------------------------------------------------------------------------

// Parse one "    {\"id\":1,\"name\":\"Basic\",...}," style line.
bool PackageManager::parseLine(char *line, PackageDef &out)
{
    PackageDef parsed;
    memset(&parsed, 0, sizeof(parsed));

    // Field order is fixed by writeToFile(): id, name, ttl_minutes,
    // price_taka. Pull each value with a targeted scan so the parser is
    // order-tolerant.
    auto extractNum = [&](const char *key, uint32_t &dst) -> bool {
        char *k = strstr(line, key);
        if (!k) return false;
        k = strchr(k + strlen(key), ':');
        if (!k) return false;
        dst = (uint32_t)strtoul(k + 1, nullptr, 10);
        return true;
    };
    auto extractStr = [&](const char *key, char *dst, size_t sz) -> bool {
        char *k = strstr(line, key);
        if (!k) return false;
        k = strchr(k + strlen(key), ':');
        if (!k) return false;
        char *q1 = strchr(k + 1, '"');
        if (!q1) return false;
        char *q2 = strchr(q1 + 1, '"');
        if (!q2) return false;
        size_t n = (size_t)(q2 - q1 - 1);
        if (n >= sz) n = sz - 1;
        memcpy(dst, q1 + 1, n);
        dst[n] = '\0';
        return true;
    };

    uint32_t num = 0;
    if (!extractNum("\"id\"", num) || num == 0 || num > 250) {
        return false;
    }
    parsed.id = (uint8_t)num;

    if (!extractStr("\"name\"", parsed.name, sizeof(parsed.name))) {
        return false;
    }
    if (!extractNum("\"ttl_minutes\"", num) || num > PACKAGE_TTL_MINUTES_MAX) {
        return false;
    }
    parsed.ttl_minutes = num;

    if (!extractNum("\"price_taka\"", num) || num == 0 || num > 65535) {
        return false;
    }
    parsed.price_taka = (uint16_t)num;

    // Optional portal texts (absent in older files → empty).
    extractStr("\"description\"", parsed.description,
               sizeof(parsed.description));
    extractStr("\"instructions\"", parsed.instructions,
               sizeof(parsed.instructions));

    out = parsed;
    return true;
}

bool PackageManager::loadFromFile()
{
    if (!LittleFS.exists(PACKAGES_JSON_PATH)) {
        return false;
    }

    File f = LittleFS.open(PACKAGES_JSON_PATH, "r");
    if (!f) {
        Serial.println(F("[PACKAGES] open failed"));
        return false;
    }

    m_count = 0;
    // Heap line buffer: UTF-8 (Bengali) fields can make a package line >500 B.
    char *line = (char *)malloc(1024);
    if (!line) {
        f.close();
        return false;
    }
    while (f.readBytesUntil('\n', line, 1023) > 0) {
        line[1023] = '\0';
        if (strstr(line, "\"packages\"")) {
            continue; // container line
        }
        if (!strstr(line, "\"id\"")) {
            continue;
        }
        PackageDef entry;
        if (parseLine(line, entry)) {
            // Skip duplicate IDs (last one wins is fine, but keep it simple).
            bool dup = false;
            for (uint32_t i = 0; i < m_count; ++i) {
                if (m_table[i].id == entry.id) { dup = true; break; }
            }
            if (!dup && m_count < PACKAGE_MAX_PACKAGES) {
                m_table[m_count++] = entry;
            }
        }
        // Malformed lines are skipped silently — the rest still loads.
    }
    free(line);
    f.close();
    return m_count > 0;
}