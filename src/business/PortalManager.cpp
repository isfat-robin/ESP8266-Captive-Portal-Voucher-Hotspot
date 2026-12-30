/*
 * ============================================================================
 * FAMHOTSPOT — PortalManager.cpp
 * ----------------------------------------------------------------------------
 * See PortalManager.h. One key per line in /config/portal.json so the loader
 * can use the same small line buffer as the other managers.
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>

#include "business/PortalManager.h"

#define PORTAL_JSON_PATH  "/config/portal.json"
#define PORTAL_TMP_PATH   "/config/portal.json.tmp"

static void setPortalDefaults(PortalSettings &s)
{
    memset(&s, 0, sizeof(s));
    snprintf(s.title, sizeof(s.title), "%s", "FAM HOTSPOT");
    snprintf(s.subtitle, sizeof(s.subtitle), "%s",
             "Secure Internet Gateway");
    snprintf(s.welcome, sizeof(s.welcome), "%s",
             "Welcome! Choose a plan or enter your voucher code below "
             "to get online.");
    snprintf(s.support, sizeof(s.support), "%s",
             "Need help? Send us a WhatsApp message and we will assist you.");
    snprintf(s.terms, sizeof(s.terms), "%s",
             "One voucher = one device session. Vouchers are single-use "
             "and non-refundable once redeemed.");
    s.custom_enabled = false;
    s.custom_label[0] = '\0';
    s.custom_url[0] = '\0';
    s.custom_desc[0] = '\0';
    s.free_trial_min = PortalManager::FREE_TRIAL_MIN_DEFAULT;
}

static bool extractNumField(char *line, const char *key, uint32_t &out)
{
    char *k = strstr(line, key);
    if (!k) return false;
    k = strchr(k + strlen(key), ':');
    if (!k) return false;
    ++k;
    while (*k == ' ' || *k == '\t') ++k;
    if (*k < '0' || *k > '9') return false;
    char *end = nullptr;
    const unsigned long v = strtoul(k, &end, 10);
    if (end == k) return false;
    out = (uint32_t)v;
    return true;
}

static bool extractBoolField(char *line, const char *key, bool &out)
{
    char *k = strstr(line, key);
    if (!k) return false;
    k = strchr(k + strlen(key), ':');
    if (!k) return false;
    ++k;
    while (*k == ' ' || *k == '\t') ++k;
    if (*k == '1' || *k == 't' || *k == 'T') { out = true; return true; }
    if (*k == '0' || *k == 'f' || *k == 'F') { out = false; return true; }
    return false;
}

PortalManager::PortalManager()
    : m_fs_ok(false)
{
    setPortalDefaults(m_settings);
}

PortalManager &PortalManager::instance()
{
    static PortalManager s_instance;
    return s_instance;
}

bool PortalManager::begin()
{
    m_fs_ok = LittleFS.begin();
    if (!m_fs_ok) {
        Serial.println(F("[PORTAL] LittleFS unavailable — using defaults"));
        return false;
    }
    if (loadFromFile()) {
        Serial.println(F("[PORTAL] portal settings loaded"));
        return true;
    }
    if (writeToFile(m_settings)) {
        Serial.println(F("[PORTAL] defaults written to /config/portal.json"));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Load — tolerant line-based reader
// ---------------------------------------------------------------------------

static bool extractStrField(char *line, const char *key, char *dst, size_t sz)
{
    char *k = strstr(line, key);
    if (!k) return false;
    k = strchr(k + strlen(key), ':');
    if (!k) return false;
    char *q1 = strchr(k + 1, '"');
    if (!q1) return false;
    // Walk to the closing quote, honouring \" and \\ escapes.
    char *p = q1 + 1;
    size_t o = 0;
    while (*p && *p != '"') {
        char c = *p;
        if (c == '\\' && p[1]) {
            ++p;
            c = *p;
            if (c == 'n') c = '\n';
        }
        if (o + 1 < sz) {
            dst[o++] = c;
        }
        ++p;
    }
    dst[o] = '\0';
    return o > 0;
}

bool PortalManager::loadFromFile()
{
    if (!LittleFS.exists(PORTAL_JSON_PATH)) {
        return false;
    }
    File f = LittleFS.open(PORTAL_JSON_PATH, "r");
    if (!f) {
        return false;
    }

    // Start from defaults so a partial/older file still yields sane texts.
    setPortalDefaults(m_settings);
    bool any = false;
    char *line = (char *)malloc(256);
    if (!line) {
        f.close();
        return false;
    }
    while (f.readBytesUntil('\n', line, 255) > 0) {
        line[255] = '\0';
        if (extractStrField(line, "\"title\"", m_settings.title,
                            sizeof(m_settings.title))) any = true;
        if (extractStrField(line, "\"subtitle\"", m_settings.subtitle,
                            sizeof(m_settings.subtitle))) any = true;
        if (extractStrField(line, "\"welcome\"", m_settings.welcome,
                            sizeof(m_settings.welcome))) any = true;
        if (extractStrField(line, "\"support\"", m_settings.support,
                            sizeof(m_settings.support))) any = true;
        if (extractStrField(line, "\"terms\"", m_settings.terms,
                            sizeof(m_settings.terms))) any = true;
        if (extractBoolField(line, "\"custom_enabled\"",
                             m_settings.custom_enabled)) any = true;
        if (extractStrField(line, "\"custom_label\"",
                            m_settings.custom_label,
                            sizeof(m_settings.custom_label))) any = true;
        if (extractStrField(line, "\"custom_url\"",
                            m_settings.custom_url,
                            sizeof(m_settings.custom_url))) any = true;
        if (extractStrField(line, "\"custom_desc\"",
                            m_settings.custom_desc,
                            sizeof(m_settings.custom_desc))) any = true;
        uint32_t ftm = 0;
        if (extractNumField(line, "\"free_trial_min\"", ftm)) {
            any = true;
            if (PortalManager::freeTrialMinutesValid(ftm)) {
                m_settings.free_trial_min = (uint16_t)ftm;
            }
        }
    }
    // Older portal.json files have no free_trial_min: the default (5) from
    // setPortalDefaults() stays in place. Guard against corrupt values.
    if (!PortalManager::freeTrialMinutesValid(m_settings.free_trial_min)) {
        m_settings.free_trial_min = PortalManager::FREE_TRIAL_MIN_DEFAULT;
    }
    free(line);
    f.close();
    return any;
}

// ---------------------------------------------------------------------------
// Save — validate, then atomic streamed write
// ---------------------------------------------------------------------------

bool PortalManager::writeToFile(const PortalSettings &s) const
{
    File tmp = LittleFS.open(PORTAL_TMP_PATH, "w");
    if (!tmp) {
        Serial.println(F("[PORTAL] save: tmp open failed"));
        return false;
    }

    auto esc = [](const char *src, File &f) {
        for (const char *p = src; *p; ++p) {
            if (*p == '"' || *p == '\\') {
                f.print('\\');
            }
            f.print(*p);
        }
    };

    // One field per line (keeps every line well under the 256 B reader).
    tmp.printf("{\"schema_version\":1,\n");
    tmp.printf("\"title\":\"");   esc(s.title, tmp);
    tmp.printf("\",\n\"subtitle\":\""); esc(s.subtitle, tmp);
    tmp.printf("\",\n\"welcome\":\"");  esc(s.welcome, tmp);
    tmp.printf("\",\n\"support\":\"");  esc(s.support, tmp);
    tmp.printf("\",\n\"terms\":\"");    esc(s.terms, tmp);
    tmp.printf("\",\n\"custom_enabled\":%s,\n\"custom_label\":\"",
               s.custom_enabled ? "true" : "false");
    esc(s.custom_label, tmp);
    tmp.printf("\",\n\"custom_url\":\"");  esc(s.custom_url, tmp);
    tmp.printf("\",\n\"custom_desc\":\""); esc(s.custom_desc, tmp);
    tmp.printf("\",\n\"free_trial_min\":%u\n}\n",
               (unsigned)s.free_trial_min);
    tmp.close();

    if (LittleFS.exists(PORTAL_JSON_PATH)) {
        LittleFS.remove(PORTAL_JSON_PATH);
    }
    if (!LittleFS.rename(PORTAL_TMP_PATH, PORTAL_JSON_PATH)) {
        Serial.println(F("[PORTAL] save: rename failed"));
        LittleFS.remove(PORTAL_TMP_PATH);
        return false;
    }
    return true;
}

bool PortalManager::save(const PortalSettings &next)
{
    // Reject control chars and quote/backslash characters: the portal renders
    // these as text (never as HTML) and the line-based JSON writer stays
    // unambiguous with plain printable text.
    auto valid = [](const char *s, bool required) {
        if (!s) return false;
        if (required && s[0] == '\0') return false;
        for (const char *p = s; *p; ++p) {
            const unsigned char c = (unsigned char)*p;
            if (c < 0x20 || c == '"' || c == '\\') return false;
        }
        return true;
    };
    if (!valid(next.title, true) || !valid(next.subtitle, false) ||
        !valid(next.welcome, false) || !valid(next.support, false) ||
        !valid(next.terms, false) || !valid(next.custom_label, false) ||
        !valid(next.custom_url, false) || !valid(next.custom_desc, false)) {
        Serial.println(F("[PORTAL] save rejected: invalid characters/empty title"));
        return false;
    }
    // Optional custom link button: when enabled, a button name and an
    // http(s) URL are required. URLs cannot contain whitespace.
    if (!PortalManager::freeTrialMinutesValid(next.free_trial_min)) {
        Serial.println(F("[PORTAL] save rejected: free trial minutes out of range"));
        return false;
    }
    if (next.custom_enabled) {
        if (next.custom_label[0] == '\0' || next.custom_url[0] == '\0') {
            Serial.println(F("[PORTAL] save rejected: custom label/url required"));
            return false;
        }
    }
    if (next.custom_url[0] != '\0') {
        for (const char *p = next.custom_url; *p; ++p) {
            if ((unsigned char)*p <= 0x20) {
                Serial.println(F("[PORTAL] save rejected: custom url has spaces"));
                return false;
            }
        }
        if (strncmp(next.custom_url, "http://", 7) != 0 &&
            strncmp(next.custom_url, "https://", 8) != 0) {
            Serial.println(F("[PORTAL] save rejected: custom url scheme"));
            return false;
        }
    }

    // Write the candidate to the temp file BEFORE touching m_settings: no
    // ~430-byte PortalSettings copy on the 4 KB cont stack, and a failed write
    // leaves the live settings unchanged.
    if (!writeToFile(next)) {
        return false;
    }
    m_settings = next;
    return true;
}
