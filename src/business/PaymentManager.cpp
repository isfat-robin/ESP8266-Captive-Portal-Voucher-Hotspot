/*
 * ============================================================================
 * FAMHOTSPOT — PaymentManager.cpp  (Phase 8)
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>

#include "business/PaymentManager.h"

#define PAYMENTS_JSON_PATH  "/config/payments.json"
#define PAYMENTS_TMP_PATH   "/config/payments.json.tmp"

PaymentManager::PaymentManager()
    : m_fs_ok(false)
{
    memset(&m_settings, 0, sizeof(m_settings));
    // Defaults (placeholder operator numbers — edit via admin UI later).
    snprintf(m_settings.bkash_number, sizeof(m_settings.bkash_number),
             "01700000000");
    snprintf(m_settings.bkash_instructions, sizeof(m_settings.bkash_instructions),
             "Send Money to this bKash number, then enter your voucher code "
             "below to start your session.");
    snprintf(m_settings.nagad_number, sizeof(m_settings.nagad_number),
             "01800000000");
    snprintf(m_settings.nagad_instructions, sizeof(m_settings.nagad_instructions),
             "Send Money to this Nagad number, then enter your voucher code "
             "below to start your session.");
    snprintf(m_settings.whatsapp, sizeof(m_settings.whatsapp),
             "+8801700000000");
    snprintf(m_settings.reference, sizeof(m_settings.reference),
             "After payment, send the TrxID and your package name on WhatsApp "
             "to receive your voucher code.");
}

PaymentManager &PaymentManager::instance()
{
    static PaymentManager s_instance;
    return s_instance;
}

bool PaymentManager::begin()
{
    m_fs_ok = LittleFS.begin();
    if (!m_fs_ok) {
        Serial.println(F("[PAYMENT] LittleFS unavailable — using defaults"));
        return false;
    }

    if (loadFromFile()) {
        Serial.println(F("[PAYMENT] payment settings loaded"));
        return true;
    }

    // First boot: persist the defaults so the file always exists.
    if (writeToFile()) {
        Serial.println(F("[PAYMENT] defaults written to /config/payments.json"));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Load — tolerant line-based reader (same style as PackageManager)
// ---------------------------------------------------------------------------

static bool extractStrField(char *line, const char *key, char *dst, size_t sz)
{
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
}

bool PaymentManager::loadFromFile()
{
    if (!LittleFS.exists(PAYMENTS_JSON_PATH)) {
        return false;
    }
    File f = LittleFS.open(PAYMENTS_JSON_PATH, "r");
    if (!f) {
        return false;
    }

    char *line = (char *)malloc(256);
    if (!line) {
        f.close();
        return false;
    }
    bool any = false;
    while (f.readBytesUntil('\n', line, 255) > 0) {
        line[255] = '\0';
        if (extractStrField(line, "\"bkash_number\"",
                            m_settings.bkash_number,
                            sizeof(m_settings.bkash_number))) any = true;
        if (extractStrField(line, "\"bkash_instructions\"",
                            m_settings.bkash_instructions,
                            sizeof(m_settings.bkash_instructions))) any = true;
        if (extractStrField(line, "\"nagad_number\"",
                            m_settings.nagad_number,
                            sizeof(m_settings.nagad_number))) any = true;
        if (extractStrField(line, "\"nagad_instructions\"",
                            m_settings.nagad_instructions,
                            sizeof(m_settings.nagad_instructions))) any = true;
        if (extractStrField(line, "\"whatsapp\"",
                            m_settings.whatsapp,
                            sizeof(m_settings.whatsapp))) any = true;
        if (extractStrField(line, "\"reference\"",
                            m_settings.reference,
                            sizeof(m_settings.reference))) any = true;
    }
    free(line);
    f.close();
    return any;
}

// ---------------------------------------------------------------------------
// Save — streamed + atomic
// ---------------------------------------------------------------------------

bool PaymentManager::writeToFile() const
{
    File tmp = LittleFS.open(PAYMENTS_TMP_PATH, "w");
    if (!tmp) {
        Serial.println(F("[PAYMENT] save: tmp open failed"));
        return false;
    }

    // JSON-escape each string field inline (quotes/backslashes only — the
    // fields are operator-entered text, control chars are rejected by save()).
    auto esc = [](const char *src, File &f) {
        for (const char *p = src; *p; ++p) {
            if (*p == '"' || *p == '\\') {
                f.print('\\');
            }
            f.print(*p);
        }
    };

    tmp.printf("{\"schema_version\":1,");
    tmp.printf("\"bkash_number\":\"");   esc(m_settings.bkash_number, tmp);
    tmp.printf("\",\"bkash_instructions\":\""); esc(m_settings.bkash_instructions, tmp);
    tmp.printf("\",\"nagad_number\":\""); esc(m_settings.nagad_number, tmp);
    tmp.printf("\",\"nagad_instructions\":\""); esc(m_settings.nagad_instructions, tmp);
    tmp.printf("\",\"whatsapp\":\"");    esc(m_settings.whatsapp, tmp);
    tmp.printf("\",\"reference\":\"");   esc(m_settings.reference, tmp);
    tmp.printf("\"}\n");
    tmp.close();

    if (LittleFS.exists(PAYMENTS_JSON_PATH)) {
        LittleFS.remove(PAYMENTS_JSON_PATH);
    }
    if (!LittleFS.rename(PAYMENTS_TMP_PATH, PAYMENTS_JSON_PATH)) {
        Serial.println(F("[PAYMENT] save: rename failed"));
        LittleFS.remove(PAYMENTS_TMP_PATH);
        return false;
    }
    return true;
}

bool PaymentManager::save(const PaymentSettings &next)
{
    // Basic validation: numbers must be non-empty; no control characters.
    auto valid = [](const char *s) {
        if (!s || !*s) return false;
        for (const char *p = s; *p; ++p) {
            if ((unsigned char)*p < 0x20) return false;
        }
        return true;
    };
    if (!valid(next.bkash_number) || !valid(next.nagad_number) ||
        !valid(next.whatsapp) || !valid(next.reference)) {
        Serial.println(F("[PAYMENT] save rejected: empty/invalid fields"));
        return false;
    }
    for (const char *p = next.bkash_instructions; *p; ++p) {
        if ((unsigned char)*p < 0x20) return false;
    }
    for (const char *p = next.nagad_instructions; *p; ++p) {
        if ((unsigned char)*p < 0x20) return false;
    }

    m_settings = next;
    return writeToFile();
}