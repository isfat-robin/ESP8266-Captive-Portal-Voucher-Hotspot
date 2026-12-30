/*
 * ============================================================================
 * FAMHOTSPOT — PaymentSettings  (Phase 8: payment info manager)
 * ----------------------------------------------------------------------------
 * bKash / Nagad numbers + instructions and the WhatsApp support contact,
 * stored in LittleFS at /config/payments.json and served to the portal
 * (GET /api/payment) so operators can change them without recompiling.
 *
 * Storage format (schema_version 1):
 *   {
 *     "schema_version": 1,
 *     "bkash_number": "01700000000",
 *     "bkash_instructions": "Send Money to this number, then enter your voucher code.",
 *     "nagad_number": "01800000000",
 *     "nagad_instructions": "Send Money to this number, then enter your voucher code.",
 *     "whatsapp": "+8801700000000"
 *   }
 *
 * Design notes: same as PackageManager — manual JSON (no ArduinoJson),
 * streamed atomic writes (.tmp → rename), defaults written on first boot.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

#ifndef PAYMENT_MAX_FIELD
#define PAYMENT_MAX_FIELD 96   // max length of any payment string field
#endif

struct PaymentSettings {
    char bkash_number[PAYMENT_MAX_FIELD];
    char bkash_instructions[PAYMENT_MAX_FIELD * 2];
    char nagad_number[PAYMENT_MAX_FIELD];
    char nagad_instructions[PAYMENT_MAX_FIELD * 2];
    char whatsapp[PAYMENT_MAX_FIELD];
    // Payment reference instructions (e.g. send the TrxID / screenshot on
    // WhatsApp so the administrator can verify the manual payment).
    char reference[160];
};

class PaymentManager
{
public:
    PaymentManager();

    // Load /config/payments.json or write (and load) built-in defaults.
    bool begin();

    // Read-only access for the web API.
    const PaymentSettings &settings() const { return m_settings; }

    // Replace + persist atomically. Returns false on validation failure.
    bool save(const PaymentSettings &next);

    bool fs_ok() const { return m_fs_ok; }

    static PaymentManager &instance();

private:
    bool loadFromFile();
    bool writeToFile() const;

    PaymentSettings m_settings;
    bool m_fs_ok;
};