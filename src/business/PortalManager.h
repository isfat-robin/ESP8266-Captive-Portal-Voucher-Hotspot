/*
 * ============================================================================
 * FAMHOTSPOT — PortalManager  (Captive Portal settings)
 * ----------------------------------------------------------------------------
 * Operator-editable branding / texts shown on the customer portal:
 *   • title      — hotspot name in the page header
 *   • subtitle   — tagline under the title
 *   • welcome    — welcome message banner
 *   • support    — customer support information
 *   • terms      — usage terms / fair-use note
 *   • custom_enabled / custom_label / custom_url / custom_desc
 *                  optional custom link button + description shown above
 *                  the "How to Pay" section on the portal (hidden unless
 *                  custom_enabled is true; unchecked + saved hides it)
 *
 * Stored in LittleFS at /config/portal.json (schema_version 1), written with
 * the same atomic .tmp → rename strategy as the other stores. Manual JSON,
 * line-based tolerant reader (no ArduinoJson). Editable at runtime through
 * the admin dashboard (GET/POST /admin/api/portal) and served to the captive
 * portal at GET /api/portal.
 *
 * Footprint: ~430 B static RAM, no heap in the read path.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

struct PortalSettings {
    char title[36];
    char subtitle[64];
    char welcome[104];
    char support[84];
    char terms[140];
    bool custom_enabled;
    char custom_label[96];   // custom link button text (max 95 bytes)
    char custom_url[160];    // http:// or https:// link (max 159 bytes)
    char custom_desc[150];   // description under the button (max 149 bytes)
    uint16_t free_trial_min; // free payment-trial minutes (1..120)
};

class PortalManager
{
public:
    PortalManager();

    // Load /config/portal.json or write (and load) built-in defaults.
    bool begin();

    // Read-only access for the APIs.
    const PortalSettings &settings() const { return m_settings; }

    // Validate + persist atomically. Returns false on validation failure or
    // write error (settings are left unchanged on failure).
    bool save(const PortalSettings &next);

    bool fs_ok() const { return m_fs_ok; }

    static PortalManager &instance();

    // Free payment-trial minutes: default and allowed range. Stored in
    // /config/portal.json and editable from Admin -> Captive Portal.
    static constexpr uint16_t FREE_TRIAL_MIN_DEFAULT = 5;
    static constexpr uint16_t FREE_TRIAL_MIN_MIN     = 1;
    static constexpr uint16_t FREE_TRIAL_MIN_MAX     = 120;
    static bool freeTrialMinutesValid(uint32_t v) {
        return v >= FREE_TRIAL_MIN_MIN && v <= FREE_TRIAL_MIN_MAX;
    }

private:
    bool loadFromFile();
    bool writeToFile(const PortalSettings &s) const;

    PortalSettings m_settings;
    bool m_fs_ok;
};
