/*
 * ============================================================================
 * FAMHOTSPOT — Wi-Fi Hotspot Gateway
 * ----------------------------------------------------------------------------
 * PackageManager — configurable internet packages (Phase 4)
 * ----------------------------------------------------------------------------
 * Plans (name / TTL minutes / price in taka) live in LittleFS at
 * /config/packages.json and can be changed at runtime through the web API —
 * no recompilation needed. On first boot (file missing or unreadable) the
 * built-in defaults are written to flash so the store always exists.
 *
 * Storage format (schema_version 1):
 *   {
 *     "schema_version": 1,
 *     "packages": [
 *       {"id":1,"name":"Basic","ttl_minutes":120,"price_taka":10},
 *       ...
 *     ]
 *   }
 *
 * Design notes:
 *   • Manual JSON build/parse (NO ArduinoJson) — snprintf field-by-field
 *     writes, small line-based reader.
 *   • Atomic persistence: write to "<file>.tmp" then rename over the target,
 *     so a power loss mid-write can never corrupt the live file.
 *   • Fixed static RAM table (MAX_PACKAGES × sizeof(PackageDef) ≈ 304 B).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

// Maximum number of packages kept in RAM / listed by the API.
#ifndef PACKAGE_MAX_PACKAGES
#define PACKAGE_MAX_PACKAGES 8
#endif

// Package TTL is stored as uint32 minutes; 0 means UNLIMITED. The upper bound
// (~10 years) keeps ttl_minutes*60 well inside uint32 seconds while allowing
// "many days / essentially unlimited" plans. The admin UI accepts days or
// minutes and converts to minutes for the wire format.
#ifndef PACKAGE_TTL_MINUTES_MAX
#define PACKAGE_TTL_MINUTES_MAX (10UL * 365UL * 24UL * 60UL)
#endif

// ---------------------------------------------------------------------------
// Package definition
// ---------------------------------------------------------------------------
struct PackageDef {
    uint8_t  id;              // unique ID (1-based)
    char     name[32];        // e.g. "Basic", "Premium Gold"
    uint32_t ttl_minutes;     // session duration in minutes (0 = unlimited;
                              // max PACKAGE_TTL_MINUTES_MAX = 10 years)
    uint16_t price_taka;      // cost in Bangladeshi Taka (1-65535)
    char     description[40]; // short description shown on the portal
    char     instructions[64];// purchase instructions shown on the portal
};

// ---------------------------------------------------------------------------
// PackageManager
// ---------------------------------------------------------------------------
class PackageManager
{
public:
    PackageManager();
    ~PackageManager();

    // Mount LittleFS (if needed), load /config/packages.json. When the file
    // is missing or corrupt, persists and loads the built-in defaults.
    bool begin();

    // Read-only lookup. Returns NULL when `id` is not present.
    const PackageDef *getById(uint8_t id) const;

    // Read-only indexed access for the web API (NULL when out of range).
    const PackageDef *entryAt(uint32_t index) const;

    // Number of loaded packages.
    uint32_t count() const { return m_count; }

    // Replace the whole table with `newPkgs` (count entries) and persist
    // atomically (.tmp -> rename). Returns true on success.
    bool save(const PackageDef *newPkgs, uint32_t count);

    // Filesystem available?
    bool fs_ok() const { return m_fs_ok; }

    static PackageManager &instance();

    // Built-in fallback plans (written to /config/packages.json on first boot).
    // Stored in flash (PROGMEM) to save DRAM; copy with memcpy_P(), never
    // index/read it as a normal RAM array.
    static const PackageDef defaultPackages[];
    static constexpr uint8_t DEFAULT_COUNT = 3;

private:
    bool loadFromFile();                              // parse /config/packages.json
    bool writeToFile(const char *path, const PackageDef *pkgs, uint32_t n) const;
    void applyDefaults();                             // load built-ins into RAM
    static bool parseLine(char *line, PackageDef &out); // one "packages" entry line

    PackageDef m_table[PACKAGE_MAX_PACKAGES];
    uint32_t   m_count;
    bool       m_fs_ok;
};