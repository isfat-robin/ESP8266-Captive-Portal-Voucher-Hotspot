/*
 * ============================================================================
 * FAMHOTSPOT — pch.h  (precompiled-header placeholder)
 * ----------------------------------------------------------------------------
 * Included by every module. Kept intentionally tiny: only the Arduino core
 * header is pulled in. Module-specific includes live in the module itself, so
 * this file never creates include-order problems between folders.
 *
 * NOTE: the previous revision declared fake `std::vector/map/string`
 * forward-declarations which collide with the real <vector>/<map>/<string>
 * from the toolchain (and with ArduinoJson, which needs the real
 * std::string). Those were removed.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>