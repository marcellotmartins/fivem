#pragma once

#include <cstdint>

constexpr int kDefaultNumWeaponInfoBlobs = 512;

// default plus the requested "CWeaponInfoBlob" increase
uint16_t GetNumWeaponInfoBlobs();

bool ReloadOverriddenMetaData(uint32_t globalIndex, uint32_t nameHash);
