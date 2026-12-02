#pragma once

#include <stddef.h>
#include <stdint.h>

// ============================================================
//  TIGERTAG NAMES AND NUMBERS
//
//  A TigerTag says "material 38219, brand 47930, aspect 92" and nothing
//  else; these lookups turn the numbers into "PLA", "eSUN", "Silk" from the
//  tables built into the firmware (tigertag_ids_data.cpp), and back again for
//  writing. Plain C++ without Arduino, so test/test_tigertag.py compiles it.
// ============================================================

// The "none" and "generic" value of a 16 bit id (material, brand).
#define TIGER_ID_NONE_16  0xFFFF
// An aspect slot that says nothing.
#define TIGER_ASPECT_NONE 0

// Null for an id the table does not know, and for the "none" entries.
const char* tigerMaterialName(uint16_t id);
const char* tigerBrandName(uint16_t id);
const char* tigerAspectName(uint8_t id);

// The aspect a material names by itself ("PLA Silk" is Silk, PLA is Basic),
// TIGER_ASPECT_NONE when it names none or is unknown.
uint8_t tigerMaterialOwnAspect(uint16_t id);
// How many colours the aspect stands for (Bicolor 2, Tricolor and Rainbow 3),
// 0 for an unknown aspect.
uint8_t tigerAspectColors(uint8_t id);

// The product as a filament database names it: the material, and its first
// aspect when that says something the material does not ("PLA" and Silk is
// "PLA Silk"; "PETG-CF" and Carbon, "PLA Silk" and Silk stay as they are).
// The second aspect is left to the tag view. Empty for an unknown material.
void tigerProductName(uint16_t material_id, uint8_t aspect1, char* out, size_t out_size);

// The other way, for writing: the id of a name as the table spells it, case
// ignored. TIGER_ID_NONE_16 / TIGER_ASPECT_NONE when the table has no such
// name. "Matte" is taken for the table's "Matt", the spelling most inventories
// use.
uint16_t tigerMaterialId(const char* name);
// An inventory's material name as material and first aspect: a name the
// table has as it is ("PLA", "PLA Silk", "PETG-CF") with that material's own
// aspect, else the name less its last word with that word as the aspect
// ("PLA Matte" is PLA, Matt). False when neither is in the tables; the caller
// may then try the material's family.
bool tigerMaterialFromName(const char* name, uint16_t* material, uint8_t* aspect);
// The first aspect a write may put on the tag: a many-coloured one (Bicolor,
// Tricolor, Rainbow) only says something with its other colours, and a write
// carries colour 1 alone, so it falls back to the material's own aspect.
uint8_t tigerWritableAspect(uint16_t material_id, uint8_t aspect1);
uint16_t tigerBrandId(const char* name);
uint8_t  tigerAspectId(const char* name);
