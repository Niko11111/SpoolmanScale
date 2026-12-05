#pragma once

#include "tag_create.h"

// ============================================================
//  A NEW SPOOL FROM A TIGERTAG: THE INPUT
//
//  What the last read of the TigerTag on the reader decoded
//  (services/tag_tiger.h): maker and material from the built-in tables, the
//  first aspect as the product line ("PLA Silk"), up to three colours, the
//  net weight, diameter, nozzle range and drying. No article number and no
//  colour name: the filament is named by material and hex unless the
//  backend's database knows it (names_optional). Filament tags only; a resin
//  tag has nothing a spool is made of.
// ============================================================

// False when the tag on the reader is no TigerTag of a filament with a known
// material. Loop task only.
bool tagCreateInputFromTigerTag(TagCreateInput* out);
