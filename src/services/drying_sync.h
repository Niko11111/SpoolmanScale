#pragma once

#include <stddef.h>

#include <ArduinoJson.h>

#include "services/filament_field_rules.h"

// ============================================================
//  THE DRYING A BAMBU TAG RECOMMENDS, KEPT IN THE BACKEND
//
//  Block 6 of a Bambu tag names the drying the maker recommends for the
//  filament: 55 °C for 8 h for PLA, 65 °C for PETG, 80 °C for 12 h for PA.
//  After a Bambu tag found its spool, the scale writes it where the backend
//  holds none yet: FilaMan 2.0's two native fields on the filament, a text
//  field "drying" on the filament in Spoolman and older FilaMan, a
//  "[drying:...]" marker in the spool's note on BamBuddy. A value already
//  there is never overwritten, not even one that differs from the tag, and
//  nothing is written while tag and spool do not belong together
//  (tag_spool_match.h). On FilaMan 2.0 a text an earlier scan left fills its
//  empty fields, ahead of the tag, and stays where it is. Written once per
//  filament and value in a session; a failed write is not retried on every
//  scan.
//
//  The label prints it; More Info has no room for it.
// ============================================================

// The drying text the backend holds for a spool ("55 °C, 8 h", maybe in the
// quotes Spoolman wraps an extra in): on the filament in Spoolman and FilaMan,
// FilaMan 2.0's two fields included (the mapping turns them into this text),
// on the spool in BamBuddy's own inventory. "" when there is none. Any task.
const char* dryingTextOf(JsonObjectConst spool);

// After a lookup has the spool and tagSpoolLookupNote() has judged it, on the
// loop task. Only parks the write.
void dryingSyncNote(JsonObjectConst spool);

// From appLoop(): carries a parked write out.
void dryingSyncTick();
