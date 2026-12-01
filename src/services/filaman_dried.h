#pragma once

#include <ArduinoJson.h>
#include <stddef.h>
#include <stdint.h>

// ============================================================
//  FILAMAN'S OWN DRYING DATE
//
//  FilaMan 2.4 keeps a spool's drying date itself (last_dried_at), records a
//  drying through POST /spools/{id}/dry and counts its moisture status from
//  it and the opening date. Before, the scale wrote the date into
//  custom_fields.last_dried, which FilaMan does not read: a spool marked as
//  dried at the scale stayed "wet" on FilaMan's dashboard. The same three
//  steps as for BamBuddy's own field (dried_migrate.cpp):
//  - read: the later of both dates,
//  - write: FilaMan's own field where the server has it, custom_fields
//    before 2.4,
//  - move: a scan of a spool whose custom date is the later one carries it
//    over, one spool at a time, and then removes the date from
//    custom_fields, so a date reset in FilaMan later cannot bring it back.
// ============================================================

// From mapSpool(): the later date into extra.last_dried, and
// extra.last_dried_move when custom_fields still holds a date on a server
// with its own field. Notes whether the server has the field.
void filamanDriedMap(JsonObjectConst src, JsonObject extra);

// Whether the last spool read from FilaMan carried last_dried_at.
bool filamanHasDriedField();

// The same, asking the server with one spool read while nothing was read
// from it yet.
bool filamanProbeDriedField(const char* base_url, const char* api_key, int spool_id,
                            uint32_t timeout_ms);

// After a change of server: the next spool read tells again.
void filamanForgetDriedField();

// Records a drying at the instant iso. The HTTP code, 200 on success.
int filamanRecordDried(const char* base_url, const char* api_key, int spool_id,
                       const char* iso, uint32_t timeout_ms);

// Carries the custom date into FilaMan's field when it is the later one, then
// removes it from custom_fields. 0 when there is nothing to do, otherwise the
// HTTP code of the last request.
int filamanMigrateDried(const char* base_url, const char* api_key, int spool_id,
                        uint32_t timeout_ms);
