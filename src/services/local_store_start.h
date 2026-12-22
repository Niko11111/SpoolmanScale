#pragma once

#include <stddef.h>
#include <stdint.h>

#include "services/local_store.h"

// Pure start decision for the local inventory (Niko, 22.12.2026, PR 1).
// The storage layer only reads the card and hands in what it found; this unit
// never touches flash or SD and decides whether setup may create a new
// inventory or which stand/error the start must use.

enum LsStandHeadState : uint8_t {
  LS_STAND_ABSENT = 0,
  LS_STAND_UNREADABLE = 1,  // file exists, head could not be read completely
  LS_STAND_INVALID = 2,     // wrong magic or invalid inventory id
  LS_STAND_OLDER = 3,       // format older than this firmware
  LS_STAND_CURRENT = 4,     // usable stand of this format
  LS_STAND_NEWER = 5,       // format newer than this firmware: LS-12
};

struct LsStandHead {
  uint8_t state;
  char inventory_id[LS_INV_ID_CHARS + 1u];
  uint32_t seq;
};

enum LsStartAction : uint8_t {
  LS_START_NO_CARD = 0,             // LS-02 / LS-01: card missing
  LS_START_CREATE_NEW = 1,          // only when the card has no inventory files
  LS_START_LOAD_OWN = 2,            // valid own stand, load it
  LS_START_ASK_ADOPT = 3,           // valid stand of another inventory: ask, do not write
  LS_START_ERROR_CARD_BAD = 4,      // LS-03: a head is not readable
  LS_START_ERROR_FORMAT_NEWER = 5,  // LS-12: newer format, card must not be written
  LS_START_ERROR_FORMAT_OLD = 6,    // older format, never silently replace it
  LS_START_ERROR_NO_STAND = 7,      // LS-06: inventory files exist, both stands invalid
  LS_START_ERROR_FOREIGN_JOURNAL = 8,  // LS-08: foreign entries, buffer untouched
};

enum LsCardState : uint8_t {
  LS_CARD_ABSENT = 0,      // LS-02 / LS-01
  LS_CARD_UNREADABLE = 1,  // present but cannot be mounted or read: LS-03
  LS_CARD_READY = 2,
};

struct LsStartInput {
  uint8_t card_state;  // LsCardState
  bool inventory_files;  // any inventory marker or state file exists on the card
  LsStandHead a;
  LsStandHead b;
  const char* expected_inventory_id;  // NVS id of this scale, may be empty/null
  bool foreign_journal;  // unsaved journal entries of another inventory id
};

// Parses a raw stand head (LS_ST_DATA bytes). A null or short head is
// UNREADABLE, a wrong magic or key INVALID, and the version is checked
// against LS_FORMAT_VERSION. The returned inventory_id is empty unless the
// head is structurally valid and carries a valid key.
LsStandHead lsStandHeadParse(const uint8_t* head, size_t len);

// The start decision as a pure function. It only decides; the caller must
// leave the flash buffer untouched for LS_START_ERROR_FOREIGN_JOURNAL and
// the card untouched for every error and for LS_START_ASK_ADOPT. A new
// inventory is created only when there are no inventory files at all.
LsStartAction lsStartDecide(const LsStartInput& in);
