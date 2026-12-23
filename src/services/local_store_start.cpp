#include "services/local_store_start.h"

#include <string.h>

#include "services/local_store_internal.h"

LsStandHead lsStandHeadParse(const uint8_t* head, size_t len) {
  LsStandHead out = {};
  out.state = LS_STAND_UNREADABLE;
  if (!head || len < LS_ST_DATA) return out;
  if (lsGetU32(head + LS_ST_OFF_MAGIC) != LS_STATE_MAGIC) {
    out.state = LS_STAND_INVALID;
    return out;
  }
  const uint8_t ver = head[LS_ST_OFF_VERSION];
  if (ver > LS_FORMAT_VERSION) { out.state = LS_STAND_NEWER; return out; }
  if (ver < LS_FORMAT_VERSION) { out.state = LS_STAND_OLDER; return out; }
  char id[LS_INV_ID_CHARS + 1u];
  memcpy(id, head + LS_ST_OFF_INV, LS_INV_ID_CHARS);
  id[LS_INV_ID_CHARS] = '\0';
  if (!lsKeyValid(id)) { out.state = LS_STAND_INVALID; return out; }
  memcpy(out.inventory_id, id, sizeof(out.inventory_id));
  out.seq = lsGetU32(head + LS_ST_OFF_SEQ);
  out.state = LS_STAND_CURRENT;
  return out;
}

static const LsStandHead* bestCurrentStand(const LsStartInput& in) {
  const LsStandHead* best = nullptr;
  const LsStandHead* heads[2] = { &in.a, &in.b };
  for (int i = 0; i < 2; i++) {
    const LsStandHead* h = heads[i];
    if (h->state != LS_STAND_CURRENT || !h->inventory_id[0]) continue;
    if (!best || h->seq > best->seq) best = h;
  }
  return best;
}

static bool hasStandState(const LsStartInput& in, uint8_t state) {
  return in.a.state == state || in.b.state == state;
}

LsStartAction lsStartDecide(const LsStartInput& in) {
  if (in.card_state == LS_CARD_ABSENT) return LS_START_NO_CARD;
  if (in.card_state == LS_CARD_UNREADABLE) return LS_START_ERROR_CARD_BAD;
  // LS-08: foreign journal entries stay in the buffer until the user decides.
  if (in.foreign_journal) return LS_START_ERROR_FOREIGN_JOURNAL;
  const bool files = in.inventory_files || in.a.state != LS_STAND_ABSENT ||
                     in.b.state != LS_STAND_ABSENT;
  if (!files) return LS_START_CREATE_NEW;
  // A newer slot means a newer firmware may own the card: never write it.
  if (hasStandState(in, LS_STAND_NEWER)) return LS_START_ERROR_FORMAT_NEWER;

  const LsStandHead* best = bestCurrentStand(in);
  if (best) {
    const char* expected = in.expected_inventory_id;
    if (expected && expected[0] &&
        strncmp(expected, best->inventory_id, LS_INV_ID_CHARS) == 0)
      return LS_START_LOAD_OWN;
    return LS_START_ASK_ADOPT;
  }
  if (hasStandState(in, LS_STAND_UNREADABLE)) return LS_START_ERROR_CARD_BAD;
  if (hasStandState(in, LS_STAND_OLDER)) return LS_START_ERROR_FORMAT_OLD;
  return LS_START_ERROR_NO_STAND;
}
