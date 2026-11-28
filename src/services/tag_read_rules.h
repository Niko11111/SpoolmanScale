#pragma once

#include <stdint.h>

// How the scale treats Creality CFS and Snapmaker tags, free of NVS and of the
// reader, so a host test can run it (test/test_tag_read_rules.py).
//
// Bambu, Creality and Snapmaker tags are all 4 byte MIFARE Classic cards, and
// every refused key knocks a card off the reader for a while. Trying a foreign
// key on every tag would cost Bambu tags, the largest group by far, their
// first read. So each foreign family has a mode:
//
//   AUTO  Bambu first. A tag that refused the Bambu keys on two scans, with
//         not a block read, gets one try with the family's key
//         (tag_scan_mifare.cpp): a weak Bambu chip refuses now and then, a
//         wrong key every time. The first tag
//         that opens with it marks the family as seen, and from then on the
//         scale reads it the way ON does. A key that opens a tag cannot be
//         mistaken, so nothing ever marks a family wrongly.
//   ON    the family's full path at once, as the old switch did when on.
//   OFF   no key of that family ever reaches the reader.

enum TagReadMode : uint8_t {
  TAG_READ_AUTO = 0,
  TAG_READ_ON   = 1,
  TAG_READ_OFF  = 2,
};

inline bool tagReadModeValid(uint8_t mode) { return mode <= TAG_READ_OFF; }

// The mode a device starts with. has_mode/mode: the mode key. has_switch/
// switch_on: the bool the old switch wrote, on every press. A device that
// never touched the old switch has no key at all and gets AUTO. One that had
// it on keeps ON. One that switched it off again chose that: OFF.
inline TagReadMode tagReadModeFromPrefs(bool has_mode, uint8_t mode, bool has_switch,
                                        bool switch_on) {
  if (has_mode && tagReadModeValid(mode)) return (TagReadMode)mode;
  if (!has_switch) return TAG_READ_AUTO;
  return switch_on ? TAG_READ_ON : TAG_READ_OFF;
}

// The family's full path: read it first, keep it on the reader, offer the CFS
// write. ON, or AUTO once a tag of the family has opened with its key.
inline bool tagReadActive(TagReadMode mode, bool seen) {
  return mode == TAG_READ_ON || (mode == TAG_READ_AUTO && seen);
}

// The one try after a refused Bambu key. Only while AUTO has not seen the
// family yet: once it has, the full path above runs anyway.
inline bool tagReadMayProbe(TagReadMode mode, bool seen) {
  return mode == TAG_READ_AUTO && !seen;
}
