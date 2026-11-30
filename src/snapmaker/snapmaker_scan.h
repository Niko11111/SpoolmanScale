#pragma once
#include <stdint.h>

enum SnapmakerScanResult {
  SNAPMAKER_SCAN_OK,
  SNAPMAKER_SCAN_NO_AUTH,
  SNAPMAKER_SCAN_PARTIAL
};

SnapmakerScanResult scanSnapmakerTag(uint8_t *uid, uint8_t uid_len);

// One authentication of sector 0 with Snapmaker's key A, for a tag that has
// just refused the Bambu keys while Snapmaker tags are automatic and none has
// been seen yet. A tag that opens is read in full by scanSnapmakerTag(); one
// that does not costs a single refusal and is woken for the Bambu retries.
SnapmakerScanResult probeSnapmakerTag(uint8_t *uid, uint8_t uid_len);
