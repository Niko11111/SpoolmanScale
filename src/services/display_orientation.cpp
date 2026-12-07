#include "display_orientation.h"

#include "hardware/display.h"
#include "hardware/sd_logger.h"
#include "prefs_store.h"

// The NVS key. A bool whose default is the orientation every scale has run
// in so far, so a device updated from an older firmware notices nothing.
static const char* const KEY_DISPLAY_FLIP = "disp_flip";

void displayOrientationLoad() {
  displaySetFlipped(prefsGetBool(KEY_DISPLAY_FLIP, false));
}

bool displayOrientationSet(bool flipped) {
  displaySetFlipped(flipped);
  const bool saved = prefsPutBool(KEY_DISPLAY_FLIP, flipped);
  if (saved) logSDf("Display: turned %s", flipped ? "by 180 degrees" : "back to normal");
  else       logSD("Display: saving the orientation failed, lost on restart");
  return saved;
}
