#pragma once
// A tare or a calibration step asks here instead of reading one raw value:
// the answer comes from the loop once the pad is steady, as the mean of the
// last readings (hardware/scale_settle.h). Never blocks, never refuses for
// want of stillness: after 3 s it takes the mean it has and says so.
#include <stdint.h>

enum TareSettleEnd {
  TARE_SETTLE_STILL,       // steady
  TARE_SETTLE_UNSETTLED,   // taken after the longest wait, still moving
  TARE_SETTLE_LOST,        // the scale stopped answering while waiting; raw is 0
  TARE_SETTLE_REPLACED,    // another tare or calibration asked meanwhile; raw is 0
};

// Called from the loop, or at once inside the requesting LVGL event when the
// pad is already steady (or the chip is an HX711): no HTTP, no blocking call
// in an answer a screen asks for.
typedef void (*TareSettleDone)(int32_t raw, TareSettleEnd how);

// source: plain ASCII for the log. with_load: a calibration weight lies on
// the pad, so the limit grows with it. A new request replaces a waiting one:
// the same answer again starts the wait over, another one first hears
// TARE_SETTLE_REPLACED.
void tareSettleRequest(TareSettleDone done, const char *source, bool with_load);
void tareSettleTick();
