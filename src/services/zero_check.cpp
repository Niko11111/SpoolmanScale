#include "zero_check.h"

ZeroBootVerdict zeroBootVerdict(float weight_g, float spread_g, bool window_full, bool calibrated) {
  if (!calibrated) return ZERO_BOOT_SKIP;
  if (!window_full || spread_g > ZERO_BOOT_SPREAD_G) return ZERO_BOOT_WAIT;
  return weight_g < ZERO_BOOT_NEGATIVE_G ? ZERO_BOOT_SUSPECT : ZERO_BOOT_OK;
}

bool zeroShiftGrams(int32_t new_zero, int32_t old_zero, float cal_factor, bool calibrated,
                    float *grams) {
  if (!calibrated || cal_factor == 0.0f) return false;
  // In 64 bits: a zero taken from the 24-bit ADC cannot overflow an int32,
  // but the old one was read back from NVS unchecked.
  const int64_t counts = (int64_t)new_zero - (int64_t)old_zero;
  *grams = (float)counts / cal_factor;
  return true;
}
