"""Compile the production SHT4x frame rules and read the decisions back: the
checksum matches the datasheet's example, the unit formulas hit their end
points, and a bus that returned all ones or all zeros never passes as a
reading (services/sht4x_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/sht4x_rules.h"
#include <cassert>
#include <cmath>

static bool near(float a, float b) { return std::fabs(a - b) < 0.01f; }

int main() {
  // The datasheet's example: 0xBEEF carries the CRC 0x92.
  assert(sht4xCrc(0xBE, 0xEF) == 0x92);

  // End points of the formulas.
  assert(near(sht4xTempC(0), -45.0f));
  assert(near(sht4xTempC(65535), 130.0f));
  assert(near(sht4xHumidityPct(0), 0.0f));        // -6 % cropped
  assert(near(sht4xHumidityPct(65535), 100.0f));  // 119 % cropped

  // A room at about 20.6 C and 46.5 %: raw values worked out by hand from the
  // datasheet formulas, CRCs from the same routine the firmware uses.
  const uint16_t t_raw = 0x6000;   // -45 + 175 * 24576 / 65535 = 20.63 C
  const uint16_t rh_raw = 0x6B85;  // -6 + 125 * 27525 / 65535 = 46.50 %
  uint8_t frame[SHT4X_FRAME_LEN] = {
    (uint8_t)(t_raw >> 8), (uint8_t)t_raw, sht4xCrc(t_raw >> 8, t_raw & 0xFF),
    (uint8_t)(rh_raw >> 8), (uint8_t)rh_raw, sht4xCrc(rh_raw >> 8, rh_raw & 0xFF),
  };
  Sht4xSample s{};
  assert(sht4xDecodeMeasurement(frame, &s));
  assert(near(s.temp_c, 20.63f));
  assert(near(s.rh_pct, 46.50f));

  // One flipped bit and the frame is refused.
  frame[4] ^= 0x01;
  assert(!sht4xDecodeMeasurement(frame, &s));

  // What a missing or hung sensor returns through the Wire layer.
  const uint8_t ones[SHT4X_FRAME_LEN] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  const uint8_t zeros[SHT4X_FRAME_LEN] = { 0, 0, 0, 0, 0, 0 };
  assert(!sht4xDecodeMeasurement(ones, &s));
  assert(!sht4xDecodeMeasurement(zeros, &s));
  uint32_t serial = 0;
  assert(!sht4xDecodeSerial(ones, &serial));
  assert(!sht4xDecodeSerial(zeros, &serial));

  // A valid frame from a sensor sitting on something hot is still refused.
  const uint16_t hot = 0xC000;     // 86.25 C
  const uint8_t hot_frame[SHT4X_FRAME_LEN] = {
    (uint8_t)(hot >> 8), (uint8_t)hot, sht4xCrc(hot >> 8, hot & 0xFF),
    (uint8_t)(rh_raw >> 8), (uint8_t)rh_raw, sht4xCrc(rh_raw >> 8, rh_raw & 0xFF),
  };
  assert(!sht4xDecodeMeasurement(hot_frame, &s));

  // Only the second word's CRC broken: still refused.
  frame[4] ^= 0x01;                       // undo the flip above
  assert(sht4xDecodeMeasurement(frame, &s));
  frame[5] ^= 0x01;
  assert(!sht4xDecodeMeasurement(frame, &s));
  frame[5] ^= 0x01;

  // The plausibility band at both ends: -20 C and 70 C are raw 9362.1 and
  // 43065.9, so the nearest codes inside pass and the next ones outside fail.
  auto with_t = [&](uint16_t raw, Sht4xSample *out) {
    const uint8_t f[SHT4X_FRAME_LEN] = {
      (uint8_t)(raw >> 8), (uint8_t)raw, sht4xCrc(raw >> 8, raw & 0xFF),
      (uint8_t)(rh_raw >> 8), (uint8_t)rh_raw, sht4xCrc(rh_raw >> 8, rh_raw & 0xFF),
    };
    return sht4xDecodeMeasurement(f, out);
  };
  assert(with_t(9363, &s) && s.temp_c >= -20.0f);
  assert(!with_t(9362, &s));
  assert(with_t(43065, &s) && s.temp_c <= 70.0f);
  assert(!with_t(43066, &s));

  // The serial number: upper word first.
  const uint8_t serial_frame[SHT4X_FRAME_LEN] = {
    0x12, 0x34, sht4xCrc(0x12, 0x34), 0xAB, 0xCD, sht4xCrc(0xAB, 0xCD),
  };
  assert(sht4xDecodeSerial(serial_frame, &serial));
  assert(serial == 0x1234ABCDu);
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "test.cpp"
    binary = Path(tmp) / "test"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("sht4x rules ok")
