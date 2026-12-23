"""Compile the Munbyn frame unit and check its bytes against a job that has printed.

The golden values come from the Python script that printed on an RW403B,
run on the same raster.
"""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/munbyn_frame.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static std::vector<uint8_t> hex(const char* s) {
  std::vector<uint8_t> v;
  for (unsigned b; *s && sscanf(s, "%2x", &b) == 1; s += 2) v.push_back(uint8_t(b));
  return v;
}

static MunbynReport read(const std::vector<uint8_t>& v) { return munbynReadReport(v.data(), v.size()); }

static void frames() {
  // 40 x 30 mm on the head's row: 832 x 240 dots.
  std::vector<uint8_t> px(104 * 240);
  for (size_t i = 0; i < px.size(); i++) px[i] = uint8_t(i * 7 + (i >> 8));
  const LabelRaster image{ 832, 240, 104, px.data(), px.size(), 320, false };

  // 8192 rounded down to a multiple of the width, then the rest.
  assert(munbynSectionCount(image) == 4);
  assert(munbynPacketCount(image, 0) == 19 && munbynPacketCount(image, 3) == 7);
  assert(munbynPacketCount(image, 4) == 0);

  uint32_t fnv = 0x811c9dc5;
  size_t total = 0;
  uint8_t out[MUNBYN_FRAME_MAX];
  for (uint16_t s = 0; s < 4; s++)
    for (uint16_t p = 0; p < munbynPacketCount(image, s); p++) {
      const size_t n = munbynPrintFrame(image, s, p, out, sizeof(out));
      assert(n);
      total += n;
      for (size_t i = 0; i < n; i++) fnv = (fnv ^ out[i]) * 0x01000193;
    }
  assert(total == 26822 && fnv == 0xb8e69d6b);

  assert(munbynPrintFrame(image, 0, 19, out, sizeof(out)) == 0);   // no such packet
  assert(munbynPrintFrame(image, 0, 0, out, 430) == 0);            // 431 bytes needed
  assert(munbynPrintFrame(image, 0, 0, out, 3) == 0);

  const auto end = hex("55024055080a");
  assert(munbynEndFrame(out, sizeof(out)) == end.size() && !memcmp(out, end.data(), end.size()));
  assert(munbynEndFrame(out, 5) == 0);
  const auto cancel = hex("550240590805");
  assert(munbynCancelFrame(out, sizeof(out)) == cancel.size() && !memcmp(out, cancel.data(), cancel.size()));
  // The query as the printer answered it: 120 zeros behind the event.
  auto ask = hex("557c807208012a78");
  ask.resize(MUNBYN_STATUS_BYTES, 0);
  assert(munbynStatusFrame(out, sizeof(out)) == ask.size() && !memcmp(out, ask.data(), ask.size()));
  assert(munbynStatusFrame(out, MUNBYN_STATUS_BYTES - 1) == 0);
}

static void largest() {
  // The biggest raster there is: every number at its longest, all frames fit.
  std::vector<uint8_t> px(104 * 2520);
  for (size_t i = 0; i < px.size(); i++) px[i] = uint8_t(i * 7 + (i >> 8) + (i >> 16));
  const LabelRaster image{ 832, 2520, 104, px.data(), px.size(), 832, false };
  assert(labelRasterValid(image));
  uint32_t fnv = 0x811c9dc5;
  uint8_t out[MUNBYN_FRAME_MAX];
  for (uint16_t s = 0; s < munbynSectionCount(image); s++)
    for (uint16_t p = 0; p < munbynPacketCount(image, s); p++) {
      const size_t n = munbynPrintFrame(image, s, p, out, sizeof(out));
      assert(n);
      for (size_t i = 0; i < n; i++) fnv = (fnv ^ out[i]) * 0x01000193;
    }
  assert(fnv == 0xff1c23d4);
}

static bool nothing(const MunbynReport& r) { 
  return !r.section_taken && !r.cancelled && !r.status_known && !r.failed;
}

static void reports() {
  const auto taken = hex("550c80b1080610c8011a05080b120132");
  assert(read(taken).section_taken && !read(taken).status_known && !read(taken).failed);

  // The status when asked: idle, printing, out of paper, cover open.
  const auto idle = hex("551400c4080110c8011a0d1a06312e312e343120014a0130");
  assert(read(idle).status_known && read(idle).status == 0 && !read(idle).failed);
  const auto busy = read(hex("551400c4080110c8011a0d1a06312e312e343120014a0131"));
  assert(busy.status_known && busy.status == MUNBYN_STATUS_BUSY && !busy.failed);
  const auto paper = read(hex("551400c4080110c8011a0d1a06312e312e343120014a0132"));
  assert(paper.failed && paper.status == 2);

  // The status when it changes. "0" came once with the last section's
  // acknowledgement, before the job had ended: it is no answer to a query.
  assert(nothing(read(hex("550c80b1080610c8011a05080a120130"))));
  assert(nothing(read(hex("550c80b1080610c8011a05080a120131"))));   // busy
  const auto cover = read(hex("550c80b9080610c8011a05080a120138"));
  assert(cover.failed && cover.status == 8);
  assert(read(hex("550c80b5080610c8011a05080d120131")).failed);     // stopped
  assert(read(hex("550c8085080410f4031a050801120130")).failed);     // a packet refused

  // The cancel, taken and refused. Its data is no section's acknowledgement.
  const auto cancel = read(hex("550c80b1080510c8011a05080b120132"));
  assert(cancel.cancelled && !cancel.section_taken && !cancel.failed);
  const auto refused = read(hex("550500b9080510f403"));
  assert(refused.failed && !refused.cancelled);

  // Well-formed frames that must not count: code 11 with another info, an
  // unknown code, an info longer than its message.
  for (const char* h : { "550c80b1080610c8011a05080b120131",
                         "550c80bd080610c8011a05080c120138",
                         "550c80f1080610c8011a05080b124032" })
    assert(nothing(read(hex(h))));
  // A status that is no number is no status.
  assert(nothing(read(hex("550ac0e1080110c8011a034a013f"))));
  assert(read(hex("5506004d08041a020801")).failed);   // a refusal whose code 0 is left out
  // A negative number, ten bytes long, in front of the report.
  assert(read(hex("5514009c080610ffffffffffffffffff011a05080b120132")).section_taken);

  // Two frames in one notification.
  auto both = taken;
  both.insert(both.end(), idle.begin(), idle.end());
  assert(read(both).section_taken && read(both).status_known);

  // A status in the same notification does not hide a busy or an error.
  const auto pair = [](const char* a, const char* b) { return read(hex((std::string(a) + b).c_str())); };
  const auto still = pair("551400c4080110c8011a0d1a06312e312e343120014a0131", "550c80b1080610c8011a05080a120130");
  assert(still.status_known && still.status == MUNBYN_STATUS_BUSY);
  const auto open = pair("550c80b9080610c8011a05080a120138", "550c80b1080610c8011a05080a120130");
  assert(open.failed && open.status == 8);

  // Every cut and every flipped byte is refused or read, never past the end.
  for (size_t n = 0; n < both.size(); n++) {
    const std::vector<uint8_t> cut(both.begin(), both.begin() + n);
    assert(!read(cut).status_known && read(cut).section_taken == (n >= taken.size()));
  }
  for (size_t i = 0; i < taken.size(); i++) {
    auto bad = taken;
    bad[i] ^= 0x04;
    assert(!read(bad).section_taken);
  }
}

int main() { frames(); largest(); reports(); }
'''
with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "test.cpp"
    cpp.write_text(source)
    binary = Path(tmp) / "test"
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-I", str(root / "src"), str(cpp), str(root / "src/services/munbyn_frame.cpp"),
                    "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("Munbyn frame tests passed")
