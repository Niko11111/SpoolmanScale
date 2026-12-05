"""Compile the TigerTag record and its tables and read them back
(src/tigertag/tigertag_tag.cpp, tigertag_ids.cpp).

The pages are built here with struct.pack, independently of the firmware's own
encoder, from the two examples of the spec (TigerTag-RFID-Guide README v2.3,
sections 4 and 4.1) and one entry of its eSun catalogue (brands/id_esun.json,
product 3626649, ABS-CF Dark Blue). No dump of a real chip exists yet; the
first one replaces these as the reference.

The README's hex values disagree with its own tables: Rosa3D is 0x4E19 there
(19993, no brand in id_brand.json) but 19961 in the table, Polymaker 0xC5DC
against 50604, and its aspect 0x86 (134) is Satin, not the "Matt" it says.
What a chip carries is the hex, so these cases expect what the hex decodes to.
"""
import struct
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]


def pages(fields):
    """The 80 data bytes of pages 4..0x17, as the spec's table lays them out."""
    f = dict(product=0xFFFFFFFF, material=0, aspect1=0, aspect2=0, type=0x8E, diameter=0x38,
             brand=0, rgba=b"\0\0\0\0", measure=0, unit=0x15, nozzle=(0, 0), dry=(0, 0),
             bed=(0, 0), stamp=0, rgb2=b"\0\0\0", index=0, rgb3=b"\0\0\0", td=0,
             message=b"", available=0)
    f.update(fields)
    out = struct.pack(">IIHBBBBH", f["id"], f["product"], f["material"], f["aspect1"],
                      f["aspect2"], f["type"], f["diameter"], f["brand"])
    out += f["rgba"]
    out += struct.pack(">I", f["measure"])[1:] + bytes([f["unit"]])
    out += struct.pack(">HH", *f["nozzle"])
    out += bytes([f["dry"][0], f["dry"][1], f["bed"][0], f["bed"][1]])
    out += struct.pack(">I", f["stamp"])
    out += f["rgb2"] + bytes([f["index"]]) + f["rgb3"] + b"\0"
    out += struct.pack(">HH", f["td"], 0)
    out += f["message"].ljust(28, b"\0")[:28]
    out += struct.pack(">I", f["available"])[1:] + b"\0"
    assert len(out) == 80, len(out)
    return out


def c_bytes(name, data):
    return f"static const uint8_t {name}[80] = {{{', '.join(str(b) for b in data)}}};\n"


ROSA3D = pages(dict(id=0x5BF59264, material=0x954B, aspect1=0x68, brand=0x4E19,
                    rgba=bytes.fromhex("FF0000FF"), measure=1000, nozzle=(195, 230),
                    dry=(50, 5), bed=(50, 60), stamp=0x2F7A0A5C, td=0xE6,
                    message=b"Starter Red", available=1000))
POLYTERRA = pages(dict(id=0xBC0FCB97, product=10, material=0x954B, aspect1=0x86, brand=0xC5DC,
                       rgba=bytes.fromhex("89D9D9FF"), measure=1000, unit=0x23,
                       nozzle=(190, 240), dry=(55, 6), bed=(35, 65), stamp=0x2F7A0E90,
                       td=0xFA, message=b"Private msg", available=1000))
ESUN = pages(dict(id=0xBC0FCB97, product=3626649, material=425, aspect1=238, brand=47930,
                  rgba=bytes.fromhex("3B4D69FF"), measure=1000, nozzle=(240, 270), dry=(70, 8),
                  bed=(100, 110), index=0x12, available=640))
INIT = struct.pack(">I", 0x6C41A2E1) + bytes(76)
# Control bytes, an umlaut, an emoji, then a cut sequence at the very end.
MESSY = pages(dict(id=0x5BF59264, message=b"A\x01\x1fb\xc3\xa4c \xf0\x9f\x98\x80 1234567890\xe2\x82",
                   td=1001, measure=500, available=0))

source = r"""
#include "tigertag/tigertag_ids.h"
#include "tigertag/tigertag_tag.h"
#include <cassert>
#include <cstdio>
#include <cstring>

""" + c_bytes("ROSA3D", ROSA3D) + c_bytes("POLYTERRA", POLYTERRA) + c_bytes("ESUN", ESUN) \
    + c_bytes("INIT", INIT) + c_bytes("MESSY", MESSY) + r"""

static bool same(const char* a, const char* b) { return a && b && strcmp(a, b) == 0; }

static void readmeV1() {
  TigerTag t;
  assert(tigerDecode(ROSA3D, &t));
  assert(t.kind == TIGER_V1 && t.product_id == TIGER_PRODUCT_NONE);
  assert(same(tigerMaterialName(t.material_id), "PLA"));
  assert(same(tigerAspectName(t.aspect1), "Basic") && t.aspect2 == 0);
  assert(t.brand_id == 0x4E19 && tigerBrandName(t.brand_id) == nullptr);   // see the docstring
  assert(t.rgba1[0] == 0xFF && t.rgba1[1] == 0 && t.rgba1[2] == 0 && t.rgba1[3] == 0xFF);
  assert(t.nozzle_min == 195 && t.nozzle_max == 230 && t.dry_c == 50 && t.dry_h == 5);
  assert(t.bed_min == 50 && t.bed_max == 60 && t.td_x10 == 230);
  assert(same(t.message, "Starter Red"));
  assert(tigerFullGrams(t) == 1000);
  uint16_t left = 0;
  assert(tigerRemainingGrams(t, &left) && left == 1000);
  char date[16];
  tigerStampDate(t.stamp, date, sizeof(date));
  assert(same(date, "2025-03-29"));
}

static void readmePlus() {
  TigerTag t;
  assert(tigerDecode(POLYTERRA, &t));
  assert(t.kind == TIGER_PLUS && t.product_id == 10);
  assert(same(tigerAspectName(t.aspect1), "Satin"));     // 0x86 is Satin in the table
  assert(tigerBrandName(t.brand_id) == nullptr);          // 0xC5DC, the table has 50604
  // 1000 with unit kg is a tonne: more than a weight holds, so not stated.
  assert(tigerFullGrams(t) == 0);
  assert(!tigerRemainingGrams(t, nullptr));
}

static void catalogueEntry() {
  TigerTag t;
  assert(tigerDecode(ESUN, &t));
  assert(t.kind == TIGER_PLUS && t.product_id == 3626649);
  assert(same(tigerBrandName(t.brand_id), "eSUN"));
  assert(same(tigerMaterialName(t.material_id), "ABS-CF"));
  assert(same(tigerAspectName(t.aspect1), "Carbon"));
  // ABS-CF names Carbon by itself: a name built from both must not repeat it.
  assert(tigerMaterialOwnAspect(t.material_id) == t.aspect1);
  assert(t.tag_index == 1 && t.tag_count == 2);
  uint16_t left = 0;
  assert(tigerRemainingGrams(t, &left) && left == 640);
}

static void blankAndForeign() {
  TigerTag t;
  assert(tigerDecode(INIT, &t) && t.kind == TIGER_INIT && t.material_id == 0);
  uint8_t other[80] = {0x03, 0x10, 0xD2, 0x10};   // an NDEF TLV
  assert(!tigerDecode(other, &t));
  assert(tigerKindOf(other) == TIGER_NONE);
}

static void messyMessage() {
  TigerTag t;
  assert(tigerDecode(MESSY, &t));
  // Control bytes gone, umlaut and emoji kept, the cut sequence dropped.
  assert(same(t.message, "Ab\xc3\xa4" "c \xf0\x9f\x98\x80 1234567890"));
  char shown[40];
  tigerMessageForDisplay(t.message, shown, sizeof(shown));
  assert(same(shown, "Ab\xc3\xa4" "c ? 1234567890"));
  assert(t.td_x10 == 0);                                  // 1001 is out of range
  assert(!tigerRemainingGrams(t, nullptr));               // 0 is "not stated"
  assert(tigerFullGrams(t) == 500);
}

static void roundTrip() {
  TigerTag a;
  assert(tigerDecode(ESUN, &a));
  uint8_t back[80];
  tigerEncode(a, back);
  assert(memcmp(back, ESUN, 80) == 0);
  // A message longer than the field is cut on a character boundary: the
  // field ends in the first byte of a two-byte character. Copied by hand,
  // since GCC refuses a snprintf it can see truncating (-Werror).
  memcpy(a.message, "123456789012345678901234567\xc3", TIGER_MESSAGE_BYTES);
  a.message[TIGER_MESSAGE_BYTES] = '\0';
  tigerEncode(a, back);
  TigerTag b;
  assert(tigerDecode(back, &b));
  assert(same(b.message, "123456789012345678901234567"));
}

static void colours() {
  TigerTag t = {};
  t.kind = TIGER_V1;
  t.rgba1[0] = 0x98; t.rgba1[1] = 0xD0; t.rgba1[2] = 0xE6; t.rgba1[3] = 0x80;
  t.aspect1 = TIGER_ASPECT_RAINBOW; t.aspect2 = 21;           // Rainbow + Clear, eSun
  assert(!tigerIsClear(t) && tigerColourLayout(t) == TIGER_LAYOUT_GRADIENT);
  assert(!tigerHasColour2(t) && !tigerHasColour3(t));         // empty slots, no black stripes
  t.rgb2[0] = 0x10;
  assert(tigerHasColour2(t) && !tigerHasColour3(t));
  TigerTag side = {};
  side.aspect2 = TIGER_ASPECT_BICOLOR;                        // black and black is a colour pair
  assert(tigerColourLayout(side) == TIGER_LAYOUT_SIDE && tigerHasColour2(side) && !tigerHasColour3(side));
  side.aspect1 = TIGER_ASPECT_TRICOLOR;
  assert(tigerHasColour3(side));
  TigerTag clear = {};
  clear.aspect1 = 104;                                        // eSun CLEAR: Basic, alpha 0
  assert(tigerIsClear(clear) && tigerColourLayout(clear) == TIGER_LAYOUT_SINGLE);
}

static void productNames() {
  char n[32];
  tigerProductName(38219, 92, n, sizeof(n));  assert(same(n, "PLA Silk"));
  tigerProductName(38219, 104, n, sizeof(n)); assert(same(n, "PLA"));         // Basic is PLA's own
  tigerProductName(425, 238, n, sizeof(n));   assert(same(n, "ABS-CF"));      // Carbon is its own
  tigerProductName(8345, 92, n, sizeof(n));   assert(same(n, "PLA+ Silk"));   // already in the name
  tigerProductName(38256, 247, n, sizeof(n)); assert(same(n, "PETG Matt"));
  tigerProductName(38219, 0, n, sizeof(n));   assert(same(n, "PLA"));
  tigerProductName(1, 92, n, sizeof(n));      assert(same(n, ""));            // unknown material
}

static void writing() {
  uint16_t m = 0; uint8_t a = 0;
  assert(tigerMaterialFromName("PLA", &m, &a) && m == 38219 && a == 104);
  assert(tigerMaterialFromName("pla silk", &m, &a) && m == 10602 && a == 92);
  assert(tigerMaterialFromName("PLA Matte", &m, &a) && m == 38219 && a == 247);
  assert(tigerMaterialFromName("PETG-CF", &m, &a) && m == 55418 && a == 238);
  assert(!tigerMaterialFromName("PLA Tough+", &m, &a));      // no such aspect
  assert(!tigerMaterialFromName("Unobtainium Silk", &m, &a));
  assert(!tigerMaterialFromName("", &m, &a));
  // A many-coloured aspect taken from a name is not written while only colour
  // 1 is: the tag would show red, black, black.
  assert(tigerMaterialFromName("PLA Tricolor", &m, &a) && m == 38219 && a == TIGER_ASPECT_TRICOLOR);
  assert(tigerWritableAspect(38219, TIGER_ASPECT_TRICOLOR) == 104);
  assert(tigerWritableAspect(38219, TIGER_ASPECT_RAINBOW) == 104);
  assert(tigerWritableAspect(38219, 92) == 92);
  // 2025-03-29T01:33:16Z is the stamp of the spec's first example.
  assert(tigerStampFromIso("2025-03-29T01:33:16Z") == 796527196UL);
  assert(tigerStampFromIso("2025-03-29T01:33:16.123456+00:00") == 796527196UL);
  assert(tigerStampFromIso("2000-01-01T00:00:00") == 0);
  assert(tigerStampFromIso("1999-12-31T23:59:59Z") == 0);
  assert(tigerStampFromIso("yesterday") == 0 && tigerStampFromIso(nullptr) == 0);
  char date[16];
  tigerStampDate(tigerStampFromIso("2026-12-02T10:00:00Z"), date, sizeof(date));
  assert(same(date, "2026-12-02"));
  // SQL-style backends write a space where ISO has the T.
  assert(tigerStampFromIso("2025-03-29 01:33:16") == 796527196UL);
  assert(tigerStampFromIso("2025-03-29X01:33:16") == 0);
  // The spool's stamp: its registration day, the spool id as the time of day,
  // so spools registered in the same second are no twins and the date stays.
  const uint32_t reg = tigerStampFromIso("2026-12-02T10:00:00Z");
  const uint32_t day = reg - reg % 86400UL;
  assert(tigerSpoolStamp(reg, 12) == day + 12);
  assert(tigerSpoolStamp(reg, 12) != tigerSpoolStamp(reg, 13));
  assert(tigerSpoolStamp(reg, 86400 + 7) == day + 7);
  assert(tigerSpoolStamp(0, 12) == 0 && tigerSpoolStamp(reg, 0) == reg);
  tigerStampDate(tigerSpoolStamp(reg, 86399), date, sizeof(date));
  assert(same(date, "2026-12-02"));
  // What is left never goes on the tag above its full weight.
  assert(tigerClampAvailable(1040, 1000) == 1000);
  assert(tigerClampAvailable(820, 1000) == 820);
  assert(tigerClampAvailable(20000000UL, 30000000UL) == TIGER_U24_MAX);
}

static void diameters() {
  // The backend's millimetres to the spec's id; unknown stays 1.75.
  assert(tigerDiameterId(0.0f) == TIGER_DIAMETER_175);
  assert(tigerDiameterId(1.75f) == TIGER_DIAMETER_175);
  assert(tigerDiameterId(2.85f) == TIGER_DIAMETER_285);
  assert(tigerDiameterId(3.0f) == TIGER_DIAMETER_285);
}

static void lookups() {
  assert(tigerMaterialId("pla") == 38219 && tigerMaterialId("PETG") == 38256);
  assert(tigerMaterialId("Unobtainium") == TIGER_ID_NONE_16 && tigerMaterialId("") == TIGER_ID_NONE_16);
  assert(tigerBrandId("esun") == 47930 && tigerBrandId("Sunlu") == 51857);
  assert(tigerBrandId("Generic") == TIGER_ID_NONE_16);    // left out of the table
  assert(tigerAspectId("Matte") == 247 && tigerAspectId("matt") == 247 && tigerAspectId("Silk") == 92);
  assert(tigerAspectName(0) == nullptr && tigerAspectName(255) == nullptr);
  assert(tigerMaterialName(TIGER_ID_NONE_16) == nullptr);
  assert(tigerAspectColors(252) == 2 && tigerAspectColors(24) == 3 && tigerAspectColors(145) == 3);
}

static void ownMessage() {
  char m[40];
  tigerOwnMessage(1234, m, sizeof(m));
  assert(same(m, "SpoolmanScale #1234"));
  assert(tigerOwnSpoolId(m) == 1234);
  tigerOwnMessage(2147483647, m, sizeof(m));
  assert(strlen(m) <= TIGER_MESSAGE_BYTES && tigerOwnSpoolId(m) == 2147483647);
  assert(tigerOwnSpoolId("SpoolmanScale #") == 0);
  assert(tigerOwnSpoolId("SpoolmanScale #12a") == 0);
  assert(tigerOwnSpoolId("SpoolmanScale #0") == 0);
  assert(tigerOwnSpoolId("Starter Red") == 0);
  assert(tigerOwnSpoolId(nullptr) == 0);
}

int main() {
  readmeV1();
  readmePlus();
  catalogueEntry();
  blankAndForeign();
  messyMessage();
  roundTrip();
  colours();
  productNames();
  writing();
  diameters();
  lookups();
  ownMessage();
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-I", str(root / "src"), str(cpp),
                    str(root / "src" / "tigertag" / "tigertag_tag.cpp"),
                    str(root / "src" / "tigertag" / "tigertag_ids.cpp"),
                    str(root / "src" / "tigertag" / "tigertag_ids_data.cpp"),
                    "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
print("tigertag record and tables: ok")
