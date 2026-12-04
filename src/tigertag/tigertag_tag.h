#pragma once

#include <stddef.h>
#include <stdint.h>

// ============================================================
//  THE TIGERTAG RECORD
//
//  TigerTag (TigerTag-Project/TigerTag-RFID-Guide, spec v2.3) puts its record
//  on an NTAG21x as raw pages, no NDEF: 80 bytes of data on pages 4 to 0x17,
//  then 64 bytes of an optional ECDSA signature on 0x18 to 0x27, which is
//  exactly the 144 bytes of an NTAG213. Every number is big-endian; material,
//  brand and aspect are ids into the reference tables (tigertag_ids.h).
//
//  This file turns the 80 data bytes into fields and back. Plain C++ without
//  Arduino or reader code, so test/test_tigertag.py compiles exactly this.
//  Reading the pages and writing them stay with services/tag_format_tigertag.cpp.
// ============================================================

// Page 4, the record's own id.
#define TIGER_ID_V1    0x5BF59264UL   // "TigerTag": no catalogue product
#define TIGER_ID_PLUS  0xBC0FCB97UL   // "TigerTag+": names a catalogue product, signed or not
#define TIGER_ID_INIT  0x6C41A2E1UL   // a blank chip prepared for a TigerTag write
// Page 5 when the tag names no catalogue product.
#define TIGER_PRODUCT_NONE  0xFFFFFFFFUL

#define TIGER_TYPE_FILAMENT  0x8E
#define TIGER_TYPE_RESIN     0xAD
#define TIGER_DIAMETER_175   0x38
#define TIGER_DIAMETER_285   0xDD
#define TIGER_UNIT_G         0x15
#define TIGER_UNIT_KG        0x23
// Aspects whose colours the record treats differently (id_aspect.json).
#define TIGER_ASPECT_TRICOLOR  24
#define TIGER_ASPECT_RAINBOW   145
#define TIGER_ASPECT_BICOLOR   252

// Where the record lies on the chip.
#define TIGER_FIRST_PAGE      4
#define TIGER_DATA_PAGES      20      // pages 4 to 0x17
#define TIGER_DATA_BYTES      80
#define TIGER_PAGE_AVAILABLE  0x17    // the remaining quantity
#define TIGER_FIRST_SIG_PAGE  0x18
#define TIGER_LAST_PAGE       0x27
#define TIGER_TAG_BYTES       144     // data and signature: what a chip must hold
#define TIGER_MESSAGE_BYTES   28

// Seconds from 1970-01-01 to 2000-01-01, the tag's epoch.
#define TIGER_EPOCH_UNIX      946684800UL
// HueForge TD in tenths; the spec gives 10..1000 and an example of 1.
#define TIGER_TD_MIN          1
#define TIGER_TD_MAX          1000
// The largest u24 field (measure, remaining).
#define TIGER_U24_MAX         0xFFFFFFUL
// The most grams a TagInfo weight holds.
#define TIGER_GRAMS_MAX       65535UL
#define TIGER_GRAMS_PER_KG    1000UL

enum TigerKind : uint8_t {
  TIGER_NONE = 0,   // not a TigerTag
  TIGER_INIT,       // blank, prepared
  TIGER_V1,
  TIGER_PLUS,
};

struct TigerTag {
  uint8_t  kind;              // TigerKind
  uint32_t product_id;        // TIGER_PRODUCT_NONE when none
  uint16_t material_id;
  uint8_t  aspect1, aspect2;
  uint8_t  type_id;
  uint8_t  diameter_id;       // mix time in minutes on a resin tag
  uint16_t brand_id;
  uint8_t  rgba1[4];
  uint8_t  rgb2[3], rgb3[3];
  uint32_t measure;           // quantity at manufacture, in unit_id
  uint8_t  unit_id;
  uint16_t nozzle_min, nozzle_max;   // work temperature on a resin tag
  uint8_t  dry_c, dry_h, bed_min, bed_max;   // curing and washing on resin
  uint32_t stamp;             // seconds since 2000-01-01 UTC, also the twin id
  uint8_t  tag_index, tag_count;     // 0 = unknown
  uint16_t td_x10;            // 0 when none or out of range
  char     message[TIGER_MESSAGE_BYTES + 1];   // cleaned, see tigerMessageClean()
  uint32_t available;         // remaining quantity, in unit_id
};

// What page 4 says.
TigerKind tigerKindOf(const uint8_t page4[4]);

// The 80 data bytes (pages 4 to 0x17) into fields. False when page 4 is not a
// TigerTag id. An Init tag decodes with every other field left zero.
bool tigerDecode(const uint8_t data[TIGER_DATA_BYTES], TigerTag* out);

// The fields into the 80 data bytes. The reserved bytes are written zero, the
// message is cut on a character boundary. kind picks page 4.
void tigerEncode(const TigerTag& in, uint8_t data[TIGER_DATA_BYTES]);

// The message bytes as text that is safe everywhere: up to the first 0, bytes
// below 0x20 dropped, cut before the first invalid UTF-8 sequence.
void tigerMessageClean(const uint8_t* raw, size_t raw_len, char* out, size_t out_size);
// The same text for the display, whose fonts hold ASCII and U+00C0 to U+00FF:
// every other character becomes '?'.
void tigerMessageForDisplay(const char* clean, char* out, size_t out_size);

// How the colours of a filament lie on it.
enum TigerColourLayout : uint8_t {
  TIGER_LAYOUT_SINGLE = 0,
  TIGER_LAYOUT_GRADIENT,   // Rainbow: one colour turning into the next
  TIGER_LAYOUT_SIDE,       // Bicolor, Tricolor: side by side
};
TigerColourLayout tigerColourLayout(const TigerTag& t);
// Clear filament: colour 1 has alpha 0 and names no hue. A translucent
// rainbow (alpha 128) is not clear.
bool tigerIsClear(const TigerTag& t);
// Whether colour 2 and 3 are colours of the spool. Side by side they count
// as they are, black included; otherwise only when they hold one - most
// rainbow tags leave them empty, and those are no black stripes.
bool tigerHasColour2(const TigerTag& t);
bool tigerHasColour3(const TigerTag& t);

// The filament on a full spool in grams: the measure in g, or in kg up to
// 65 kg. 0 for any other unit, or when it does not fit.
uint16_t tigerFullGrams(const TigerTag& t);
// The remaining quantity in grams, when the tag states one: unit g or kg and
// 0 < available <= measure. A 0 there means "not stated", not "empty".
bool tigerRemainingGrams(const TigerTag& t, uint16_t* grams);

// The production date as "YYYY-MM-DD" (UTC), empty for a stamp of 0.
void tigerStampDate(uint32_t stamp, char* out, size_t out_size);

// A backend's ISO 8601 time ("2025-03-29T01:33:16Z", or with a space for
// the T; fractions and offset ignored, read as UTC) as the tag's stamp. 0
// when it does not parse or lies before 2000.
uint32_t tigerStampFromIso(const char* iso);

// The stamp written for a spool: the day it was registered, with the spool
// id as the time of day. The spec takes an equal stamp for "tags of the same
// spool", and spools registered in one go share their second; this keeps
// twins of one spool equal, other spools apart, and the date as it was.
// registered as it is for no spool id, 0 for no registration.
uint32_t tigerSpoolStamp(uint32_t registered, int spool_id);

// What is left as the tag stores it: never above the full weight (a reading
// above it means 100 %), never above what 24 bits hold.
uint32_t tigerClampAvailable(uint32_t grams, uint32_t measure);

// The diameter id for a filament of this many millimetres: 2.85 mm (and the
// "3 mm" some backends say for it) is TIGER_DIAMETER_285, everything else,
// an unknown 0 included, the 1.75 mm nearly every spool has.
uint8_t tigerDiameterId(float diameter_mm);

// The message this scale writes onto a tag of its own: "SpoolmanScale #<id>".
void tigerOwnMessage(int spool_id, char* out, size_t out_size);
// The spool id in such a message, 0 when the message is anything else.
int tigerOwnSpoolId(const char* message);
