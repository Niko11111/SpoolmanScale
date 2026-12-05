#pragma once

// Shared by the files behind services/tag_write.h and by nothing else:
// tag_write.cpp (the jobs), ntag_pages.cpp (the pages), tag_format_ace.cpp,
// tag_format_openspool.cpp and tag_format_tigertag.cpp (the records),
// tag_tiger_weight.cpp (a TigerTag's remaining weight), tag_inspect.cpp (what
// is read back). Everything outside them goes through tag_write.h.

#include <ArduinoJson.h>
#include <stddef.h>
#include <stdint.h>

#include "services/tag_write.h"
#include "tigertag/tigertag_tag.h"

// The helpers behind tag_write.h carry short, generic names (wrPage, readText,
// appendf), so they live in their own namespace and reach no other file. The
// #defines below are not scoped by it; only the five tag files include this.
namespace tagw {

// ACE page map (DnG-Crafts/ACE-RFID). Pages are 4 bytes.
#define ACE_P_MAGIC     4
#define ACE_P_SKU       5
#define ACE_P_BRAND    10
#define ACE_P_MATERIAL 15
#define ACE_P_COLOR    20
#define ACE_P_EXTRUDER 24
#define ACE_P_BED      29
#define ACE_P_DIALEN   30
#define ACE_P_WEIGHT   31

// Everything from the first user page through the last one ACE touches.
#define ACE_BYTES      ((ACE_P_WEIGHT - 4 + 1) * 4)

struct AceFields {
  char     sku[17];
  char     brand[17];
  char     material[17];
  uint8_t  r, g, b;
  uint16_t et_lo, et_hi, bed_lo, bed_hi;
  uint16_t dia_x100, length_m, weight_g;
};

// The page every record starts on, once the four the chip keeps for itself
// are past.
#define NTAG_FIRST_USER_PAGE    4
// Bytes in one NTAG page.
#define NTAG_BYTES_PER_PAGE     4
// One past the highest page number a READ can address.
#define NTAG_PAGE_LIMIT         256

// NDEF on an NTAG: TLV 0x03, length, one application/json record, 0xFE.
// Record header D2 = MB|ME|SR, TNF 2 (media type).
//
// The single byte TLV length field is what caps the payload, not the tag: past
// 255 total the TLV would need its three byte form, which nothing here writes.
#define NDEF_JSON_MAX 250

// ---- tag_format_ace.cpp
void buildAce(JsonObjectConst sp, AceFields *f);
void aceToInfo(const AceFields *f, TagInfo *ti);
void describeAce(const AceFields *f, char *out, size_t out_len);
bool writeAce(const AceFields *f);

// ---- tag_format_openspool.cpp
bool writeNdefJson(const char *json);
int  buildOpenSpoolJson(const AceFields *f, int spool_id, TagFormat fmt,
                        char *json, size_t json_len);
bool writeOpenSpool(const AceFields *f, int spool_id, TagFormat fmt);
bool readOpenSpool(char *out, size_t out_len);
void describeOpenSpool(const char *json, char *out, size_t out_len, TagInfo *ti);

// ---- tag_inspect.cpp
// Whether the spool names this tag id (a UID, a tray uuid) in any of its tag
// fields or in Spoolman's own tag relation, however it was written.
bool spoolBindsId(JsonObjectConst sp, const char* id);

// ---- tag_format_tigertag.cpp
// TagInfo from a decoded TigerTag, for the tag view and a write's preview.
void tigerToInfo(const TigerTag& t, TagInfo* ti);
// Reads pages 4 to 0x17 of the selected tag and describes the TigerTag on
// them: the short text, the fields, the raw JSON. Keeps the record for
// tigerLastTag(). False on a short read, which must not be cached.
bool describeTiger(char* out, size_t out_len, TagInfo* ti, char* raw, size_t raw_len);
// The record for a spool: material and aspect by name or family, brand by
// name, colour 1, weight, remaining, nozzle and bed, the spool's registration
// as the stamp, "SpoolmanScale #<id>" as the message.
void buildTiger(JsonObjectConst sp, int spool_id, TigerTag* t);
// Onto the selected tag, pages 4 to 0x27, read back. Refuses a tag that
// holds less than 144 bytes or reports no size.
bool writeTiger(const TigerTag& t);
// What buildTiger() would put on a tag for this spool: its fields (info may
// be null) and the short text the page compares.
void previewTiger(JsonObjectConst sp, int spool_id, TagInfo* info, char* out, size_t out_len);

// ---- ntag_pages.cpp
// The NTAG every page below goes onto, set once selectWritableTag() found it.
void ntagPagesSelect(const uint8_t *uid, uint8_t uid_len);
const uint8_t* ntagPagesUid();
uint8_t ntagPagesUidLen();
void progressBegin(uint16_t total);
bool wrPage(uint8_t page, const uint8_t *d);
bool rdPageIs(uint8_t page, const uint8_t *expect);
uint16_t tagUserBytes();
uint8_t lastUserPage();
bool wrText(uint8_t first, const char *s);
bool wrU16Pair(uint8_t page, uint16_t a, uint16_t b);
bool eraseTag();
void readText(uint8_t first, char *out, size_t out_len);
// count pages from first into out (count * NTAG_BYTES_PER_PAGE bytes), one READ
// per four pages. False as soon as one READ fails; out is then partly filled.
bool readPages(uint8_t first, uint16_t count, uint8_t *out);
uint16_t rdU16(const uint8_t *d);

// ---- tag_inspect.cpp
void refreshCache(bool force = false);
// A write or an erase changed the tag under a UID that did not.
void tagCacheMarkDirty();
size_t appendf(char *out, size_t out_len, size_t n, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

// ---- tag_write.cpp
// Why the page write of the running job failed, reported when the job ends.
void tagWriteFail(uint8_t code, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

}  // namespace tagw
