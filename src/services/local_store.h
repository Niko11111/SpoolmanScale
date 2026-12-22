#pragma once

#include <stddef.h>
#include <stdint.h>

// ============================================================
//  LOCAL STORE: THE DATA BEHIND THE INVENTORY ON THE SCALE
//
//  Pure logic without Arduino, so the host tests compile this code
//  directly and the flash and the card are replaced by RAM there.
//  The rules come from SpoolmanScale_Lager_Eckpunkte_v1_6.md:
//
//  - Every record carries a format version, its type, its id, an
//    8 character Crockford Base32 key (ss_key), rev_seq, updated_at,
//    a CRC32 and a generous reserve.
//  - Active spools, filaments, vendors and field definitions live in
//    fixed slots of the state image, so a slot never moves when it
//    is written (N-01).
//  - The flash buffer holds entries with only the changed fields as
//    absolute values, or a whole record for a new spool (N-03).
//    Replaying an entry any number of times gives the same state.
//  - seq never falls back; rev_seq of a record is the seq of its last
//    change. Deletion marks form a ring of LS_DELETE_MARKS entries and say
//    from which seq on they are complete (N-26).
//  - The archive index is small enough to stay in PSRAM; a tag lookup
//    never reads the archive file (N-13).
//  - PSRAM holds only the compact hot records (variant a): long and
//    rarely used fields, all extra values and all comments live in
//    fixed-size card files and are loaded when an entity is opened.
//  - Tags are one common table (UID, owner, free format, added) with a
//    global limit of 2000, shared by spools and filaments.
// ============================================================

#define LS_FORMAT_VERSION               2u
#define LS_DEFAULT_DIAMETER_MM          1.75f

#define LS_MAX_ACTIVE_SPOOLS            400u
#define LS_MAX_ARCHIVE_SPOOLS           2000u
#define LS_MAX_VENDORS                  100u
#define LS_MAX_FILAMENTS                400u
#define LS_MAX_FIELD_DEFS               32u
#define LS_MAX_TAGS                     2000u

#define LS_MAX_COMMENT_CHARS            1024u
#define LS_MAX_COMMENT_BYTES            4096u
#define LS_COMMENT_BUF_BYTES            (LS_MAX_COMMENT_BYTES + 1u)
#define LS_COMMENT_PREVIEW_CHARS        200u

#define LS_KEY_CHARS                    8u
#define LS_INV_ID_CHARS                 8u
// Legacy in-memory tag slots kept only so old callers can seed records; the
// canonical tag store is the common table in LsStore (unlimited per owner).
#define LS_MAX_TAGS_PER_SPOOL           2u
#define LS_MAX_OLD_IDS                  16u
// N-26 allows fewer marks when PSRAM is tight; the archive tag pool and the
// common tag table share the fixed 350 KB budget.
#define LS_DELETE_MARKS                 512u
#define LS_CONSUMER_SLOTS               8u
#define LS_UID_PACK_BYTES               16u
#define LS_UID_CHARS_MAX                32u

// Fixed record sizes in bytes. Every record size divides the 4 KB state
// piece, and every segment of the state image starts on a piece boundary,
// so a change during a state write never tears a record across two pieces.
#define LS_VENDOR_RECORD_BYTES          128u
#define LS_FILAMENT_RECORD_BYTES        256u
#define LS_SPOOL_RECORD_BYTES           128u
#define LS_FIELD_DEF_RECORD_BYTES       128u
#define LS_ARCHIVE_INDEX_BYTES          16u
#define LS_ARCHIVE_TAG_BYTES            20u
#define LS_DELETE_MARK_BYTES            16u
#define LS_CONSUMER_BYTES               28u
// Tags live in two parallel arrays: a 32 byte slot (hot) and a 16 byte free
// text format (cold in the archive, still small enough for PSRAM). Together
// they take 48 bytes per tag instead of 64, leaving room for the former tag
// pool of archived spools inside the 350 KB budget.
#define LS_TAG_SLOT_BYTES               32u
#define LS_TAG_FORMAT_BYTES             16u
#define LS_TAG_RECORD_BYTES             (LS_TAG_SLOT_BYTES + LS_TAG_FORMAT_BYTES)
#define LS_MAX_ARCHIVE_TAGS             2000u

// Cold record sizes (card files and archive record). These are encoded
// compactly and padded to the fixed slot size of their card file.
#define LS_VENDOR_COLD_BYTES            770u
#define LS_FILAMENT_COLD_BYTES          966u
#define LS_SPOOL_COLD_BYTES             647u
#define LS_VENDOR_COLD_SLOT             1024u
#define LS_FILAMENT_COLD_SLOT           1024u
#define LS_SPOOL_COLD_SLOT              1024u

// Flash buffer: 16 sectors of 4 KB = 64 KB (0xA1000..0xB1000).
#define LS_FLASH_BUFFER_BYTES           (64u * 1024u)
#define LS_FLASH_SECTOR_BYTES           4096u
#define LS_FLASH_SECTORS                (LS_FLASH_BUFFER_BYTES / LS_FLASH_SECTOR_BYTES)
#define LS_FLASH_SECTOR_HEADER_BYTES    16u
#define LS_ENTRY_HEADER_BYTES           20u
#define LS_ENTRY_CRC_BYTES              4u
#define LS_ENTRY_OVERHEAD               (LS_ENTRY_HEADER_BYTES + LS_ENTRY_CRC_BYTES)
#define LS_ENTRY_PAYLOAD_MAX            (LS_FLASH_SECTOR_BYTES - LS_FLASH_SECTOR_HEADER_BYTES - LS_ENTRY_OVERHEAD)

#define LS_ENTRY_MAGIC                  0x314A534Cu  // "LSJ1"
#define LS_SECTOR_MAGIC                 0x3148534Cu  // "LSH1"
#define LS_STATE_MAGIC                  0x3153534Cu  // "LSS1"

// History events: 32 bytes each, appended sector by sector, never overwritten.
#define LS_HISTORY_EVENT_BYTES          32u
#define LS_HISTORY_SECTOR_BYTES         4096u
#define LS_HISTORY_EVENTS_PER_SECTOR    (LS_HISTORY_SECTOR_BYTES / LS_HISTORY_EVENT_BYTES)

// Archive record embeds the hot spool, filament and vendor records, their
// cold fields and the three comments in one fixed 16 KB record, enough for
// three maximum-size (4 KB UTF-8) comments at the same time.
#define LS_ARCHIVE_RECORD_BYTES         16384u

// State image layout (512 KB file on the card; the image is 72 pieces of
// 4 KB, the rest of the file stays free).
#define LS_STATE_HEADER_BYTES           64u
#define LS_STATE_PIECE_BYTES            4096u
#define LS_STATE_PIECES                 72u
#define LS_STATE_BYTES                  (LS_STATE_PIECES * LS_STATE_PIECE_BYTES)

static_assert(LS_FLASH_SECTORS == 16, "the flash buffer has 16 sectors");
static_assert(LS_STATE_BYTES == 294912u, "the state image is 72 pieces");
static_assert(LS_STATE_BYTES <= 512u * 1024u, "the state image fits 512 KB");
static_assert(4096u % LS_VENDOR_RECORD_BYTES == 0 && 4096u % LS_FILAMENT_RECORD_BYTES == 0 &&
              4096u % LS_SPOOL_RECORD_BYTES == 0 && 4096u % LS_FIELD_DEF_RECORD_BYTES == 0 &&
              4096u % LS_TAG_SLOT_BYTES == 0 && 4096u % LS_TAG_FORMAT_BYTES == 0 &&
              4096u % LS_ARCHIVE_INDEX_BYTES == 0,
              "records divide the state piece");

enum LsStatus : uint8_t {
  LS_OK = 0,
  LS_ERR_BAD_ARG = 1,
  LS_ERR_CORRUPT = 2,       // magic or CRC wrong
  LS_ERR_FORMAT_NEWER = 3,  // LS-12: newer format version than this firmware
  LS_ERR_FORMAT_OLD = 4,
  LS_ERR_FOREIGN = 5,       // entry of another inventory id: never applied (LS-08)
  LS_ERR_FULL = 6,          // LS-05: flash buffer full
  LS_ERR_LIMIT = 7,         // LS-09: 400 active spools (or another table full)
  LS_ERR_ARCHIVE_FULL = 8,  // LS-18
  LS_ERR_DUPLICATE = 9,
  LS_ERR_NOT_FOUND = 10,
  LS_ERR_COMMENT = 11,      // comment over 1024 characters or 4 KB UTF-8
  LS_ERR_NO_CARD = 12,      // LS-02 / LS-01: card missing
  LS_ERR_CARD_BAD = 13,     // LS-03: card cannot be mounted or files not created
  LS_ERR_NO_STAND = 14,     // LS-06: neither state A nor B is valid
  LS_ERR_BUSY = 15,         // LS-20: inventory still loading
  LS_ERR_IO = 16,           // card or flash I/O failed
  LS_ERR_ARCHIVE_TAG_FULL = 17,  // former tag pool of the archive is full
};

enum LsType : uint8_t {
  LS_TYPE_NONE = 0,
  LS_TYPE_VENDOR = 1,
  LS_TYPE_FILAMENT = 2,
  LS_TYPE_SPOOL = 3,
  LS_TYPE_FIELD_DEF = 4,
};

enum LsTagFormat : uint8_t {
  LS_TAGFMT_UNKNOWN = 0,
  LS_TAGFMT_NTAG = 1,
  LS_TAGFMT_BAMBU = 2,
};

enum LsFieldType : uint8_t {
  LS_FT_TEXT = 0,
  LS_FT_INT = 1,
  LS_FT_FLOAT = 2,
  LS_FT_BOOL = 3,
  LS_FT_INT_RANGE = 4,
  LS_FT_FLOAT_RANGE = 5,
  LS_FT_DATETIME = 6,
  LS_FT_CHOICE = 7,
};

// Which nullable fields a record actually carries. A record field is
// absent when its bit is clear, not when its number is zero.
#define LS_VENV_EMPTY_SPOOL_WEIGHT      (1u << 0)
#define LS_VENV_EXTERNAL_ID             (1u << 1)
#define LS_FILV_PRICE                   (1u << 0)
#define LS_FILV_WEIGHT                  (1u << 1)
#define LS_FILV_SPOOL_WEIGHT            (1u << 2)
#define LS_FILV_EXTRUDER_TEMP           (1u << 3)
#define LS_FILV_BED_TEMP                (1u << 4)
#define LS_SPV_FILAMENT                 (1u << 0)
#define LS_SPV_USED                     (1u << 1)
#define LS_SPV_REMAINING                LS_SPV_USED  // old name, now used_weight
#define LS_SPV_INITIAL                  (1u << 2)
#define LS_SPV_SPOOL_WEIGHT             (1u << 3)
#define LS_SPV_REGISTERED               (1u << 4)
#define LS_SPV_FIRST_USED               (1u << 5)
#define LS_SPV_LAST_USED                (1u << 6)
#define LS_SPV_PRICE                    (1u << 7)

#define LS_EXTRA_BYTES                  512u
#define LS_EXTRA_KEY_MAX                48u
#define LS_EXTRA_VALUE_MAX              480u

#define LS_VENDOR_NAME_MAX              64u
#define LS_VENDOR_EXTID_MAX             256u
#define LS_FIL_MATERIAL_MAX             64u
#define LS_FIL_NAME_MAX                 64u
#define LS_FIL_COLOR_MAX                10u
#define LS_FIL_MULTI_MAX                128u
#define LS_FIL_DIRECTION_MAX            16u
#define LS_FIL_ARTICLE_MAX              64u
#define LS_FIL_EXTID_MAX                256u
#define LS_SPOOL_LOCATION_MAX           64u
#define LS_SPOOL_LOT_MAX                64u
#define LS_FIELDDEF_KEY_MAX             24u
#define LS_FIELDDEF_NAME_MAX            32u
#define LS_FIELDDEF_DEFAULT_MAX         24u
#define LS_FIELDDEF_UNIT_MAX            8u
#define LS_FIELDDEF_CHOICES_MAX         64u
#define LS_TAG_FORMAT_MAX               15u
#define LS_CONSUMER_NAME_MAX            24u
#define LS_TAG_UID_CHARS                (LS_UID_CHARS_MAX + 1u)

// Free extra fields as key/value pairs in one compact blob (TLV).
struct LsExtra {
  uint16_t len;
  uint8_t data[LS_EXTRA_BYTES];
};

struct LsVendorRec {
  uint32_t id;
  char ss_key[LS_KEY_CHARS + 1u];
  uint32_t rev_seq;
  uint32_t updated_at;
  uint32_t valid;
  char name[LS_VENDOR_NAME_MAX];
  float empty_spool_weight;
  // Cold fields (card file, not in the PSRAM hot record).
  LsExtra extra;
  char external_id[LS_VENDOR_EXTID_MAX];
};

struct LsFilamentRec {
  uint32_t id;
  char ss_key[LS_KEY_CHARS + 1u];
  uint32_t rev_seq;
  uint32_t updated_at;
  uint32_t valid;
  uint32_t vendor_id;
  char material[LS_FIL_MATERIAL_MAX];
  char name[LS_FIL_NAME_MAX];
  char color_hex[LS_FIL_COLOR_MAX];
  char multi_color_direction[LS_FIL_DIRECTION_MAX];
  float density;
  float diameter;
  float weight;
  float spool_weight;
  int16_t extruder_temp;
  int16_t bed_temp;
  // Cold fields (card file, not in the PSRAM hot record).
  char article_number[LS_FIL_ARTICLE_MAX];
  char external_id[LS_FIL_EXTID_MAX];
  char multi_color_hexes[LS_FIL_MULTI_MAX];
  float price;
  LsExtra extra;
};

struct LsTag {
  char uid[LS_TAG_UID_CHARS];
  uint8_t format;
};

struct LsSpoolRec {
  uint32_t id;
  char ss_key[LS_KEY_CHARS + 1u];
  uint32_t rev_seq;
  uint32_t updated_at;
  uint32_t valid;
  uint32_t filament_id;
  float used_weight;
  float initial_weight;
  float spool_weight;
  uint32_t registered;
  uint32_t first_used;
  uint32_t last_used;
  uint8_t archived;
  char location[LS_SPOOL_LOCATION_MAX];
  // Legacy in-memory tag seeds (never part of the hot record). The
  // canonical tags live in the common LsStore tag table.
  uint8_t tag_count;
  LsTag tags[LS_MAX_TAGS_PER_SPOOL];
  // Cold fields (card file, not in the PSRAM hot record).
  char lot_nr[LS_SPOOL_LOT_MAX];
  float price;
  uint8_t old_id_count;
  uint32_t old_ids[LS_MAX_OLD_IDS];
  LsExtra extra;
};

struct LsFieldDef {
  uint32_t id;
  char ss_key[LS_KEY_CHARS + 1u];
  uint32_t rev_seq;
  uint32_t updated_at;
  uint32_t valid;
  uint8_t target;       // LsType: vendor, filament or spool
  uint8_t field_type;   // LsFieldType
  uint8_t multi_choice;
  uint8_t entity_type;  // LsType (Spoolman entity_type)
  int16_t order;
  char key[LS_FIELDDEF_KEY_MAX];
  char name[LS_FIELDDEF_NAME_MAX];
  char default_value[LS_FIELDDEF_DEFAULT_MAX];
  char unit[LS_FIELDDEF_UNIT_MAX];
  char choices[LS_FIELDDEF_CHOICES_MAX];
};

// Common tag table operations take this small reference, keeping every
// function at most 5 parameters.
struct LsTagRef {
  const char* uid;
  uint8_t owner_type;  // LS_TYPE_SPOOL or LS_TYPE_FILAMENT
  uint32_t owner_id;
  const char* format;
  uint32_t added;
};

// Common tag table record (API view; format is a free text up to 15 bytes).
struct LsTagRec {
  uint8_t uid[LS_UID_PACK_BYTES];
  uint8_t uid_len;
  uint8_t owner_type;  // LS_TYPE_SPOOL or LS_TYPE_FILAMENT
  uint16_t reserved;
  uint32_t owner_id;
  uint32_t added;
  char format[LS_TAG_FORMAT_BYTES];
};

// Compact slot stored in PSRAM and in the state image next to tag_formats.
struct LsTagSlot {
  uint8_t uid[LS_UID_PACK_BYTES];
  uint8_t uid_len;
  uint8_t owner_type;  // LS_TYPE_SPOOL or LS_TYPE_FILAMENT
  uint16_t reserved;
  uint32_t owner_id;
  uint32_t added;
  uint32_t reserved2;
};
static_assert(sizeof(LsTagSlot) == LS_TAG_SLOT_BYTES, "tag slot is exactly its slot");

// ------------------------------------------------------------
//  Helpers: CRC, UTF-8, keys, extra
// ------------------------------------------------------------

uint32_t lsCrc32(const void* data, size_t len);

// Copies at most dst_size - 1 bytes of src and never cuts a UTF-8
// sequence. Returns the bytes copied, out is always NUL terminated.
size_t lsUtf8Copy(char* dst, size_t dst_size, const char* src);
size_t lsUtf8Chars(const char* s);
bool lsCommentValid(const char* s);
size_t lsCommentPreview(const char* s, char* out, size_t out_size);

bool lsKeyValid(const char* key);
void lsKeyMake(uint64_t bits, char out[LS_KEY_CHARS + 1u]);

void lsExtraClear(LsExtra* e);
bool lsExtraSet(LsExtra* e, const char* key, const char* value);
bool lsExtraGet(const LsExtra* e, const char* key, char* out, size_t out_size);
bool lsExtraRemove(LsExtra* e, const char* key);

// Tag UIDs are compared as uppercase hex digits only (spec section 5).
void lsUidNormalize(const char* in, char* out, size_t out_size);
uint8_t lsUidPack(const char* uid, uint8_t out[LS_UID_PACK_BYTES]);
void lsUidUnpack(const uint8_t* packed, uint8_t len, char* out, size_t out_size);

// Material default density and 1.75 mm diameter from the existing tables.
void lsFilamentApplyDefaults(LsFilamentRec* rec);

// Derived spool values (Spoolman semantics).
float lsSpoolRemainingWeight(const LsSpoolRec& rec);
bool lsSpoolUsedLength(const LsSpoolRec& sp, const LsFilamentRec* fil, float* used_m, float* rem_m);
bool lsSpoolHasOldId(const LsSpoolRec& rec, uint32_t number);

// ------------------------------------------------------------
//  Records: fixed size, header, CRC32, reserve
// ------------------------------------------------------------

LsStatus lsVendorEncode(const LsVendorRec& rec, uint8_t* out, size_t out_size);
LsStatus lsVendorDecode(const uint8_t* in, size_t in_size, LsVendorRec& out);
LsStatus lsFilamentEncode(const LsFilamentRec& rec, uint8_t* out, size_t out_size);
LsStatus lsFilamentDecode(const uint8_t* in, size_t in_size, LsFilamentRec& out);
LsStatus lsSpoolEncode(const LsSpoolRec& rec, uint8_t* out, size_t out_size);
LsStatus lsSpoolDecode(const uint8_t* in, size_t in_size, LsSpoolRec& out);
LsStatus lsFieldDefEncode(const LsFieldDef& rec, uint8_t* out, size_t out_size);
LsStatus lsFieldDefDecode(const uint8_t* in, size_t in_size, LsFieldDef& out);

// Cold record codecs (long fields, extras).
LsStatus lsVendorColdEncode(const LsVendorRec& rec, uint8_t* out, size_t out_size);
LsStatus lsVendorColdDecode(const uint8_t* in, size_t in_size, LsVendorRec& out);
LsStatus lsFilamentColdEncode(const LsFilamentRec& rec, uint8_t* out, size_t out_size);
LsStatus lsFilamentColdDecode(const uint8_t* in, size_t in_size, LsFilamentRec& out);
LsStatus lsSpoolColdEncode(const LsSpoolRec& rec, uint8_t* out, size_t out_size);
LsStatus lsSpoolColdDecode(const uint8_t* in, size_t in_size, LsSpoolRec& out);

uint8_t  lsRecordVersion(const uint8_t* rec);
uint8_t  lsRecordType(const uint8_t* rec);
uint32_t lsRecordId(const uint8_t* rec);
uint32_t lsRecordRevSeq(const uint8_t* rec);
uint32_t lsRecordUpdatedAt(const uint8_t* rec);
void     lsRecordKey(const uint8_t* rec, char out[LS_KEY_CHARS + 1u]);
bool     lsRecordEmpty(const uint8_t* rec);

// ------------------------------------------------------------
//  Flash buffer entries (N-03)
// ------------------------------------------------------------

enum LsEntryType : uint8_t {
  LS_ENTRY_FIELDS = 1,
  LS_ENTRY_NEW_SPOOL = 2,
  LS_ENTRY_NEW_FILAMENT = 3,
  LS_ENTRY_NEW_VENDOR = 4,
  LS_ENTRY_NEW_FIELD_DEF = 5,
  LS_ENTRY_DELETE = 6,
  LS_ENTRY_ACK = 7,
  // Archiving frees the active slot without a deletion mark (N-26, N-27).
  LS_ENTRY_ARCHIVE = 8,
  // Restoring writes vendor/filament (when missing) and the spool in one
  // replayable entry, each with its own seq inside the payload.
  LS_ENTRY_RESTORE = 9,
  // Final deletion from the archive: a deletion mark for a spool that is not
  // in the active store, carrying its key so the mark survives replay.
  LS_ENTRY_DELETE_KEY = 10,
  // Compact creation entry for API-created spools: 8 byte ss_key followed by
  // a FIELDS payload with only the set fields (N-03: only changed fields).
  LS_ENTRY_NEW_SPOOL_FIELDS = 11,
  // Common tag table update (link/unlink) and a setting change.
  LS_ENTRY_TAG = 12,
  LS_ENTRY_SETTING = 13,
};

struct LsEntryView {
  uint8_t type;
  uint32_t seq;
  char inventory_id[LS_INV_ID_CHARS + 1u];
  const uint8_t* payload;
  uint16_t payload_len;
};

size_t lsEntryEncode(const LsEntryView& view, uint8_t* out, size_t out_size);
LsStatus lsEntryDecode(const uint8_t* in, size_t len, LsEntryView& out, size_t* consumed);

// Payload builders. The patch builders emit only fields that differ
// between before and after, each as its absolute new value.
bool lsPatchEncodeVendor(const LsVendorRec& before, const LsVendorRec& after,
                         uint8_t* out, size_t out_size, size_t* out_len);
bool lsPatchEncodeFilament(const LsFilamentRec& before, const LsFilamentRec& after,
                           uint8_t* out, size_t out_size, size_t* out_len);
bool lsPatchEncodeSpool(const LsSpoolRec& before, const LsSpoolRec& after,
                        uint8_t* out, size_t out_size, size_t* out_len);
size_t lsPayloadDelete(uint8_t target, uint32_t id, uint8_t out[5]);
size_t lsPayloadAck(uint8_t slot, uint32_t ack_seq, uint8_t out[5]);

// ------------------------------------------------------------
//  Deletion marks, consumers, tags, state
// ------------------------------------------------------------

struct LsDeleteMark {
  char ss_key[LS_KEY_CHARS];
  uint8_t type;
  uint8_t reserved[3];
  uint32_t seq;
};

struct LsConsumer {
  char name[LS_CONSUMER_NAME_MAX];
  uint32_t ack_seq;
  uint32_t reserved;
};

// Large working structures: P2 puts these in PSRAM, never on the stack
// and never as a static object in internal RAM (3.0 point 6).
struct LsStore {
  char inventory_id[LS_INV_ID_CHARS + 1u];
  uint32_t seq;
  uint32_t marks_complete_from;
  uint32_t spool_number_max;
  uint32_t buffer_base_seq;  // last buffer seq included before the state write started
  uint16_t marks_head;   // next mark to overwrite (oldest when full)
  uint16_t marks_count;  // marks in the ring, up to LS_DELETE_MARKS
  char setting_currency[8];
  uint8_t setting_round_prices;
  uint8_t reserved_settings[3];
  LsDeleteMark marks[LS_DELETE_MARKS];
  LsConsumer consumers[LS_CONSUMER_SLOTS];
  LsTagSlot tags[LS_MAX_TAGS];
  char tag_formats[LS_MAX_TAGS][LS_TAG_FORMAT_BYTES];
  uint8_t vendors[LS_MAX_VENDORS][LS_VENDOR_RECORD_BYTES];
  uint8_t filaments[LS_MAX_FILAMENTS][LS_FILAMENT_RECORD_BYTES];
  uint8_t spools[LS_MAX_ACTIVE_SPOOLS][LS_SPOOL_RECORD_BYTES];
  uint8_t field_defs[LS_MAX_FIELD_DEFS][LS_FIELD_DEF_RECORD_BYTES];
  char field_choices[LS_MAX_FIELD_DEFS][LS_FIELDDEF_CHOICES_MAX];
};

static_assert(sizeof(LsStore) <= 280000u, "hot store fits its share");

void lsStoreInit(LsStore* s, const char* inventory_id, uint32_t start_seq);
uint32_t lsStoreNextSeq(LsStore* s);
uint32_t lsStoreNextSpoolNumber(LsStore* s);
void lsStoreNoteSpoolNumber(LsStore* s, uint32_t number);

LsStatus lsStoreAddVendor(LsStore* s, const LsVendorRec& rec);
LsStatus lsStoreAddFilament(LsStore* s, const LsFilamentRec& rec);
LsStatus lsStoreAddSpool(LsStore* s, const LsSpoolRec& rec);
LsStatus lsStoreAddFieldDef(LsStore* s, const LsFieldDef& rec);

int lsStoreFindSpoolById(const LsStore* s, uint32_t id);
int lsStoreFindSpoolByNumber(const LsStore* s, uint32_t number);
int lsStoreFindSpoolByTag(const LsStore* s, const char* uid);
int lsStoreFindVendorById(const LsStore* s, uint32_t id);
int lsStoreFindFilamentById(const LsStore* s, uint32_t id);
int lsStoreFindFieldDef(const LsStore* s, uint8_t target, const char* key);
int lsStoreFindFieldDefById(const LsStore* s, uint32_t id);
bool lsStoreKeyTaken(const LsStore* s, const char* key);

LsStatus lsStoreGetSpool(const LsStore* s, int slot, LsSpoolRec& out);
LsStatus lsStoreGetFilament(const LsStore* s, int slot, LsFilamentRec& out);
LsStatus lsStoreGetVendor(const LsStore* s, int slot, LsVendorRec& out);
LsStatus lsStoreGetFieldDef(const LsStore* s, int slot, LsFieldDef& out);
LsStatus lsStoreFindSpoolRec(const LsStore* s, uint32_t id, LsSpoolRec& out);

// Common tag table operations.
int lsStoreFindTag(const LsStore* s, const char* uid);
bool lsStoreTagOwner(const LsStore* s, const char* uid, uint8_t* owner_type, uint32_t* owner_id);
LsStatus lsStoreTagAdd(LsStore* s, const LsTagRef& ref);
LsStatus lsStoreTagUpsert(LsStore* s, const LsTagRef& ref);
bool lsStoreTagRemove(LsStore* s, const char* uid, uint8_t owner_type, uint32_t owner_id);
void lsStoreTagRemoveOwner(LsStore* s, uint8_t owner_type, uint32_t owner_id);
uint32_t lsStoreTagCount(const LsStore* s);
uint16_t lsStoreTagCountForOwner(const LsStore* s, uint8_t owner_type, uint32_t owner_id);
bool lsStoreTagGetForOwner(const LsStore* s, uint8_t owner_type, uint32_t owner_id, uint16_t index,
                           LsTagRec& out);
void lsStoreTagSeedLegacy(LsStore* s, uint8_t owner_type, uint32_t owner_id,
                          const LsSpoolRec& sp);

LsStatus lsStoreApplyEntry(LsStore* s, const uint8_t* entry, size_t len);
LsStatus lsStoreDeleteRecord(LsStore* s, uint8_t target, uint32_t id, uint32_t seq);
LsStatus lsStoreUnslotSpool(LsStore* s, uint32_t id);

bool lsStoreFullResyncRequired(const LsStore* s, uint32_t since);
LsStatus lsStoreSetAck(LsStore* s, uint8_t slot, const char* name, uint32_t ack_seq);
LsStatus lsStoreSetSetting(LsStore* s, uint8_t which, const char* value);

size_t lsStateEncode(const LsStore* s, uint8_t* out, size_t out_size);
LsStatus lsStateDecode(LsStore* s, const uint8_t* in, size_t in_len);

// Piece-wise state access for P2 (4 KB pieces, head piece 0 written last).
uint32_t lsStateCrc(const LsStore* s);
bool lsStateEncodeSlice(const LsStore* s, uint32_t offset, uint8_t* out, uint32_t len);
bool lsStateFillSlice(const LsStore* s, uint32_t offset, uint8_t* out, uint32_t len);
bool lsStateApplySlice(LsStore* s, uint32_t offset, const uint8_t* in, uint32_t len);

// ------------------------------------------------------------
//  Archive (N-13)
// ------------------------------------------------------------

// Slim archive index entry: id, rev_seq, packed ss_key (5 bytes, Crockford
// Base32 = 40 bits) and a 3 byte seal (0xA5 marker + CRC16). 16 bytes keeps
// the fixed PSRAM budget under 350 KB with the common tag table.
struct LsArchiveIndexEntry {
  uint32_t spool_id;
  uint32_t rev_seq;
  uint8_t key5[5];
  uint8_t seal[3];
};
static_assert(sizeof(LsArchiveIndexEntry) == LS_ARCHIVE_INDEX_BYTES, "archive index entry is exactly its slot");

// Former tag of an archived spool (N-13): packed UID, length and the archive
// index slot that carries it. The common tag table frees the tag on archive;
// this pool answers the former tag lookup from PSRAM without the archive file.
struct LsArchiveTag {
  uint8_t uid[LS_UID_PACK_BYTES];
  uint8_t uid_len;
  uint8_t reserved;
  uint16_t archive_slot;
};
static_assert(sizeof(LsArchiveTag) == LS_ARCHIVE_TAG_BYTES, "archive tag is exactly its slot");

// PSRAM only (about 72 KB), see LsStore above.
struct LsArchiveIndex {
  uint32_t count;
  uint32_t tag_count;
  LsArchiveIndexEntry entries[LS_MAX_ARCHIVE_SPOOLS];
  LsArchiveTag tags[LS_MAX_ARCHIVE_TAGS];
};

// 350 KB budget covers the hot PSRAM data (store + archive index), including
// all 400 active and 2000 archived spools, 2000 active tags and 2000 former
// archived tag UIDs. LsStorage scratch buffers (~9 KB) and the temporary
// import store during an import are not hot data and are accounted for
// separately on the board (2 MB PSRAM).
static_assert(sizeof(LsStore) + sizeof(LsArchiveIndex) <= 350000u,
              "hot store and archive index fit the 350 KB PSRAM budget");

void lsArchiveInit(LsArchiveIndex* a);
void lsArchiveIndexSeal(LsArchiveIndexEntry* e);
bool lsArchiveIndexEntryValid(const LsArchiveIndexEntry* e);
void lsArchiveIndexEntryKey(const LsArchiveIndexEntry* e, char out[LS_KEY_CHARS + 1u]);
void lsArchiveIndexEntrySetKey(LsArchiveIndexEntry* e, const char* key);
bool lsArchiveIndexEntryKeyIs(const LsArchiveIndexEntry* e, const char* key);
LsStatus lsArchiveIndexAdd(LsArchiveIndex* a, const LsSpoolRec& spool);
LsStatus lsArchiveIndexAddTag(LsArchiveIndex* a, uint16_t archive_slot, const char* uid);
bool lsArchiveIndexRemove(LsArchiveIndex* a, uint32_t spool_id);
bool lsArchiveIndexRemoveTag(LsArchiveIndex* a, uint16_t archive_slot, const char* uid);
int lsArchiveFindByTag(const LsStore* store, const LsArchiveIndex* a, const char* uid);
int lsArchiveFindByTag(const LsArchiveIndex* a, const char* uid);
int lsArchiveFindByNumber(const LsArchiveIndex* a, uint32_t id);
bool lsArchiveKeyTaken(const LsArchiveIndex* a, const char* key);
LsStatus lsStoreArchiveSpool(LsStore* s, LsArchiveIndex* a, uint32_t id);
int lsArchiveTagCountForSlot(const LsArchiveIndex* a, uint16_t archive_slot);
bool lsArchiveTagGetForSlot(const LsArchiveIndex* a, uint16_t archive_slot, uint16_t index,
                            LsTagRec& out);

// Archive record with comments (fixed LS_ARCHIVE_RECORD_BYTES, 16 KB): hot
// records, cold records and the three comments, length-prefixed. Old simple
// encode/decode wrappers carry no comments.
struct LsArchiveInput {
  const LsSpoolRec* spool;
  const LsFilamentRec* fil;
  const LsVendorRec* ven;
  const char* comments[3];  // spool, filament, vendor (may be null)
};
struct LsArchiveComments {
  char* buf[3];
  size_t cap[3];
};
struct LsArchiveDecoded {
  LsSpoolRec* spool;
  LsFilamentRec* fil;
  LsVendorRec* ven;
  LsArchiveComments comments;
};
size_t lsArchiveRecordEncode(const LsSpoolRec& spool, const LsFilamentRec& fil,
                             const LsVendorRec& ven, uint8_t* out, size_t out_size);
size_t lsArchiveRecordEncodeFull(const LsArchiveInput& in, uint8_t* out, size_t out_size);
LsStatus lsArchiveRecordDecode(const uint8_t* in, size_t in_size, LsSpoolRec& spool,
                               LsFilamentRec& fil, LsVendorRec& ven);
LsStatus lsArchiveRecordDecodeInto(const uint8_t* in, size_t in_size, LsArchiveDecoded& out);
LsStatus lsArchiveRecordReadIndex(const uint8_t* in, size_t in_size, LsArchiveIndexEntry& out);

// ------------------------------------------------------------
//  Flash ring buffer (replaced by RAM in host tests, P2 on flash)
// ------------------------------------------------------------

struct LsFlashBuffer {
  uint8_t* mem;
  uint32_t write_sector;
  uint32_t write_off;
  uint32_t next_sector_seq;
  uint32_t released_seq;
  uint8_t started;
};

struct LsFlashEntryRef {
  const uint8_t* data;
  uint32_t len;
};

// RAM model of the flash ring for the host tests. On the device P2 calls
// lsFlashAppend only in a calm loop pass and paces sector erases (one per
// loop pass, 54 ms each); the RAM model is not bit-accurate to NOR flash.
void lsFlashEraseAll(LsFlashBuffer* b, uint8_t* mem);
LsStatus lsFlashResume(LsFlashBuffer* b, uint8_t* mem);
LsStatus lsFlashAppend(LsFlashBuffer* b, const uint8_t* entry, size_t len);
LsStatus lsFlashRelease(LsFlashBuffer* b, uint32_t upto_seq);
uint32_t lsFlashCollect(const LsFlashBuffer* b, LsFlashEntryRef* out, uint32_t max);

// ------------------------------------------------------------
//  History (N-08)
// ------------------------------------------------------------

enum LsSource : uint8_t {
  LS_SOURCE_TAG = 1,
  LS_SOURCE_MANUAL = 2,
  LS_SOURCE_WEB = 3,
};

enum LsHistoryKind : uint8_t {
  LS_HIST_WEIGH = 1,
  LS_HIST_CHANGE = 2,
  LS_HIST_ARCHIVED = 3,
  LS_HIST_RESTORED = 4,
};

struct LsHistoryEvent {
  uint32_t seq;
  uint32_t time;
  char ss_key[LS_KEY_CHARS + 1u];
  uint8_t source;
  uint8_t kind;
  uint8_t field_id;
  float before;
  float after;
};

size_t lsHistoryEncode(const LsHistoryEvent& e, uint8_t out[LS_HISTORY_EVENT_BYTES]);
LsStatus lsHistoryDecode(const uint8_t* in, size_t len, LsHistoryEvent& out);
const char* lsHistoryKindName(uint8_t kind);

struct LsHistoryFile {
  uint8_t* mem;
  uint32_t capacity;
  uint32_t used;
};

void lsHistoryInit(LsHistoryFile* f, uint8_t* mem, uint32_t capacity);
bool lsHistoryAppend(LsHistoryFile* f, const LsHistoryEvent& e);
uint32_t lsHistoryCount(const LsHistoryFile* f);
bool lsHistoryRead(const LsHistoryFile* f, uint32_t index, LsHistoryEvent& out);
