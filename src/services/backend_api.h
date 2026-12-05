#pragma once

// True when the last inventory fetch stopped short of the whole list. Only
// FilaMan pages and can run out of time or pages; the other two answer whole.
// A tag not found in a short list is unknown, not absent.
bool backendLastListPartial();

#include "services/spool_choice.h"
#include <ArduinoJson.h>
#include <stddef.h>
#include <stdint.h>
#include "services/ams_slots.h"
#include "services/backend.h"
#include "services/filament_field_rules.h"
#include "services/filaman_labels.h"
#include "services/spool_detail.h"
#include "services/tag_create.h"

// ============================================================
//  BACKEND API DISPATCH
//
//  Same call surface as spoolman_api, but routed to whichever
//  backend is active. UI and state code calls only this header,
//  never spoolman_api or filaman_api directly.
//
//  In Spoolman mode every function forwards one to one, so the
//  behaviour is byte for byte the one that shipped in v0.5.12.
//  Functions with no FilaMan equivalent return BACKEND_NOT_SUPPORTED
//  there, they never silently do nothing.
//
//  Two functions from spoolman_api are deliberately absent because
//  nothing calls them: spoolmanGetJson and spoolmanIsReachable.
// ============================================================

// Runs once after the connection is up, before the first real call. Only
// BamBuddy needs it: it asks the server whether the inventory is its own or
// proxied to Spoolman, which decides the path prefix of everything that
// follows. A no-op for the other two backends.
void backendAfterConnect();

// Whether a write went through. Any 2xx: Spoolman answers its PATCHes with
// 200, but a server that speaks its API may answer 204, and several write
// paths used to take only an exact 200 - a weight that was saved then read
// as an error.
inline bool backendWriteOk(int code) { return code >= 200 && code < 300; }

// Re-asks the server which inventory it is on. Cheap enough to run with the
// periodic health check, and necessary: switching the filament manager in
// BamBuddy does not fail loudly on our side, it silently points every read
// and write at the other database, where the same id is a different spool.
void backendRefreshMode();

// --- reading -------------------------------------------------
int  backendGetSpoolJson(const char* base_url, int spool_id, JsonDocument& doc,
       uint32_t timeout_ms = 8000, DeserializationError* out_err = nullptr);
// archived_only: a backend that can filter on it answers with the archived
// spools alone (FilaMan); the others answer as for allow_archived, active
// ones included, so a caller still checks each spool's "archived".
int  backendGetSpoolListJson(const char* base_url, bool allow_archived, JsonDocument& doc,
       uint32_t timeout_ms = 8000, JsonDocument* filter = nullptr, DeserializationError* out_err = nullptr,
       bool archived_only = false);
int  backendGetLocationsJson(const char* base_url, JsonDocument& doc,
       uint32_t timeout_ms = 8000, DeserializationError* out_err = nullptr);
int  backendGetSpoolFieldsJson(const char* base_url, JsonDocument& doc,
       uint32_t timeout_ms = 4000, DeserializationError* out_err = nullptr);
int  backendGetHealthCode(const char* base_url, uint32_t timeout_ms = 3000);
bool backendGetVersion(const char* base_url, char* out_version, size_t out_size,
       uint32_t timeout_ms = 3000);
// The address the server's own labels link to, set by its user for that
// purpose: Spoolman's "Base URL", BamBuddy's "External URL". In `out` as the
// server holds it, "" when unset. Returns the HTTP code; BACKEND_NOT_SUPPORTED
// on FilaMan, where each label design carries its own.
int  backendGetLinkBase(char* out, size_t out_size, uint32_t timeout_ms = 3000);

// Where the backend is, taken on the loop task for a request made on another
// one: mode, address and key may change under a task while it runs, and a
// request built from a half-written address goes to nobody. As long as the
// buffers behind backendBaseUrl() and the keys in backend.cpp.
#define BACKEND_TARGET_BASE_LEN 80
#define BACKEND_TARGET_KEY_LEN  80
struct BackendTarget {
  BackendMode mode;
  char base[BACKEND_TARGET_BASE_LEN];
  char key[BACKEND_TARGET_KEY_LEN];   // FilaMan's API key, BamBuddy's, "" on Spoolman
};
void backendTargetSnapshot(BackendTarget* out);   // loop task
// backendGetLinkBase() against a snapshot, from any task.
int  backendGetLinkBaseAt(const BackendTarget& at, char* out, size_t out_size,
       uint32_t timeout_ms = 3000);
int  backendCountActiveSpools(const char* base_url, uint32_t timeout_ms = 6000);

// A fingerprint of the active inventory: how many spools, and the id of one
// witness among them - the newest where the server can sort. Under a kilobyte
// where the list is 176 kB, so a caller holding a copy of the list can ask
// whether it still describes the same set of spools.
//
// It proves the set, not the content: a weight written elsewhere moves
// neither number.
//
// Beside backendCountActiveSpools() rather than in its place, because on
// BamBuddy the two part ways - the count can be had for the price of the
// list, the stamp cannot and answers BACKEND_NOT_SUPPORTED without a request.
// So does a server that answered but sends no count. Every other return is
// the HTTP code as it came, so serverReachIsNetworkFailure() can read it.
//
// Two seconds, not the usual five or more: this runs without a loading
// overlay, and the screen stands still for as long as it takes.
#define SPOOL_STAMP_TIMEOUT_MS 2000
struct InventoryStamp {
  int count;        // active spools, -1 until a request succeeded
  int witness_id;   // 0 for an empty inventory
};
int  backendInventoryStamp(const char* base_url, InventoryStamp* out,
       uint32_t timeout_ms = SPOOL_STAMP_TIMEOUT_MS);

// Date of the last weighing, taken from FilaMan's spool event log. Spoolman
// keeps no such history and answers false, there the scale writes the date
// into last_used itself.
bool backendGetLastWeighedAt(const char* base_url, int spool_id,
       char* out_iso, size_t out_size, uint32_t timeout_ms = 6000);

// Date the spool was last used, for the backends whose spool object does not
// carry one. Only FilaMan: it books print consumption into the event log and
// leaves last_used_at null, so a spool that has been printed from for weeks
// reads as never used everywhere the field is trusted. Any log entry that
// moved the weight counts - a booked print or a weighing - and a move between
// bays does not. The other two answer false; their spool object already has
// the date.
bool backendGetLastUsedAt(const char* base_url, int spool_id,
       char* out_iso, size_t out_size, uint32_t timeout_ms = 6000);

// Server side tag lookup, which turns a scan into one small answer instead of
// the full inventory. Returns an array in the Spoolman shape, usually with a
// single entry. All three backends can do it, each by its own route, so there
// is no BACKEND_NOT_SUPPORTED case here any more.
// The match is not exact in any of them, so the caller must verify every hit.
int  backendFindSpoolByTag(const char* base_url, const char* tag_uuid, JsonDocument& doc,
       uint32_t timeout_ms = 8000, DeserializationError* out_err = nullptr,
       JsonDocument* filter = nullptr);

// The same search against one named tag field, by TagFieldId. Spoolman only;
// FilaMan and BamBuddy answer BACKEND_NOT_SUPPORTED because neither keeps its
// tags in a Spoolman extra field.
//
// backendFindSpoolByTag() above is this with the user's selected field. The
// explicit form is for the fallback pass, which tries the fields the user did
// not select so that switching never makes a linked spool disappear.
//
// The UID is formatted for the field before it is sent, and the field's
// presence is checked first - a filter on a field the server does not have is
// ignored, and Spoolman then answers with the whole inventory. BACKEND_NOT_
// SUPPORTED comes back for a field that is not there, so the caller moves on
// instead of paying for a full transfer that looks like a hit.
int  backendFindSpoolByTagField(uint8_t field_id, const char* base_url, const char* uid,
       JsonDocument& doc, uint32_t timeout_ms = 8000,
       DeserializationError* out_err = nullptr, JsonDocument* filter = nullptr);

// Whether the active Spoolman has a given extra field. Only answers for the
// fields the scale knows - the three tag fields and last_dried - and false for
// anything else, including every field outside Spoolman mode.
//
// One GET settles all of them and the result is cached against the base URL,
// so pointing the scale elsewhere re-probes on its own. Performs an HTTP
// request on the first call, so never call it from an LVGL event callback.
bool backendHasExtraField(const char* key);

// Drops that cache, and the native tag probe with it. Called after a field was
// created, which is the one moment the answer changes without the base URL
// changing with it.
void backendInvalidateExtraFieldCache();

// --- native tags ---------------------------------------------
// Whether this Spoolman has the tag relation of its own that master grew: one
// UID per tag, several tags per spool, no extra field involved. False on every
// released version, and on FilaMan and BamBuddy always. Probed once per base
// URL and cached; an inconclusive answer is not cached and not a no.
//
// Everything below is reached only when this is true, and each call checks it
// again rather than trusting the caller to have asked.
bool backendHasNativeTags();

// The same answer out of the cache, and never over the network: 1 supported,
// 0 absent, -1 nobody has asked this server yet.
//
// For the places that must not probe - a settings row is rendered from the
// screen build and from the web page, and HTTP before lwIP is up is a boot
// loop. Once any lookup has run this session the answer is known, so a row can
// stop offering something the server cannot do without ever risking a request.
int  backendNativeTagsCached();

// Whether this server has been asked and said no. Not the negation of the
// call above: that one also answers false when the question could not be put -
// no network, a proxy in the way, a timeout - and those must not be acted on.
//
// Reads the cache and never probes, so it is safe from an LVGL callback and
// from early boot, which is the whole reason it exists: the effective tag
// field has to fall off a relation the server does not have, and it is asked
// for that from both places. False until something has probed; the lookup does
// that at the top of every scan.
bool backendNativeTagsAbsent();

// Whether a second tag can be bound to a spool on this server right now.
//
// The honest half of the question, as opposed to tagFieldHoldsSeveral(), which
// answers the structural half from memory so a settings row can be rendered
// without touching the network. This one may probe - on FilaMan it asks
// whether the server has the second column at all - so it belongs in the loop,
// never in a screen build and never in an LVGL callback.
bool backendCanHoldSecondTag();
// What backendCanHoldSecondTag() answered last, without asking anything:
// 1 or 0, -1 before it was asked for the first time.
int backendSecondTagKnown();

// This scale's id in Spoolman's reader list, stable across reboots.
const char* backendReaderId();

// Whether this backend wants to hear about a scan at all. True for Spoolman
// and FilaMan, which both let a browser follow this reader to the spool it just
// read; false for BamBuddy, which has no such route.
bool backendReportsScans();

// Reports a scan and resolves it in one request - see spoolmanTagScan() and
// filamanTagScan(). A null match means "no native tag", so the caller must
// still try the extra field chain before calling a spool unknown.
//
// Only Spoolman embeds the spool in its answer, which is why it can replace the
// whole lookup. FilaMan answers with the match alone and the caller looks the
// spool up as it always did; announcing the scan is the point there.
// alt_uid is the same tag written the other way, or null. Only FilaMan uses it;
// Spoolman keys on the hardware uid alone.
int  backendTagScan(const char* base_url, const char* uid, const char* alt_uid,
       const char* format, JsonDocument& doc, uint32_t timeout_ms = 8000,
       DeserializationError* out_err = nullptr);

// 201 links, 409 means another spool holds the UID and out_conflict_spool_id
// names it, or a filament does and out_conflict_filament_id names that. 404
// is an unknown spool.
#define BACKEND_LINK_TIMEOUT_MS 5000
int  backendLinkTag(const char* base_url, int spool_id, const char* uid,
       const char* format, int* out_conflict_spool_id = nullptr,
       uint32_t timeout_ms = BACKEND_LINK_TIMEOUT_MS,
       int* out_conflict_filament_id = nullptr);

int  backendUnlinkTag(const char* base_url, int spool_id, const char* uid,
       uint32_t timeout_ms = 5000);

// Exact lookup by a linked tag, without the broadcast /tag/scan carries.
// BACKEND_NOT_SUPPORTED unless this is Spoolman and the server has the relation.
int  backendFindSpoolByNativeTag(const char* base_url, const char* uid,
       JsonDocument& doc, uint32_t timeout_ms = 8000,
       JsonDocument* filter = nullptr, DeserializationError* out_err = nullptr);

// Every text extra field this server keeps on a spool, whatever it is called.
// Filled by the same probe that answers backendHasExtraField(), so asking
// costs no request of its own, and empty on a backend that has no such list.
//
// Only text fields: a date or a number cannot hold a tag UID, and leaving them
// out keeps both the read filter and the comparison smaller.
//
// The returned pointer is static storage and outlives any JsonDocument it is
// put into, which matters because ArduinoJson does not copy a const char* key.
uint8_t     backendSpoolTextFieldCount();
const char* backendSpoolTextFieldKey(uint8_t index);

// Writes one text extra field. Spoolman only, for the same reason as
// backendFindSpoolByTagField(): nothing else has extra fields. The value is
// the finished contents - the list merge, if any, happened before this.
int  backendPatchExtraField(const char* base_url, int spool_id, const char* key,
       const char* value, uint32_t timeout_ms = 5000);

// Which tare scopes the active backend can really store. Offering one it
// cannot write gives a button that answers BACKEND_NOT_SUPPORTED, or worse
// reports success and changes nothing - BamBuddy's Spoolman proxy accepts
// core_weight and drops it. Asked by the tare popup before it is built.
bool backendCanTareSpool();
bool backendCanTareFilamentOrVendor();

// --- creating ------------------------------------------------
// Copies a spool. Both anchors are passed because the backends disagree on
// what a copy even is: Spoolman and FilaMan point the new spool at the
// template's filament_id and never create a filament, while BamBuddy has no
// filament as an object - material, brand and colour are strings on the spool,
// so it reads template_spool_id back and replicates those. Each branch uses
// the anchor it can, the other is ignored.
int  backendCreateSpool(const char* base_url, int template_spool_id, int filament_id,
       float initial_weight, float spool_weight, float remaining_weight,
       int* out_spool_id = nullptr, uint32_t timeout_ms = 8000);

// What a spool that exists now cost, in the backend's currency. BamBuddy keeps
// a price per kilogram, which label_weight_g turns it into; the others keep it
// on the spool. No write for a price of 0.
int  backendPatchSpoolPrice(int spool_id, float price, float label_weight_g,
       uint32_t timeout_ms = 5000);

// A new spool from a tag, on every backend (services/tag_create.h).
// First the plan, which only reads: whether the inventory has the tag's
// filament, or how it would be created. BamBuddy keeps no filaments; its plan
// carries the colour's name in plan->name. Then the creation, which writes
// what the plan says is missing - vendor, colour, filament - and the spool.
struct TagSpoolValues {
  int   label_weight;   // nominal filament weight, g
  float remaining;      // what the spool starts with, g
  float price;          // what it cost, in the backend's currency; 0: not given
  // The empty spool picked under the card's Options (services/spool_choice.h),
  // 0 for none. Written to the new spool only, never to its filament or
  // maker, whatever level the card's own tare came from.
  int   chosen_tare_g = 0;
  // BamBuddy's catalog entry for that spool, 0 for none.
  int   chosen_catalog_id = 0;
};
struct TagCreateResult {
  int spool_id;
  int filament_id;   // a filament created on the way, 0 when it existed
  // The spool request went out. With the answer lost on the way back the
  // server may have created the spool all the same.
  bool spool_sent;
  // A price was given and did not reach the server; the spool exists.
  bool price_lost;
};
// The empty spools the backend keeps for its makers, as choices of source
// SCS_SERVER: Spoolman's vendors and FilaMan's manufacturers that have an
// empty spool weight, BamBuddy's spool catalog (with its catalog id), and in
// BamBuddy's Spoolman mode the vendors of the Spoolman server behind it.
// Returns the HTTP code, *n how many it wrote. Loop task only.
int backendServerSpools(SpoolChoice* out, int max, int* n);
// The simulator's fake reads this to know whether the tree has it.
#define BACKEND_SERVER_SPOOLS 1

// The values travel as one struct since v0.8.3-beta.17; the simulator's
// fake reads this to know which signature the tree has.
#define BACKEND_TAG_SPOOL_VALUES 1
void backendPlanTagFilament(const TagCreateInput& in, TagFilamentPlan* plan);
int  backendCreateFromTag(const TagCreateInput& in, const TagFilamentPlan& plan,
       const TagSpoolValues& values, TagCreateResult* out);

// Turns the colour value on a tag into a name the backend knows. Empty output
// means "no name for this colour", which is not an error.
void backendLookupColorName(const char* hex6, const char* material,
       char* out_name, size_t out_size);

// True when backendCreateFromTag() has a path on the active backend, so the
// UI can leave the button out instead of offering a dead end.
bool backendCanCreateFromTag();

// The backend's filament database, for a spool without a maker's chip
// (services/filament_db.h holds what these load): SpoolmanDB behind Spoolman
// 0.27 and later, the FilamentDB behind FilaMan, the colour catalogue of a
// BamBuddy that keeps its own inventory, and the SpoolmanDB of the Spoolman
// server a BamBuddy keeps its inventory on. The loads block their caller and
// run on filament_db's own task, never on the loop; base_url is the copy
// that task took of backendFdbBaseUrl(). Each returns the HTTP code. Only
// FilaMan needs the pairs load: its index names makers alone.
bool backendCanBrowseFilamentDb();
// The server the database, a tag's filament plan and the filament live on:
// the backend itself, or the Spoolman behind a BamBuddy that keeps its
// spools there.
const char* backendFdbBaseUrl();
int  backendFdbLoadIndex(const char* base_url);
int  backendFdbLoadPairs(const char* base_url, const char* maker);
int  backendFdbLoadEntries(const char* base_url, const char* maker, const char* material);
// Adds to a picked entry's input what the backend's database leaves to the
// scale (BamBuddy: the English colour name, Bambu Lab's article number from
// the catalog on the scale). Nothing for the other two. Loop task, no HTTP.
void backendFdbCompleteInput(TagCreateInput* in);

int  backendCreateSpoolField(const char* base_url, const char* field_name,
       uint32_t timeout_ms = 3000);

// --- writing -------------------------------------------------
// Link that survives the tag already being in use. On FilaMan the UID is
// unique, so the old owner is unlinked first and the target's previous tag is
// kept in custom_fields.previous_tag. out_note may get a short explanation.
int  backendLinkSpoolTag(const char* base_url, int spool_id, const char* uuid,
       char* out_note = nullptr, size_t note_size = 0, uint32_t timeout_ms = 8000);

int  backendPatchSpoolTag(const char* base_url, int spool_id, const char* uuid,
       uint32_t timeout_ms = 5000);

// The second tag of a spool, where the backend keeps one in a place of its
// own. FilaMan only: Spoolman appends through the ordinary write, because the
// relation and the list field both take a further tag without a second
// endpoint, and BamBuddy has no room for one. Both answer
// BACKEND_NOT_SUPPORTED here rather than quietly overwriting the first tag.
int  backendPatchSpoolTagSlot2(const char* base_url, int spool_id, const char* uuid,
       uint32_t timeout_ms = 5000);

// Weight update. The two backends want different numbers:
//   Spoolman takes the finished remaining weight
//   FilaMan takes the measured gross weight and subtracts the empty spool
//           weight itself, so passing remaining would subtract it twice
// measured_g must therefore be supplied by the caller, which is the only
// place that knows what the scale actually showed. Pass a negative value to
// let it be reconstructed as remaining + sm_spool_weight.
// tag_uuid is unused in Spoolman mode; FilaMan can identify the spool by id
// or by tag.
int  backendPatchSpoolRemaining(const char* base_url, int spool_id, float remaining,
       const char* last_used_iso = nullptr, const char* tag_uuid = nullptr,
       float measured_g = -1.0f, uint32_t timeout_ms = 5000);

int  backendPatchInitialWeight(const char* base_url, int spool_id, float initial_weight,
       uint32_t timeout_ms = 5000);
int  backendPatchArchiveSpool(const char* base_url, int spool_id, uint32_t timeout_ms = 5000);

// FilaMan's spool status. A change is an event in FilaMan's history rather
// than a field, which is why this posts instead of patching. Spoolman knows
// only archived:bool and BamBuddy only an archive route, so both answer
// BACKEND_NOT_SUPPORTED.
//
// Archiving does not come through here. It has to zero the remaining weight
// and take the spool out of the local state as well, which is what
// backendPatchArchiveSpool() and patchArchiveSpool() do together.
// Brings an archived spool back and records what is on the pad, in that order.
// Every backend zeroes the remaining weight when archiving, so the two are one
// action: bringing a spool back without its weight files a full spool as empty.
//
// `remaining` is the net weight, `gross` what the pad showed - FilaMan and
// BamBuddy subtract the tare themselves, Spoolman takes the net value here.
int  backendReactivateSpool(const char* base_url, int spool_id, float remaining,
       float gross, uint32_t timeout_ms = 8000);

int  backendSetSpoolStatus(const char* base_url, int spool_id, const char* status_key,
       uint32_t timeout_ms = 5000);
int  backendPatchSpoolWeight(const char* base_url, int spool_id, float spool_weight,
       uint32_t timeout_ms = 5000);
int  backendPatchFilamentSpoolWeight(const char* base_url, int filament_id, float spool_weight,
       uint32_t timeout_ms = 5000);
int  backendPatchVendorEmptySpoolWeight(const char* base_url, int vendor_id, float spool_weight,
       uint32_t timeout_ms = 5000);
int  backendPatchSpoolLocation(const char* base_url, int spool_id,
       const char* location_name = nullptr, uint32_t timeout_ms = 8000);
// The drying a Bambu tag recommends: filament extra field / custom field
// "drying" on Spoolman and FilaMan, "[drying:...]" in the spool's note on
// BamBuddy. filament_id for the first two, spool_id for BamBuddy.
#define DRYING_FIELD       "drying"
#define DRYING_FIELD_NAME  "Drying"
int  backendPatchFilamentDrying(int filament_id, int spool_id, const char* value,
                                uint32_t timeout_ms);
// FilaMan 2.0 keeps it in two fields of its own (filament_field_rules.h).
int  backendPatchFilamentDryingNative(int filament_id, const DryingFill& fill, uint32_t timeout_ms);
// The link the server itself names for this spool in its "url" field, "" where
// it names none or one that spoolLinkOk() refuses. Spoolman way only: FilaMan
// and BamBuddy are translated and send none. Points into spool's document.
const char* backendSpoolLink(JsonObjectConst spool);

int  backendPatchSpoolLastDried(const char* base_url, int spool_id, const char* iso_datetime,
       uint32_t timeout_ms = 5000);

// Whether backendPatchSpoolLastDried() has anywhere to write right now,
// without asking the server. False on BamBuddy with the drying target off,
// or pointed at a Spoolman the inventory is not kept in. Asked before an
// answer is offered that would write several spools from a worker task, so
// such a batch never starts only to fail spool by spool.
bool backendCanPatchLastDried();

// Whether the backend keeps a drying date of its own that a date kept
// elsewhere could be moved into: a BamBuddy that sends last_dried_at (#2863),
// a FilaMan 2.4+ that does (filaman_dried.h).
bool backendHasNativeLastDried();
// Whether the last read of this spool took its drying date from Spoolman's
// extra behind BamBuddy, which is what the migration moves. False elsewhere.
bool backendLastDriedFromSpoolman(int spool_id);

// Moves the drying date the scale kept in a BamBuddy note, or in Spoolman's
// extra.last_dried behind it, into BamBuddy's own field; on FilaMan the date
// in custom_fields.last_dried into FilaMan's own. 0 when there was nothing to
// move, otherwise the HTTP status. BACKEND_NOT_SUPPORTED on other backends.
int  backendMigrateLastDried(int spool_id, uint32_t timeout_ms);

// --- ams slots -----------------------------------------------

// Whether the active backend can show the AMS at all. BamBuddy reads it from
// the printer status, FilaMan from its display endpoint. Spoolman knows
// nothing about printers, and has the view only through an AMS source
// (ams_source.h). Asked before a button is drawn, so the way in is
// simply absent rather than present and answering with an error.
bool backendHasAmsView();

// Whether a spool can be pinned to a bay from here. BamBuddy, and Spoolman
// through an AMS source. Not FilaMan: it does have an AMS assignment, but no
// model in which the scale names the bay and the database takes it - there
// the scale opens a time window and the server decides, which is what
// amsCommitWithWindow() does.
bool backendCanAssignAmsSlot();

// Whether the bay card may offer to take a spool out of the AMS: release the
// bay, then ask for a shelf. Spoolman through an AMS source that says it can
// unassign. BamBuddy could release a bay as well, but its card has no such
// path yet and nobody has asked for one.
bool backendCanTakeOutOfAms();

// Whether the AMS calls below go to a server of their own: an AMS source
// beside Spoolman. Its answers say nothing about the backend, so they stay out
// of serverReachNote(): use amsReachNote() (services/server_reach.h).
bool backendAmsIsSeparateServer();

// The printers worth offering. Both backends answer with the active ones.
int  backendListPrinters(AmsPrinterList& out, uint32_t timeout_ms = 8000);

// The live AMS of one printer, in the shared shape. Clears out first, and
// leaves valid false on every path that did not fill it.
int  backendGetAmsState(int printer_id, AmsSlotState& out,
       uint32_t timeout_ms = 8000);

// Pins a spool to a bay. BamBuddy, or Spoolman through an AMS source - see
// backendCanAssignAmsSlot() for why FilaMan says no despite having an AMS
// assignment of its own.
int  backendAssignAmsSlot(int spool_id, int printer_id, int ams_id, int tray_id,
       uint32_t timeout_ms = 8000);

// Releases a bay. Both identifiers are passed because the two BamBuddy
// inventory modes address an assignment differently, by bay or by spool.
int  backendUnassignAmsSlot(int spool_id, int printer_id, int ams_id, int tray_id,
       uint32_t timeout_ms = 6000);

// Where this spool sits right now, or ams -1 when nowhere. Used to tell a
// fresh assignment from a move, so the user can be told which it is.
int  backendFindSpoolSlot(int spool_id, int printer_id, int* out_ams,
       int* out_tray, uint32_t timeout_ms = 8000);

// Which spool sits in this bay, 0 when none is on file. Only BamBuddy needs
// it: FilaMan's display answer already names the spool per bay, so the AMS
// state carries the id and no request is due at all.
int  backendFindBaySpool(int printer_id, int ams_id, int tray_id,
       uint32_t timeout_ms = 8000);

// Every assigned bay of a printer, from a single request. BamBuddy only:
// FilaMan's display answer already names the spool per bay.
int  backendFindPrinterSpools(int printer_id, AmsSlotSpool* out, uint8_t max,
       uint8_t* out_count, uint32_t timeout_ms = 8000);

// The same for every bay of one unit, from a single request: out_by_tray[i]
// is the spool in bay i, 0 where none is on file. BamBuddy only, for the
// same reason. Returns 200 or a negative code.
int  backendFindUnitSpools(int printer_id, int ams_id, int* out_by_tray,
       uint8_t n, uint32_t timeout_ms = 8000);

// Everything the database holds about one spool, for the detail card behind
// an AMS bay. Reads through backendGetSpoolJson(), so it needs no backend
// branch of its own - all three answer in the Spoolman shape. Not quite the
// same shape, though: Spoolman's extra values arrive JSON quoted, the other
// two mappings hand bare text over, and the reader here strips either.
//
// Fills only the text fields it finds and leaves the rest of out untouched,
// so a caller can pre-fill from the AMS state and keep whatever the printer
// knows where the database knows nothing. The weights are the database's
// word: null there means never weighed, and the card says so rather than
// passing the printer's fill level off as a weighing. Sets out.found on
// success.
//
// Deliberately not querySpoolmanById(): that one writes the sm_* globals,
// which hold the spool on the pad. Performs an HTTP request, so never call it
// from an LVGL event callback.
int  backendGetSpoolDetail(int spool_id, AmsSpoolDetail& out,
       uint32_t timeout_ms = 8000);

// --- labels laid out on the server ---------------------------
// FilaMan's label presets and the label drawn from one of them, as the
// printer's raster (services/filaman_labels.h). Spoolman and BamBuddy have
// no such thing and answer BACKEND_NOT_SUPPORTED. The base URL and the key
// are the active backend's; `req` brings the rest. HTTP: from the loop or a
// worker, never from a handler.
int  backendLabelPresets(FilamanLabelPresetList* list, uint32_t timeout_ms);
int  backendLabelRender(FilamanLabelRequest req, LabelRaster* out,
       char* reason, size_t reason_size);
// A label printed on the PC instead: FilaMan files the request and a tab of
// its own in the browser offers to print it (filamanLabelPrintRequest()).
// `id` is the spool's, or its filament's when `filament` is set. 201 when it
// was filed.
int  backendLabelPrintRequest(bool filament, int id, char* reason, size_t reason_size,
       uint32_t timeout_ms);
