#pragma once

#include "tigertag/tigertag_tag.h"

// ============================================================
//  THE TIGERTAG ON THE READER
//
//  What the last read of a TigerTag decoded, for the code that needs more
//  than TagInfo carries: "New from tag" (alpha, aspect ids, the brand's full
//  name, the type) and the remaining-weight write (the unit). Filled by the
//  read in tag_inspect.cpp through services/tag_format_tigertag.cpp, on the
//  loop task.
// ============================================================

// The TigerTag last read from the tag with this UID ("04:A1:..."), or null
// when the last TigerTag read was another tag or there was none. An Init
// (blank) tag is never kept.
const TigerTag* tigerLastTag(const char* uid);

// A TigerTag a maker wrote lies on the reader (not one with this scale's
// "SpoolmanScale #<id>"). The scale offers no erase and no rewrite of such a
// tag on its own: either would destroy a maker's signature nobody else can
// restore, and linking it needs no write (Nikolai, 02.12.2026). Writing it by
// hand from the tag view or the web page stays possible. Loop task only.
bool tagOnReaderIsMakersTiger();

// After a weight the backend took for the spool on screen (sm_id): parks
// writing what is left onto the TigerTag on the reader, page 0x17, when
// g_tiger_write_weight allows it for this tag (services/tag_tiger_weight.cpp).
// Refused, with a log line, for a tag of another spool, a quantity not in
// grams, a gross reading (no empty-spool weight known) and a maker's tag the
// spool does not name. Only the tag on the reader: a twin tag keeps its value.
void tagTigerWeightPark(float remaining_g);

// Loop task: carries out a parked write. 0 when there was none or it worked,
// else the STR_ id of what went wrong, for an info popup the caller shows.
int tagTigerWeightTick();
