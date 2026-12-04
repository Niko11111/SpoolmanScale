#pragma once

#include <Arduino.h>

// ============================================================
//  THE TAG PAGE'S CREALITY CFS SIDE
//
//  Writing and erasing a MIFARE tag as Creality CFS from /tags, with
//  the questions the device asks: what the page may offer for the tag
//  on the reader, the question before a write, the two requests, and
//  the script. Its own file because page_tags.cpp is near its size
//  limit, like web_tag_link.cpp.
//
//  Which tag may be written, and which question comes first, is
//  decided in services/cfs_offer, where the device's tag card asks
//  too. Nothing here touches the reader: a write goes through
//  tag_link.cpp (bind, then write) and is carried out by
//  tagWriteTick(); an erase is parked there directly.
// ============================================================

// The CFS fields of /api/tag, without the braces: "cfs":{...} with whether
// the tag can be written (ok), erased (rec), shows as blank (blank), and
// whether only Creality tags being off stand in the way (off). Then the CFS
// question standing on the device, for the page's card of it.
String tagCfsPollJson();

// "cfs":{...} for the preview of spool_id: the question the write will ask
// for the tag on the reader (v, a CfsAsk), what a tag on the factory key
// holds (held) and the tag it was asked for (uid). ok false when the tag
// cannot take a CFS write. Compares a CFS tag with the spool, which fetches
// it from the backend.
String tagCfsPreviewJson(int spool_id);

// "MIFARE Classic, writable as Creality CFS" or the read only line, for the
// tag line at the top of the page.
const char* tagCfsKindText();

// The page's write: checked here against the tag on the reader, then parked
// with tag_link.cpp, which checks the answered question again before it binds
// and writes. False when the tag cannot take it or another job runs.
bool tagCfsWrite(int spool_id, const String& uid, uint8_t asked);

// The page's erase of a CFS tag, checked the same way.
bool tagCfsErase(const String& uid);

// A <script> block with the CFS texts and functions. Goes before the page's
// main script, which calls cfsPoll(), cfsPreview(), cfsWrite() and cfsErase().
String tagCfsScript();
