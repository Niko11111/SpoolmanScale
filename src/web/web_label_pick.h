#pragma once

#include <Arduino.h>
#include <WebServer.h>

#include "app/label_pick.h"

// ============================================================
//  THE LABEL PAGE'S SPOOL SEARCH
//
//  Any spool instead of the last one scanned: a field that
//  searches the inventory by id, maker, name and material, and
//  the way back. The list is searched in the browser. Its own
//  file because page_label.cpp is near its size limit.
//
//  The page names the picked spool as ?spool=ID with every
//  request; the scale fetches it once (app/label_pick.h).
// ============================================================

// The spool a request names, 0 for the last one scanned.
int webLabelPickId(WebServer& srv);

// Where the request's pick stands; asks for it when it is due. For the state
// route only, the other routes take what is in hand.
LabelPickState webLabelPickAsk(WebServer& srv, int spool_id);

// The answer while a pick is not ready: which one, and why.
String webLabelPickJson(LabelPickState state, int kind);

// The search field with its results, for the preview card.
void webLabelPickField(String& h);

// A <script> block with PK, the picked id, and its functions. Goes ahead of
// the page's own, which calls pkQ(), pkWait() and pkBind(); that one brings
// load(), timer and shown.
void webLabelPickScript(String& h);

// /api/label/spools, the inventory behind the page's own gate.
void webLabelPickRoutes(WebServer& srv);
