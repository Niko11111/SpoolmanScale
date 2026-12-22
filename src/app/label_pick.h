#pragma once

#include "services/label_render.h"

// ============================================================
//  THE SPOOL PICKED FOR A LABEL IN THE BROWSER
//
//  The label page prints the last spool scanned, or one picked
//  there by its number or name: a new spool gets its label while
//  it is still in its bag, without a tag and without anyone at
//  the scale. The page names the spool with every request, the
//  scale holds the last few it fetched. They stay apart from
//  the scan (app/label_spool.h): a spool put on the pad meanwhile
//  does not change what the page prints, and the display never
//  sees the pick.
//
//  The request runs as a web job (web/web_jobs.h). Everything
//  here but labelPickRun() belongs to the loop task.
// ============================================================

enum LabelPickState : uint8_t {
  LPK_LOADING,     // asked for, or waiting for the web job's slot
  LPK_READY,
  LPK_MISSING,     // the server knows no spool with this id
  LPK_FAILED,      // the server did not answer
  LPK_GONE,        // not picked, or no longer: newer picks, another server
};

// Where the pick stands. `fresh` is a new pick and asks the server, also for a
// spool in hand, which may have been edited since. Without it nothing new is
// asked for: after a change of server the same id is another spool, and the
// page has to say so instead of printing it.
LabelPickState labelPickAsk(int spool_id, bool fresh);

// The spool, only when it is this one that is in hand. Starts nothing.
bool labelPickInHand(int spool_id, SpoolLabelData* out);

// Drops them: they belong to the server the scale just stopped talking to.
void labelPickForget();

// The job's body, on the web job's task. Returns the HTTP code.
int labelPickRun();
