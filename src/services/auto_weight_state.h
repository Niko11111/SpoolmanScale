#pragma once

extern bool g_auto_weight;
extern bool g_auto_loc_popup;
extern bool g_auto_tare;
extern float auto_weight_last_val;
extern unsigned long auto_weight_stable_ms;
// This spool is dealt with - written, found unchanged, or held back - until
// it comes off the pad. A send from the weight popup sets it too.
extern bool auto_weight_done;

#define AUTO_WEIGHT_STABLE_MS 3000
// The strict test for a settled weight (AMS report, BamBuddy's "stable").
#define AUTO_WEIGHT_THRESH_G 0.5f
// The automatic weighing's own window: the weight has to stay within
// AUTO_WEIGHT_BAND_G of where it started. For AUTO_WEIGHT_QUIET_MS nothing
// shows, then the button counts AUTO_WEIGHT_STABLE_MS down. With 0.5 g and
// no quiet phase the countdown started the moment a spool touched the pad
// and broke off again and again while the average was still climbing; 2 g
// ignores a reading that wobbles by a gram, and still restarts for a spool
// that is really moving.
#define AUTO_WEIGHT_BAND_G    2.0f
#define AUTO_WEIGHT_QUIET_MS  1000
// Auto-tare until it is switched off in the scale menu: an empty pad that
// drifts a few grams is fixed without anyone noticing.
#define AUTO_TARE_DEFAULT     true
// Below this much change against the backend nothing is written: the value
// is the same, and a write would only cost a request.
#define AUTO_WEIGHT_MIN_CHANGE_G 1.0f
// A spool that reads this much heavier than stored is not written on its
// own. Filament only ever leaves a spool; more weight means a bag, another
// spool, or a refill, and the user is asked (Nikolai, 26.10.2026: 5 g).
#define AUTO_WEIGHT_RISE_G 5.0f
// Below this much nothing is on the pad, whatever the spool: a tag held to
// the reader alone reads a few grams of drift at most.
#define AUTO_WEIGHT_EMPTY_PAD_G 20.0f

// Above this a stored empty spool weight no longer raises the bar: the
// lightest real spools are cardboard ones of a little over 100 g.
#define AUTO_WEIGHT_SPOOL_BAR_MAX_G 100.0f
// The share of the stored empty spool weight the pad must reach.
#define AUTO_WEIGHT_SPOOL_BAR_SHARE 0.5f

// True while the pad holds too little for this spool to be on it: always
// below AUTO_WEIGHT_EMPTY_PAD_G, and with a stored empty spool weight also
// below half of it, the bar capped at AUTO_WEIGHT_SPOOL_BAR_MAX_G. Nothing is written while
// this holds. Half and capped, because the stored weight is often a default
// rather than measured (BamBuddy keeps 250 g for every spool without its own)
// and a lighter cardboard spool with little filament left must still count.
// The 20 g floor alone let a spool tilted off the pad file as 0 g: 32 g gross
// against a 207 g spool weight (29.11.2026, spool 68).
float autoWeightPadBar(float spool_weight_g);
bool autoWeightPadTooLight(float grams, float spool_weight_g);
