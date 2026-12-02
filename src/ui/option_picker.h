#pragma once

#include <stdint.h>

// ============================================================
//  ONE-OF-SEVERAL PICKER
//
//  The screen a value row opens when its setting has more than an
//  on and an off: one row per choice with the line that explains
//  it, the chosen one ticked and framed, an optional note at the
//  foot. A pick stores the value and goes straight back to the
//  screen the row sits on, which then shows the new value.
//
//  The rule (Nikolai, 02.12.2026): on/off is a switch row; two or
//  three short choices that belong side by side are segments; every
//  other choice is a value row that opens this picker, never a stack
//  of choice tiles among other settings. The time zone is the same
//  shape and older than this file.
// ============================================================

struct PickerEntry {
  uint8_t     value;
  const char* title;
  const char* sub;      // the line under the title, null for none
};

struct PickerSpec {
  const char*        title;
  const PickerEntry* entries;
  uint8_t            count;
  uint8_t            chosen;    // the value in force
  const char*        footer;    // a note at the foot, null for none
  // Stores a value. Called from the row's event: it may write NVS and set
  // flags, never delete a screen.
  void (*pick)(uint8_t value);
  // Asks for the screen the picker was opened from, through its flag.
  void (*back)();
};

// The most choices one picker holds.
#define PICKER_MAX_ENTRIES 8

// Builds the picker on scr_picker and shows it over the other overlays. The
// texts are copied, the spec need not outlive the call. Loop task.
void showOptionPicker(const PickerSpec& spec);

// Releases the picker, once the screen it returned to is up.
void releaseOptionPicker();
