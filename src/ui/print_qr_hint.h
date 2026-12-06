#pragma once

#include <lvgl.h>

// ============================================================
//  THE PRINT SHEET'S NOTE ON A LEFT-OFF QR CODE
//
//  An amber box beside the label's picture: the label goes without
//  its QR code, and the change that brings it back. Built hidden
//  with the sheet, shown by the preview when the code was left off.
// ============================================================

// The box's width; the picture beside it keeps the rest of the row.
#define PRINT_QR_HINT_W  172

// The box, hidden, as a child of `parent`.
lv_obj_t* printQrHintCreate(lv_obj_t* parent);

// Shows the box with the note (labelQrNote()), at least `min_h` tall so it
// stands as high as the picture next to it.
void printQrHintShow(lv_obj_t* hint, const char* note, lv_coord_t min_h);

void printQrHintHide(lv_obj_t* hint);
