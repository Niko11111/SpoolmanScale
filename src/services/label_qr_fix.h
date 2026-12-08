#pragma once

#include <stddef.h>

#include "services/label_layout.h"
#include "services/label_printer.h"
#include "services/label_render.h"
#include "services/qr_fit_rules.h"

// ============================================================
//  NAMING WHAT BRINGS A LEFT-OFF QR CODE BACK
//
//  A label whose code fit nowhere beside its text prints without
//  it (LabelRaster::qr_left_off). This measures the changes
//  qr_fit_rules.h lists on the printer's loaded stock and says the
//  first that fits in a sentence for the print sheet, the print
//  card and the browser. Loop task only, like the renderer: it
//  lays the label out several times, nothing drawn.
// ============================================================

// Room for the note: the stock's sentence and the change's, in any language.
#define LABEL_QR_NOTE_LEN 160

// The change that brings the code back. Only for a label whose code was
// left off; it does not check that again.
LabelQrFix labelQrFix(const LabelPrinterConfig& printer, const LabelLayout& layout,
                      const SpoolLabelData& spool, LabelKind kind);

// The same from scratch, for a caller with no raster: QR_FIX_NONE where the
// label keeps its code.
LabelQrFix labelQrFixMeasured(const LabelPrinterConfig& printer, const LabelLayout& layout,
                              const SpoolLabelData& spool, LabelKind kind);

// "Does not fit 40 x 30 mm." and the change, `sep` between the two
// sentences. Empty for QR_FIX_NONE.
void labelQrNote(const LabelPrinterConfig& printer, LabelQrFix fix, const char* sep,
                 char* out, size_t n);
