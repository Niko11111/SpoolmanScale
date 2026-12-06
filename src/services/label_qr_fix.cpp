#include "services/label_qr_fix.h"

#include <stdio.h>

#include "hardware/sd_logger.h"
#include "lang.h"

LabelQrFix labelQrFix(const LabelPrinterConfig& printer, const LabelLayout& layout,
                      const SpoolLabelData& spool, LabelKind kind) {
  LabelQrFix candidates[QR_FIX_MAX_CANDIDATES];
  bool fits[QR_FIX_MAX_CANDIDATES] = {};
  const int n = qrFixCandidates(layout.preset, labelLayoutOption(layout, LO_PORTRAIT), candidates);
  // Measured in order and stopped at the first fit: each try lays the label
  // out again, encodes included.
  for (int i = 0; i < n; i++) {
    const LabelLayout tried = labelLayoutSanitized(qrFixApply(layout, candidates[i]));
    fits[i] = labelCodeDrawn(printer, tried, spool, kind);
    if (fits[i]) break;
  }
  const LabelQrFix fix = qrFixPick(candidates, fits, n);
  // The browser's label page asks again every few seconds: only a new
  // answer goes into the log.
  static int s_logged_fix = -1;
  static uint32_t s_logged_stock = 0;
  const uint32_t stock = ((uint32_t)printer.media_width_mm << 16) | printer.media_length_mm;
  if ((int)fix == s_logged_fix && stock == s_logged_stock) return fix;
  s_logged_fix = (int)fix;
  s_logged_stock = stock;
  logSDf("Label: QR code left off on %ux%u mm, named change %d", (unsigned)printer.media_width_mm,
         (unsigned)printer.media_length_mm, (int)fix);
  return fix;
}

LabelQrFix labelQrFixMeasured(const LabelPrinterConfig& printer, const LabelLayout& layout,
                              const SpoolLabelData& spool, LabelKind kind) {
  if (labelCodeDrawn(printer, layout, spool, kind)) return QR_FIX_NONE;
  return labelQrFix(printer, layout, spool, kind);
}

// The change as a sentence; the arrangements by the names the rows give them.
static void fixSentence(LabelQrFix fix, char* out, size_t n) {
  switch (fix) {
    case QR_FIX_COMPACT: snprintf(out, n, T(STR_QR_FIX_PRESET), T(STR_W_L_P_COMPACT)); return;
    case QR_FIX_BIG_QR:  snprintf(out, n, T(STR_QR_FIX_PRESET), T(STR_W_L_P_BIG_QR)); return;
    case QR_FIX_UPRIGHT: copyT(out, n, STR_QR_FIX_UPRIGHT); return;
    case QR_FIX_FLAT:    copyT(out, n, STR_QR_FIX_FLAT); return;
    default:             copyT(out, n, STR_QR_FIX_LARGER); return;
  }
}

void labelQrNote(const LabelPrinterConfig& printer, LabelQrFix fix, const char* sep,
                 char* out, size_t n) {
  if (!out || !n) return;
  out[0] = '\0';
  if (fix == QR_FIX_NONE) return;
  char stock[24], stock_line[64], change[96];
  snprintf(stock, sizeof(stock), T(STR_PRN_MEDIA_FMT), (unsigned)printer.media_width_mm,
           (unsigned)printer.media_length_mm);
  snprintf(stock_line, sizeof(stock_line), T(STR_QR_OFF_STOCK), stock);
  fixSentence(fix, change, sizeof(change));
  snprintf(out, n, "%s%s%s", stock_line, sep ? sep : " ", change);
}
