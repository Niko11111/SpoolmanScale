// The backends' marks on the backend page: which backend shows which mark is
// services/backend_marks.h, the marks themselves are page_backend_mark_svgs.cpp.
// Only the mark, no lettering, never an image; the <svg> element around it is
// written here once instead of being stored with every mark.
#include "web/pages/page_backend_marks.h"

#include "services/backend_marks.h"
#include "web/pages/page_backend_mark_svgs.h"

static void addMark(String &h, BackendMark mark) {
  if (mark == BACKEND_MARK_NONE || mark >= BACKEND_MARK_COUNT) return;
  const BackendMarkSvg &m = BACKEND_MARK_SVG[mark];
  h += F("<svg class='pmark' viewBox='");
  h += m.view_box;
  h += F("' aria-hidden='true' focusable='false'>");
  h += m.body;
  h += F("</svg>");
}

void addModeMark(String &h, BackendMode mode) { addMark(h, backendModeMark(mode)); }

void addProfileMark(String &h, uint8_t id) { addMark(h, backendProfileMark(id)); }
