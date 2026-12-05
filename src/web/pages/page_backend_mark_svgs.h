#pragma once

#include "services/backend_marks.h"

// One backend's mark for the web page: the viewBox and what goes inside the
// <svg> element, which page_backend_marks.cpp writes around it.
struct BackendMarkSvg {
  const char *view_box;
  const char *body;
};

// Indexed by BackendMark; BACKEND_MARK_NONE holds nullptr. Written by
// tools/gen_brand_marks.py into page_backend_mark_svgs.cpp.
extern const BackendMarkSvg BACKEND_MARK_SVG[BACKEND_MARK_COUNT];
