#pragma once

#include <stdint.h>

#include "services/backend.h"
#include "services/backend_profiles.h"

// Which backend shows which mark. The web page draws a mark as inline SVG
// (web/pages/page_backend_marks.cpp), the panel as an image
// (ui/backend_mark_images.cpp); both are indexed by this one list, so a
// backend gets its mark in both places at once.
//
// A free backend has its mark when the licence of its logo allows it or its
// author agrees; a paid service only with a partner agreement (Notes, licence
// and partner rule, section 6). Append only: the generated image table follows
// this order.
enum BackendMark : uint8_t {
  BACKEND_MARK_NONE = 0,
  BACKEND_MARK_SPOOLMAN,
  BACKEND_MARK_FILAMAN,
  BACKEND_MARK_BAMBUDDY,
  BACKEND_MARK_SPOOLY,
  BACKEND_MARK_COUNT
};

// The tabs of the local backends.
inline BackendMark backendModeMark(BackendMode mode) {
  switch (mode) {
    case BACKEND_SPOOLMAN: return BACKEND_MARK_SPOOLMAN;
    case BACKEND_FILAMAN:  return BACKEND_MARK_FILAMAN;
    case BACKEND_BAMBUDDY: return BACKEND_MARK_BAMBUDDY;
  }
  return BACKEND_MARK_NONE;
}

// A profile on top of BACKEND_SPOOLMAN. BP_OTHER is whatever server the user
// enters, so it has none.
inline BackendMark backendProfileMark(uint8_t id) {
  switch (id) {
    case BP_SPOOLMAN: return BACKEND_MARK_SPOOLMAN;
    case BP_SPOOLY:   return BACKEND_MARK_SPOOLY;
  }
  return BACKEND_MARK_NONE;
}
