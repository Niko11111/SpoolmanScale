#pragma once

#include <lvgl.h>

#include "services/backend_marks.h"

// The backends' marks for the panel, 32 x 32 px with alpha, in full colour
// (not for img_recolor). nullptr for BACKEND_MARK_NONE. Written by
// tools/gen_brand_marks.py into backend_mark_images.cpp; an image no screen
// uses costs no flash, the linker drops it.
const lv_img_dsc_t *backendMarkImage(BackendMark mark);
