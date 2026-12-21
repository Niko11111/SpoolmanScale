#pragma once

#include <lvgl.h>

// A finger that lands on a list still coasting from a swipe means "stop",
// not "this row". LVGL reports it as a click on whatever row is under the
// finger, so a settings list flicked and caught again switched the setting
// it happened to stop on.
//
// uiTapGuard() lets a button ignore a press that comes less than
// TAP_GUARD_COAST_MS after its list last moved. Attach it before the
// button's own callbacks: it ends the click before they run. Idea and the
// 120 ms from rockybeachradio's Slim UI (pull request #132).
void uiTapGuard(lv_obj_t* btn);
