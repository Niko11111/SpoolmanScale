#include "display.h"

#include "app_config.h"
#include "pins.h"

#include <LovyanGFX.hpp>
#include <math.h>
#include <driver/gpio.h>
#include <driver/rtc_io.h>
#include <esp_heap_caps.h>
#include <esp_sleep.h>
#include <lvgl.h>

#include "ui/touch_feedback.h"

// Set to 1 to enable touch coordinate debug output on Serial.
#define TOUCH_DEBUG 0

// No TwoWire object for the touch bus. LovyanGFX owns it: the Touch_FT5x06
// config below carries the port, both pins and the frequency, and bus_shared is
// false. A second TwoWire(0) used to be created and begun here and then never
// read or written, which initialised I2C port 0 twice over the same pins.
static constexpr uint8_t BL_PWM_CHANNEL = 7;

// Write clock of the 8 bit panel bus. Left unset, LovyanGFX runs it at 16 MHz,
// which is 19 ms on the bus for one full 480x320 frame before a pixel has been
// rendered. The ST7796S datasheet asks for a write cycle of 66 ns (15 MHz) and
// 15 ns for each half of the pulse, so the default already sat on the limit
// and this is past it. 20 MHz is what nearly every published configuration of
// this board runs. A wrong pixel, a colour fringe or a shifted line, above all
// on a device that has warmed up, means going back down.
static constexpr uint32_t LCD_BUS_WRITE_HZ = 20000000;

// LovyanGFX rotations of this portrait panel (320x480 in memory) that give
// the 480x320 landscape LVGL draws: 1 the way the scale has always run, 3
// the same turned by 180 degrees.
static constexpr uint8_t PANEL_ROTATION_NORMAL  = 1;
static constexpr uint8_t PANEL_ROTATION_FLIPPED = 3;

// Kept apart from the panel so loadPrefs() can set it before the panel
// exists; displayHardwareBegin() reads it.
static bool panel_flipped = false;
static bool panel_ready   = false;

static uint8_t panelRotation() {
  return panel_flipped ? PANEL_ROTATION_FLIPPED : PANEL_ROTATION_NORMAL;
}

static void (*touch_activity_callback)() = nullptr;

class LGFX : public lgfx::LGFX_Device {
  lgfx::Panel_ST7796  _panel;
  lgfx::Bus_Parallel8 _bus;
  lgfx::Light_PWM     _light;
  lgfx::Touch_FT5x06  _touch;
public:
  LGFX(void) {
    { auto cfg = _bus.config();
      cfg.pin_wr=47; cfg.pin_rd=-1; cfg.pin_rs=0;
      cfg.pin_d0=9;  cfg.pin_d1=46; cfg.pin_d2=3;
      cfg.pin_d3=8;  cfg.pin_d4=18; cfg.pin_d5=17;
      cfg.pin_d6=16; cfg.pin_d7=15;
      cfg.freq_write=LCD_BUS_WRITE_HZ;
      _bus.config(cfg); _panel.setBus(&_bus); }
    { auto cfg = _panel.config();
      cfg.pin_cs=-1; cfg.pin_rst=hw_pins::LCD_RESET; cfg.pin_busy=-1;
      cfg.memory_width=320; cfg.memory_height=480;
      cfg.panel_width=320;  cfg.panel_height=480;
      cfg.invert=true; cfg.rgb_order=false;
      _panel.config(cfg); }
    { auto cfg = _light.config();
      // invert stays false: GPIO45 drives the WT32-SC01 Plus backlight
      // active-high, so duty 255 is full output. Flipping this to true does
      // not brighten a dim panel, it blacks it out -- and it would also turn
      // the backlight fully ON in deep sleep, where displayPrepareDeepSleep()
      // asks for brightness 0.
      cfg.pin_bl=hw_pins::LCD_BACKLIGHT; cfg.invert=false;
      cfg.freq=44100; cfg.pwm_channel=BL_PWM_CHANNEL;
      _light.config(cfg); _panel.setLight(&_light); }
    { auto cfg = _touch.config();
      cfg.x_min=0; cfg.x_max=319; cfg.y_min=0; cfg.y_max=479;
      cfg.pin_int=hw_pins::TOUCH_INT; cfg.bus_shared=false; cfg.offset_rotation=0;
      cfg.i2c_port=0; cfg.i2c_addr=0x38;
      cfg.pin_sda=hw_pins::TOUCH_SDA; cfg.pin_scl=hw_pins::TOUCH_SCL; cfg.freq=400000;
      _touch.config(cfg); _panel.setTouch(&_touch); }
    setPanel(&_panel);
  }
};

static LGFX tft;
static lv_disp_draw_buf_t draw_buf;
// Lines LVGL renders and flushes in one go. It walks the object tree once per
// strip, so the stock 10 lines made a full frame 32 walks: measured while
// scrolling, a frame took 78 ms and over 60 of them were rendering, not the
// bus. 20 lines cut the time per drawn line by 30 %.
//
// The buffer lives in PSRAM, which measured within 4 % of internal RAM at this
// size and leaves the internal heap to WiFi and TLS. It is not larger because
// of the data cache: 32 kB, shared with the fonts read from flash. 19 kB fit,
// and an 80 line buffer (77 kB) rendered a quarter slower per line than this.
static constexpr uint32_t DRAW_BUF_LINES          = 20;
// Only for a device whose PSRAM does not answer, taken from the internal heap
// at boot, when there is plenty of it.
static constexpr uint32_t DRAW_BUF_FALLBACK_LINES = 10;
static char draw_buf_info[16] = "";

const char* displayDrawBufInfo() { return draw_buf_info; }

// RGB565 gamma lookup. Two small tables (5-bit R/B, 6-bit G) keep the
// per-pixel cost to two array reads and some shifting.
static uint8_t  ui_lut5[32];
static uint8_t  ui_lut6[64];
static uint16_t ui_gain = 100;      // 100 == identity, transform skipped

uint16_t displayGetUiGain() { return ui_gain; }

void displaySetUiGain(uint16_t gamma_x100) {
  if (gamma_x100 < 100) gamma_x100 = 100;
  if (gamma_x100 > 300) gamma_x100 = 300;
  ui_gain = gamma_x100;
  if (ui_gain > 100) {
    const float inv = 100.0f / (float)ui_gain;   // exponent 1/gamma
    for (int i = 0; i < 32; i++)
      ui_lut5[i] = (uint8_t)lroundf(powf((float)i / 31.0f, inv) * 31.0f);
    for (int i = 0; i < 64; i++)
      ui_lut6[i] = (uint8_t)lroundf(powf((float)i / 63.0f, inv) * 63.0f);
  }
  // Only invalidated areas get re-flushed, so force a full repaint. Guarded
  // because this is also called from loadPrefs(), before lv_init() has run.
  if (lv_disp_get_default()) lv_obj_invalidate(lv_scr_act());
}

// Flush timing since the last displayFlushStatsTake(). Written by lvgl_flush()
// and read by the performance line in the log, both on the loop task.
static DisplayFlushStats flush_stats = {0, 0, 0};

DisplayFlushStats displayFlushStatsTake() {
  const DisplayFlushStats taken = flush_stats;
  flush_stats = {0, 0, 0};
  return taken;
}

// While displayCaptureFrame() runs, every strip also goes to this sink, row
// by row. The panel cannot be read back (no RD line), so the flush is the
// only place a finished frame passes through.
struct CaptureState {
  DisplayRowSink sink;
  void*          ctx;
  int            next_row;   // rows must arrive whole and in order
  bool           ok;
};
static CaptureState* capture = nullptr;

static void captureStrip(const lv_area_t *area, const lv_color_t *color_p, uint32_t w) {
  if (!capture->ok) return;
  if (area->x1 != 0 || (int)w != DISPLAY_W_PX || area->y1 != capture->next_row) {
    capture->ok = false;
    return;
  }
  for (int32_t y = area->y1; y <= area->y2 && capture->ok; y++) {
    const uint16_t* row = (const uint16_t*)&color_p[(y - area->y1) * w];
    capture->ok = capture->sink(row, (int)y, capture->ctx);
  }
  capture->next_row = area->y2 + 1;
}

static void lvgl_flush(lv_disp_drv_t *drv, const lv_area_t *area, lv_color_t *color_p) {
  // The gamma pass counts: it is part of what a flush costs.
  const uint32_t flush_start_us = micros();
  uint32_t w = area->x2 - area->x1 + 1;
  uint32_t h = area->y2 - area->y1 + 1;
  // Before the gamma pass: the picture as the UI drew it, the same colours the
  // simulator shows, not the lift this one panel gets.
  if (capture) captureStrip(area, color_p, w);
  if (ui_gain > 100) {
    const uint32_t n = w * h;
    for (uint32_t i = 0; i < n; i++) {
      uint16_t c = color_p[i].full;
      color_p[i].full = (uint16_t)((ui_lut5[(c >> 11) & 0x1F] << 11) |
                                   (ui_lut6[(c >>  5) & 0x3F] <<  5) |
                                   (ui_lut5[ c        & 0x1F]));
    }
  }
  tft.startWrite();
  tft.setAddrWindow(area->x1, area->y1, w, h);
  tft.writePixels((lgfx::rgb565_t*)color_p, w * h);
  tft.endWrite();
  const uint32_t flush_us = micros() - flush_start_us;
  if (flush_us > flush_stats.max_us) flush_stats.max_us = flush_us;
  flush_stats.sum_us += flush_us;
  flush_stats.count++;
  lv_disp_flush_ready(drv);
}

bool displayCaptureFrame(DisplayRowSink sink, void* ctx) {
  if (!sink || !lv_disp_get_default()) return false;
  CaptureState state = {sink, ctx, 0, true};
  capture = &state;
  // The whole area, so every layer in it is drawn again, lv_layer_top() too,
  // and LVGL merges whatever else was pending into the one full-width area.
  lv_obj_invalidate(lv_scr_act());
  lv_refr_now(NULL);
  capture = nullptr;
  return state.ok && state.next_row == DISPLAY_H_PX;
}

static bool (*touch_gesture_hook)(uint8_t points) = nullptr;
static bool touch_held_by_gesture = false;

void displaySetTouchGestureHook(bool (*hook)(uint8_t points)) {
  touch_gesture_hook = hook;
}

// What the first finger had pressed loses its look, and its release becomes
// PRESS_LOST instead of a click: the way touch_feedback.cpp cancels a press
// that slid off its button. Runs inside the read, where LVGL has set the
// active input device.
static void dropPressForGesture() {
  lv_indev_t* indev = lv_indev_get_act();
  if (!indev) return;
  lv_obj_t* pressed = indev->proc.types.pointer.act_obj;
  if (pressed) lv_obj_clear_state(pressed, LV_STATE_PRESSED);
  lv_indev_wait_release(indev);
}

// The chip reports up to two points; LVGL only ever gets the first. Costs no
// extra I2C traffic: the driver reads every point on each poll and used to
// hand back one.
static constexpr uint8_t TOUCH_POINTS_READ = 2;

static void lvgl_touch(lv_indev_drv_t *drv, lv_indev_data_t *data) {
  lgfx::touch_point_t tp[TOUCH_POINTS_READ];
  const uint8_t points = tft.getTouch(tp, TOUCH_POINTS_READ);
  const bool gesture = touch_gesture_hook && touch_gesture_hook(points);
  if (gesture && !touch_held_by_gesture) dropPressForGesture();
  touch_held_by_gesture = gesture;
  if (gesture) {
    data->state = LV_INDEV_STATE_REL;
    if (touch_activity_callback) touch_activity_callback();
    return;
  }
  if (points > 0) {
    const uint16_t x = tp[0].x, y = tp[0].y;
    data->state = LV_INDEV_STATE_PR;
    data->point.x = x;
    data->point.y = y;
    if (touch_activity_callback) touch_activity_callback();
    #if TOUCH_DEBUG
    static unsigned long last_log = 0;
    if (millis() - last_log > 200) {
      Serial.printf("TOUCH x=%d y=%d\n", x, y);
      last_log = millis();
    }
    #endif
  } else {
    data->state = LV_INDEV_STATE_REL;
  }
}

bool displayHardwareBegin(void (*touch_activity_cb)()) {
  touch_activity_callback = touch_activity_cb;

  // Undo what displayPrepareDeepSleep() set up: a held reset pin cannot be
  // pulsed by the panel init, and the wake pin stays an RTC input after an
  // ext0 wake until it is handed back. Both are no-ops on a cold boot.
  gpio_hold_dis((gpio_num_t)hw_pins::LCD_RESET);
  gpio_deep_sleep_hold_dis();
  rtc_gpio_deinit((gpio_num_t)hw_pins::TOUCH_INT);

  tft.init();  // brings up the touch I2C bus as configured in LGFX::_touch
  tft.setRotation(panelRotation());
  panel_ready = true;
  // Full output until displayPowerInit() applies the user's saved level. This
  // used to be a hardcoded 204, which meant every device ran the panel at 80%
  // while the settings slider sat at its 255 default and reported full
  // brightness -- the panel looked dim "at maximum" and dragging the slider to
  // a value it already held fired no LV_EVENT_VALUE_CHANGED to correct it.
  tft.setBrightness(BRIGHT_NORMAL_DEFAULT);
  tft.fillScreen(TFT_BLACK);

  lv_init();
  uint32_t buf_lines = DRAW_BUF_LINES;
  const char* buf_where = "psram";
  lv_color_t* buf = (lv_color_t*)heap_caps_malloc(
      480 * buf_lines * sizeof(lv_color_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!buf) {
    Serial.println("Display: no PSRAM for the draw buffer, using internal RAM");
    buf_lines = DRAW_BUF_FALLBACK_LINES;
    buf_where = "int";
    buf = (lv_color_t*)heap_caps_malloc(
        480 * buf_lines * sizeof(lv_color_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  }
  if (!buf) {
    Serial.println("Display: no memory for the draw buffer");
    return false;
  }
  const uint32_t buf_px = 480 * buf_lines;
  snprintf(draw_buf_info, sizeof(draw_buf_info), "%s/%u", buf_where, (unsigned)buf_lines);
  lv_disp_draw_buf_init(&draw_buf, buf, NULL, buf_px);
  static lv_disp_drv_t disp_drv;
  lv_disp_drv_init(&disp_drv);
  disp_drv.hor_res = DISPLAY_W_PX;
  disp_drv.ver_res = DISPLAY_H_PX;
  disp_drv.flush_cb = lvgl_flush;
  disp_drv.draw_buf = &draw_buf;
  lv_disp_drv_register(&disp_drv);

  static lv_indev_drv_t indev_drv;
  lv_indev_drv_init(&indev_drv);
  indev_drv.type = LV_INDEV_TYPE_POINTER;
  indev_drv.read_cb = lvgl_touch;
  indev_drv.feedback_cb = touchFeedback;
  lv_indev_drv_register(&indev_drv);

  return true;
}

void displaySetBrightness(uint8_t brightness) {
  tft.setBrightness(brightness);
}

void displaySetFlipped(bool flipped) {
  panel_flipped = flipped;
  // Before the panel is up only the wish is kept: loadPrefs() runs first.
  if (!panel_ready) return;
  // The flush writes synchronously and is done by the time anything outside
  // lv_timer_handler() runs, so no strip is half way to the panel here.
  tft.setRotation(panelRotation());
  // Only invalidated areas get flushed, and every pixel now sits elsewhere.
  if (lv_disp_get_default()) lv_obj_invalidate(lv_scr_act());
}

bool displayIsFlipped() { return panel_flipped; }

// Duty 0 still leaves LEDC driving the pin, and the backlight is an
// unregulated low-side switch. Hold the pin low instead.
void displayBacklightOff() {
  displaySetBrightness(0);
#if ESP_ARDUINO_VERSION_MAJOR >= 3
  ledcDetach(hw_pins::LCD_BACKLIGHT);
#else
  ledcDetachPin(hw_pins::LCD_BACKLIGHT);
#endif
  pinMode(hw_pins::LCD_BACKLIGHT, OUTPUT);
  digitalWrite(hw_pins::LCD_BACKLIGHT, LOW);
}

void displayBacklightOn(uint8_t brightness) {
#if ESP_ARDUINO_VERSION_MAJOR >= 3
  // Core 3 hands a pin to LEDC through its peripheral manager, and
  // LovyanGFX drives it by pin number. Its own init attaches it again.
  if (tft.light()) tft.light()->init(brightness);
#else
  ledcAttachPin(hw_pins::LCD_BACKLIGHT, BL_PWM_CHANNEL);
  displaySetBrightness(brightness);
#endif
}

// The touch chip shares the panel's reset line. In deep sleep nothing drives
// that pin, and on some boards it drifts low: the touch chip sits in reset,
// INT never falls and only pulling the power brings the scale back (found by
// sticky). The reset pin is an RTC pad on the S3, so gpio_hold_en() takes the
// RTC hold, which lasts through deep sleep on its own. The deep sleep hold on
// top also freezes every digital-only pad (SD, UART, backlight); harmless, the
// backlight is already low at duty 0.
// The ST7796 takes 5 ms after SLPIN before the next command (datasheet
// 9.2.12); the pins it listens on are frozen right after.
static constexpr uint32_t PANEL_SLEEP_IN_MS = 5;

void displayPanelSleep() {
  tft.waitDisplay();
  tft.sleep();   // brightness 0 and SLPIN; the touch chip is not addressed
  delay(PANEL_SLEEP_IN_MS);
}

void displayPrepareDeepSleep() {
  displaySetBrightness(0);
  gpio_set_level((gpio_num_t)hw_pins::LCD_RESET, 1);
  gpio_hold_en((gpio_num_t)hw_pins::LCD_RESET);
  gpio_deep_sleep_hold_en();
  esp_sleep_enable_ext0_wakeup((gpio_num_t)hw_pins::TOUCH_INT, 0);
}
