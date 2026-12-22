/*******************************************************************************
 * SpoolmanScale - the symbols the UI fonts do not carry, at 14 px
 *
 * One glyph so far: the broken chain, U+F127, for releasing or unlinking a
 * tag, beside button captions at 14 px. A font of its own, so the UI fonts and
 * their line heights stay as they are. Generated, do not edit by hand:
 *
 *   npx lv_font_conv@1.5.3 --no-compress --no-prefilter --bpp 4 --size 14
 *     --font FontAwesome5-Solid+Brands+Regular.woff -r 0xF127
 *     --format lvgl --lv-include lvgl.h -o src/fonts/lv_font_icons_14.c
 *
 * Font Awesome 5 Free, SIL Open Font License 1.1, shipped with LVGL 8.3.11 in
 * scripts/built_in_font.
 ******************************************************************************/

#ifdef LV_LVGL_H_INCLUDE_SIMPLE
#include "lvgl.h"
#else
#include "lvgl.h"
#endif

#ifndef LV_FONT_ICONS_14
#define LV_FONT_ICONS_14 1
#endif

#if LV_FONT_ICONS_14

/*-----------------
 *    BITMAPS
 *----------------*/

/*Store the image of the glyphs*/
static LV_ATTRIBUTE_LARGE_CONST const uint8_t glyph_bitmap[] = {
    /* U+F127 "" */
    0x2, 0x0, 0x0, 0x0, 0x3, 0x20, 0x0, 0xbf,
    0x50, 0x0, 0x7, 0xff, 0xfe, 0x40, 0xbf, 0xf5,
    0x0, 0x9f, 0xff, 0xff, 0xf3, 0xc, 0xff, 0x44,
    0xff, 0x80, 0x1c, 0xfb, 0x0, 0xcf, 0xf4, 0x77,
    0x0, 0x4, 0xff, 0x0, 0xc, 0xff, 0x40, 0x0,
    0x5, 0xfe, 0x0, 0x62, 0xcf, 0xf4, 0x0, 0x1d,
    0xfa, 0x8, 0xfc, 0x1c, 0xff, 0x40, 0xdf, 0xe2,
    0x5f, 0xf9, 0x1, 0xcf, 0xf4, 0x7e, 0x30, 0xcf,
    0xa0, 0x0, 0x1c, 0xff, 0x40, 0x0, 0xff, 0x30,
    0x0, 0x2, 0xdf, 0xf4, 0x0, 0xef, 0x60, 0x1,
    0xcc, 0x2d, 0xff, 0x40, 0x9f, 0xf7, 0x6d, 0xff,
    0x31, 0xdf, 0xf4, 0xd, 0xff, 0xff, 0xf4, 0x0,
    0x1d, 0xfe, 0x0, 0x7c, 0xd9, 0x20, 0x0, 0x1,
    0xb5
};


/*---------------------
 *  GLYPH DESCRIPTION
 *--------------------*/

static const lv_font_fmt_txt_glyph_dsc_t glyph_dsc[] = {
    {.bitmap_index = 0, .adv_w = 0, .box_w = 0, .box_h = 0, .ofs_x = 0, .ofs_y = 0} /* id = 0 reserved */,
    {.bitmap_index = 0, .adv_w = 224, .box_w = 14, .box_h = 15, .ofs_x = 0, .ofs_y = -2}
};

/*---------------------
 *  CHARACTER MAPPING
 *--------------------*/



/*Collect the unicode lists and glyph_id offsets*/
static const lv_font_fmt_txt_cmap_t cmaps[] =
{
    {
        .range_start = 61735, .range_length = 1, .glyph_id_start = 1,
        .unicode_list = NULL, .glyph_id_ofs_list = NULL, .list_length = 0, .type = LV_FONT_FMT_TXT_CMAP_FORMAT0_TINY
    }
};



/*--------------------
 *  ALL CUSTOM DATA
 *--------------------*/

#if LVGL_VERSION_MAJOR == 8
/*Store all the custom data of the font*/
static  lv_font_fmt_txt_glyph_cache_t cache;
#endif

#if LVGL_VERSION_MAJOR >= 8
static const lv_font_fmt_txt_dsc_t font_dsc = {
#else
static lv_font_fmt_txt_dsc_t font_dsc = {
#endif
    .glyph_bitmap = glyph_bitmap,
    .glyph_dsc = glyph_dsc,
    .cmaps = cmaps,
    .kern_dsc = NULL,
    .kern_scale = 0,
    .cmap_num = 1,
    .bpp = 4,
    .kern_classes = 0,
    .bitmap_format = 0,
#if LVGL_VERSION_MAJOR == 8
    .cache = &cache
#endif
};



/*-----------------
 *  PUBLIC FONT
 *----------------*/

/*Initialize a public general font descriptor*/
#if LVGL_VERSION_MAJOR >= 8
const lv_font_t lv_font_icons_14 = {
#else
lv_font_t lv_font_icons_14 = {
#endif
    .get_glyph_dsc = lv_font_get_glyph_dsc_fmt_txt,    /*Function pointer to get glyph's data*/
    .get_glyph_bitmap = lv_font_get_bitmap_fmt_txt,    /*Function pointer to get glyph's bitmap*/
    .line_height = 15,          /*The maximum line height required by the font*/
    .base_line = 2,             /*Baseline measured from the bottom of the line*/
#if !(LVGL_VERSION_MAJOR == 6 && LVGL_VERSION_MINOR == 0)
    .subpx = LV_FONT_SUBPX_NONE,
#endif
#if LV_VERSION_CHECK(7, 4, 0) || LVGL_VERSION_MAJOR >= 8
    .underline_position = -5,
    .underline_thickness = 1,
#endif
    .dsc = &font_dsc,          /*The custom font data. Will be accessed by `get_glyph_bitmap/dsc` */
#if LV_VERSION_CHECK(8, 2, 0) || LVGL_VERSION_MAJOR >= 9
    .fallback = NULL,
#endif
    .user_data = NULL,
};



#endif /*#if LV_FONT_ICONS_14*/

