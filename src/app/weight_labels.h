#pragma once

// The weight on the home screen and in the calibration screen: the big
// number (netto, or the reading less an empty spool taken off by hand), the
// live total, the empty spool, "without bag" and the differences to the
// backend's remaining weight. `shown_g` is the weight to show, from the fast
// strand where it runs (hardware/scale_state.h, scaleShownWeightG()).
void weightLabelsRefresh(float shown_g);
