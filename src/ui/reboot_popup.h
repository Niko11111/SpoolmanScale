#pragma once

// What the restart button runs before it restarts. A setting that needs a
// restart is written here and not by the button that chose it: written
// earlier, a cancelled change was on the next boot anyway.
typedef void (*RebootCommitFn)();

// msg_id: the line under the title, STR_REBOOT_MSG unless the restart has a
// reason of its own (STR_REBOOT_MSG_THEME).
void showRebootPopup(RebootCommitFn commit = nullptr, int msg_id = -1);
// For the navigation: a reboot question under another screen is void.
void closeRebootPopup();
