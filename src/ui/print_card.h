#pragma once

#include "services/label_printer.h"

// ============================================================
//  THE PRINT CARD
//
//  One card for a print from start to answer. While the session runs it
//  says where it stands - preparing, looking for the printer, connecting,
//  sending, printing - and then turns into the answer in the same place:
//  confirmed by the printer, sent without a confirmation, or not printed
//  and why. A confirmed print closes on its own after a few seconds; a
//  problem waits for OK.
//
//  The session blocks the loop, so while it runs the card is drawn by
//  printCardTick(), which the session calls as its progress callback.
// ============================================================

// Opens the card in its busy state, "preparing the label".
void printCardShow();

// The session's progress callback: follows bleSessionPhase() and redraws,
// at most every few tens of milliseconds.
void printCardTick();

// The answer. text_id is labelPrintResultString(result) for a failure.
// detail: a line of the server's own under it, where it gave one.
// offer_own_layout: a second button that prints the same spool with the
// scale's own layout (sets print_own_layout_pending).
// no_qr: on a printed label whose QR code was left off, what brings it back
// (labelQrNote()); the card turns amber and waits for OK.
void printCardResult(LabelPrintResult result, const char* detail = nullptr,
                     bool offer_own_layout = false, const char* no_qr = nullptr);

bool printCardOpen();

// From appLoop(): closes the card when OK or the countdown asked for it,
// never from the card's own callback.
void printCardLoop();
