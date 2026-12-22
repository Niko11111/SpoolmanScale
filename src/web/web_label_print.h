#pragma once

#include <Arduino.h>
#include <WebServer.h>

// ============================================================
//  WHAT BECAME OF A LABEL PRINTED FROM THE BROWSER
//
//  Whoever prints from another room sees neither the printer nor
//  the scale's print card. The page says the same as that card:
//  printing, then printed, sent without the printer's word, or
//  not printed and why, each with the spool's number.
//
//  The print blocks the loop, and with it this server. The page
//  asks until the outcome's number is past the one the print
//  request was answered with.
// ============================================================

// The panel under the print button, hidden until something is printed.
void webLabelPrintPanel(String& h);

// A <script> block, ahead of the page's own: LP, set while a print runs, and
// lpStart(), lpClear(). Uses q() and S of the page's.
void webLabelPrintScript(String& h);

// The print request's answer: {"ok":true,"seq":N}, N the last print's number.
void webLabelPrintAccepted(WebServer& srv);

// /api/label/printed, the last print's outcome.
void webLabelPrintRoutes(WebServer& srv);
