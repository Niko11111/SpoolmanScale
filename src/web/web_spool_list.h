#pragma once

#include <WebServer.h>

// Answers a request for the spool list, [{"id":7,"label":"..."}]: the tags
// page and the label page search it, each behind its own gate. Starts the job
// or collects it; 202 says "not yet, ask again".
void webSpoolListSend(WebServer& srv);
