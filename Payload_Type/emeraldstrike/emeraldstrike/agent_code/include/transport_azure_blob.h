#ifndef EMERALDSTRIKE_TRANSPORT_AZURE_BLOB_H
#define EMERALDSTRIKE_TRANSPORT_AZURE_BLOB_H

#include "common.h"

// P4-F: Azure Blob Storage transport (ats/sta blob relay, plain REST + SAS).
// The v2 send path calls this through main.cc's
// `#define http_post_response blob_post_response` alias, so the signature
// matches the HTTP transport contract exactly.
BOOL blob_post_response(PINSTANCE inst, BYTE* data, DWORD data_len,
                        BYTE** response, DWORD* resp_len);

#endif // EMERALDSTRIKE_TRANSPORT_AZURE_BLOB_H
