#ifndef MESSAGE_HANDLER_H
#define MESSAGE_HANDLER_H

#include <stdio.h>
#include <stdint.h>

#include "filetransfer.h"
#include "PeerSession.h"

#define JOIN_TIMEOUT (1000)


#include "../utils/Logger.h"

extern APP_CONFIG EngineConfig;



int handleMessage(
    _In_ PVOID data, 
    _In_ ULONG dataSize,
    _In_opt_ PVOID UserData,
    _In_ ULONG type,
    _Inout_ BOOL* running
);

/**
 * Send HELLO (client) or WELCOME (host) with the own name.
 */
int sendHandshake(
    _In_ PPEER_SESSION Session,
    _In_ UINT16 Type
);

#endif
