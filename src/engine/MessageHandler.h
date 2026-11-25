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

void reapRecvThread(
    _In_ PPEER_SESSION Session
);

/**
 * Stop the ft receive thread. Never blocks, the thread cleans up when it ends.
 */
void requestFileReceiveCancel(
    _In_ PPEER_SESSION Session
);

/**
 * Teardown: stop, join and clean the ft receive thread.
 */
int cancelFileReceive(
    _In_ PPEER_SESSION Session
);

/**
 * OwnerThreadId: 0 cleans any transfer, otherwise only the one of that ft receive thread.
 */
int cleanFileReceive(
    _In_ PPEER_SESSION Session,
    bool success,
    _In_ DWORD OwnerThreadId
);

#endif
