#ifndef MESSAGE_HANDLER_H
#define MESSAGE_HANDLER_H

#include <stdio.h>
#include <stdint.h>

#include "filetransfer.h"

#define JOIN_TIMEOUT (1000)


#include "../utils/Logger.h"
extern Logger logger;
extern size_t loggerId;

extern APP_CONFIG EngineConfig;

extern FT_RECV_OBJECTS ft_recv_obj;
extern FT_RECV_OBJECTS ft_send_obj;



int handleMessage(
    _In_ PVOID data, 
    _In_ ULONG dataSize,
    _In_opt_ PVOID UserData,
    _In_ ULONG type,
    _Inout_ BOOL* running
);

void reapRecvThread();

int cancelFileReceive();

int cleanFileReceive(
    bool success
);

#endif
