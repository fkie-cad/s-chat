#ifndef __ENGINE_H
#define __ENGINE_H

#include <windows.h>
#include <stdint.h>

#include "../values.h"
#include "../net/sock.h"
#include "../schannel/connection.h"

#include "../utils/Logger.h"
extern Logger logger;
extern size_t loggerId;


int initClient(
    char* ip, 
    char* port,
    ADDRESS_FAMILY family,
    char* cert_name
);

int initServer(
    char* ip, 
    char* port,
    ADDRESS_FAMILY family,
    char* cert_name
);

int client_handleConnections(
    char* msg, 
    uint32_t msg_len
);

/**
 * Teardown of the connection: joins the ft threads, disconnects, frees.
 * Called by the connection thread when its loop ended,
 * or on the GUI thread if no connection thread was started.
 */
int cleanClient();

/**
 * Arm the stop flags of a new connection.
 * GUI thread, before initServer and before the connection thread starts.
 */
void client_prepareConnection();

/**
 * Ask the running connection to stop, from any thread.
 * Never blocks and frees nothing, the connection thread tears down itself.
 */
void client_requestStop();

int client_sendMessage(
    char* msg, 
    uint32_t len
);

int client_sendFile(
    char* path, 
    uint32_t len,
    char* ip, 
    char* port,
    ADDRESS_FAMILY family
);

/**
 * Cancel the file transfers. 
 * Never blocks, the ft threads clean up when they end.
 */
int client_cancelFileTransfer();

int receiveMessages(
    char* msg, 
    uint32_t len,
    SOCKADDR_STORAGE* raddr,
    socklen_t raddr_ln
);

/**
 * Copies Config into the engine.
 * Call only while no connection thread is running.
 */
void client_setConfig(
    _In_ const APP_CONFIG* Config
);

void showMessages(
    _In_ PSCHAT_MESSAGE_HEADER message, 
    _In_ BOOL self
);

#endif
