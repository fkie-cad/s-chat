#ifndef PEER_SESSION_H
#define PEER_SESSION_H

#include "../values.h"
#include "../schannel/TlsChannel.h"



/**
 * State of one connected peer.
 * Ip, Port, Family and CertHash are written while connecting, before the
 * receive loop and any ft thread start, and are read-only afterwards.
 * Name is written by the thread running the (single) file transfer.
 * Never ZeroMemory this struct (TLS_CHANNEL), use initPeerSession.
 */
typedef struct _PEER_SESSION {
    TLS_CHANNEL Channel;
    TLS_CHANNEL FtSendChannel;

    CHAR Ip[MAX_IP_STR_LN] = {0};
    CHAR Port[MAX_PORT_STR_LN] = {0};
    ADDRESS_FAMILY Family = AF_UNSPEC;
    UINT8 CertHash[CERT_HASH_BYTES_LN] = {0};
    CHAR Name[MAX_NAME_LN] = {0};

    BOOL Receiving = FALSE;
} PEER_SESSION, *PPEER_SESSION;

#endif
