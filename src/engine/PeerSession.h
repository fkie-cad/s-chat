#ifndef PEER_SESSION_H
#define PEER_SESSION_H

#include "../values.h"
#include "../schannel/TlsChannel.h"
#include "filetransfer.h"
#include <atomic>


// handshake state of a session
#define SESSION_STATE_HANDSHAKE (0) // waiting for HELLO (host) or WELCOME (client)
#define SESSION_STATE_READY (1)


/**
 * State of one connected peer.
 * Ip, Port, Family and CertHash are written while connecting, before the
 * receive loop and any ft thread start, and are read-only afterwards.
 * Name and the ids are set by the handshake, before State becomes READY, and are read-only afterwards.
 * Ft* is the file transfer state, guarded by FtMtx.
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
    // protocol ids: the host is SCHAT_ID_HOST, a client gets its id from the host
    UINT32 LocalId = SCHAT_ID_NONE;
    UINT32 PeerId = SCHAT_ID_NONE;
    // SESSION_STATE_XXX
    std::atomic<LONG> State{SESSION_STATE_HANDSHAKE};
    
    BOOL Receiving = FALSE;
    
    std::mutex FtMtx;
    FT_SEND_OBJECTS FtSend = {0};
    FT_RECV_OBJECTS FtRecv = {0};
    PFILE_TRANSFER_DATA FtRecvFile = NULL;
    PFT_RECEIVE_THREAD_DATA FtRecvThreadData = NULL;
    // pending accept dialog of the ft receive thread, see requestFileReceiveCancel
    PFT_ACCEPT_REQUEST FtRecvAcceptRequest = NULL;
} PEER_SESSION, *PPEER_SESSION;

#endif
