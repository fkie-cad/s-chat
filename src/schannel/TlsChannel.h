#ifndef TLS_CHANNEL_H
#define TLS_CHANNEL_H

#include <mutex>

#include "connection.h"



/**
 * One TLS connection with its own context, stream sizes and buffers.
 * setup, send, disconnect, free and init are serialized by SendMtx.
 * SocketMtx guards closing the socket and IsSetUp, so abort never waits for a send.
 * Lock order: SendMtx, then SocketMtx.
 * Only one thread may receive on a channel.
 * Never ZeroMemory this struct (std::mutex), use TlsChannel_init.
 */
typedef struct _TLS_CHANNEL {
    SOCKET Socket = INVALID_SOCKET;
    CtxtHandle Context = {0};
    SecPkgContext_StreamSizes Sizes = {0};
    PBYTE SendBuffer = NULL;
    ULONG SendBufferSize = 0;
    PBYTE ReceiveBuffer = NULL;
    ULONG ReceiveBufferSize = 0;
    std::mutex SendMtx;
    std::mutex SocketMtx;
    BOOL IsSetUp = FALSE; // buffers allocated, handshake done
} TLS_CHANNEL, *PTLS_CHANNEL;



void TlsChannel_init(
    _Inout_ PTLS_CHANNEL Channel
);

/**
 * Read stream sizes and allocate buffers.
 * NonBlocking: switch the socket to non-blocking mode (receive loop polls).
 * Call after the handshake, before receiving.
 */
INT TlsChannel_setup(
    _Inout_ PTLS_CHANNEL Channel,
    _In_ BOOL NonBlocking
);

/**
 * Copy Message into the send buffer, encrypt and send it.
 */
INT TlsChannel_send(
    _Inout_ PTLS_CHANNEL Channel,
    _In_ PVOID Message,
    _In_ ULONG MessageSize
);

LONG TlsChannel_disconnect(
    _Inout_ PTLS_CHANNEL Channel,
    _In_ PCredHandle Creds,
    _In_ ULONG Type
);

/**
 * Unblock a blocking handshake, recv or send on the channel: shutdown, no close,
 * the socket stays owned by the thread using the channel.
 * HandshakeOnly: do nothing once the channel is set up, it's stopped by its
 * receive loop flag then, so Disconnect can still send close_notify.
 */
void TlsChannel_abort(
    _Inout_ PTLS_CHANNEL Channel,
    _In_ BOOL HandshakeOnly
);

/**
 * Free buffers and delete the security context.
 */
void TlsChannel_free(
    _Inout_ PTLS_CHANNEL Channel
);

#endif
