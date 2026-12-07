#include "../net/sock.h"

#include "TlsChannel.h"



void TlsChannel_init(PTLS_CHANNEL Channel)
{
    std::lock_guard<std::mutex> lock(Channel->SendMtx);
    std::lock_guard<std::mutex> socketLock(Channel->SocketMtx);

    Channel->Socket = INVALID_SOCKET;
    ZeroMemory(&Channel->Context, sizeof(Channel->Context));
    ZeroMemory(&Channel->Sizes, sizeof(Channel->Sizes));
    Channel->SendBuffer = NULL;
    Channel->SendBufferSize = 0;
    Channel->ReceiveBuffer = NULL;
    Channel->ReceiveBufferSize = 0;
    Channel->IsSetUp = FALSE;
}

INT TlsChannel_setup(PTLS_CHANNEL Channel)
{
    INT s = 0;
    u_long iMode = 1; // non-blocking

    std::lock_guard<std::mutex> lock(Channel->SendMtx);

    s = readStreamEncryptionProperties(&Channel->Sizes, &Channel->Context);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "readStreamEncryptionProperties failed!\n");
        return SCHAT_ERROR_GET_SIZES;
    }

    s = allocateBuffer(&Channel->Sizes, &Channel->SendBuffer, &Channel->SendBufferSize);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate SendBuffer failed!\n");
        return SCHAT_ERROR_NO_MEMORY;
    }

    s = allocateBuffer(&Channel->Sizes, &Channel->ReceiveBuffer, &Channel->ReceiveBufferSize);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate ReceiveBuffer failed!\n");
        return SCHAT_ERROR_NO_MEMORY;
    }

    // the receive loop waits with select(), recv and send must not block
    s = ioctlsocket(Channel->Socket, FIONBIO, &iMode);
    if ( s != 0 )
    {
        logger.logError(loggerId, getLastSError(), "ioctlsocket failed!\n");
        return SCHAT_ERROR_IOCTL_SOCKET;
    }

    {
        std::lock_guard<std::mutex> socketLock(Channel->SocketMtx);
        Channel->IsSetUp = TRUE;
    }

    return 0;
}

INT TlsChannel_send(PTLS_CHANNEL Channel, PVOID Message, ULONG MessageSize)
{
    std::lock_guard<std::mutex> lock(Channel->SendMtx);

    if ( Channel->SendBuffer == NULL || Channel->Socket == INVALID_SOCKET )
        return SCHAT_ERROR_INVALID_SOCKET;

    if ( MessageSize > Channel->Sizes.cbMaximumMessage )
        return SCHAT_ERROR_MESSAGE_TOO_BIG;

    // encryption is done in place, behind the stream header
    PUCHAR data = Channel->SendBuffer + Channel->Sizes.cbHeader;
    memcpy(data, Message, MessageSize);

    return sendSChannelData(
        data,
        MessageSize,
        Channel->Socket,
        &Channel->Context,
        &Channel->Sizes,
        Channel->SendBuffer,
        Channel->SendBufferSize
    );
}

LONG TlsChannel_disconnect(PTLS_CHANNEL Channel, PCredHandle Creds, ULONG Type)
{
    std::lock_guard<std::mutex> lock(Channel->SendMtx);
    std::lock_guard<std::mutex> socketLock(Channel->SocketMtx);

    return Disconnect(&Channel->Socket, Creds, &Channel->Context, Type);
}

void TlsChannel_abort(PTLS_CHANNEL Channel, BOOL HandshakeOnly)
{
    // not SendMtx: never wait behind a send to a stalled peer
    std::lock_guard<std::mutex> lock(Channel->SocketMtx);

    if ( HandshakeOnly && Channel->IsSetUp )
        return;

    if ( Channel->Socket != INVALID_SOCKET )
        shutdown(Channel->Socket, SD_BOTH);
}

void TlsChannel_free(PTLS_CHANNEL Channel)
{
    std::lock_guard<std::mutex> lock(Channel->SendMtx);
    std::lock_guard<std::mutex> socketLock(Channel->SocketMtx);
    Channel->IsSetUp = FALSE;

    if ( Channel->SendBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, Channel->SendBuffer);
    Channel->SendBuffer = NULL;
    Channel->SendBufferSize = 0;

    if ( Channel->ReceiveBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, Channel->ReceiveBuffer);
    Channel->ReceiveBuffer = NULL;
    Channel->ReceiveBufferSize = 0;

    deleteSecurityContext(&Channel->Context);
}
