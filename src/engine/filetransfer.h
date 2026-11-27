#ifndef FILE_TRANSFER_H
#define FILE_TRANSFER_H


#include <Windows.h>
#include <stdio.h>

#include "../values.h"

// defined in PeerSession.h, which includes this header
typedef struct _PEER_SESSION PEER_SESSION, *PPEER_SESSION;

#define FT_INFO_LABEL_SENDING "sending"
#define FT_INFO_LABEL_RECEIVED "received"
#define FT_INFO_LABEL_CANCELED "canceled"

// FT_TRANSFER.State
#define FT_STATE_NONE    (0) // no transfer
#define FT_STATE_OFFERED (1) // offer sent / received, waiting for the answer
#define FT_STATE_RUNNING (2) // data is sent / received
#define FT_STATE_ENDED   (3) // all data sent / received, waiting for the result / checking the hash

/**
 * The (single) file transfer of a session, guarded by the session's FtMtx.
 * Outgoing: we send. The id is set by the sender.
 */
typedef struct _FT_TRANSFER {
    UINT32 Id;
    UINT32 State; // FT_STATE_XXX
    BOOL Outgoing;
    UINT64 Size;
    UINT64 Done; // receiving: bytes written
    UINT8 Sha256[SHA256_BYTES_LN]; // sending: hash of the file, sent with FT_END
    CHAR Path[MAX_PATH]; // sending: source, receiving: target
    CHAR Name[MAX_PATH]; // file name for the info lines
    FILE* File; // receiving: the target, while RUNNING
    HANDLE Thread; // sending: the send thread, joined by the next transfer or the teardown
    BOOL Cancel; // sending: stops the send thread before its next block
} FT_TRANSFER, *PFT_TRANSFER;



void FileTransfer_init(
    _Inout_ PPEER_SESSION Session
);

/**
 * Offer a file to the peer. GUI thread.
 */
int FileTransfer_offer(
    _Inout_ PPEER_SESSION Session,
    _In_ const char* Path
);

/**
 * The user's answer to an offer of the peer. GUI thread.
 * An answer to an offer, that was canceled meanwhile, is ignored.
 */
int FileTransfer_answer(
    _Inout_ PPEER_SESSION Session,
    _In_ UINT32 Id,
    _In_ BOOL Accept
);

/**
 * Cancel the transfer and tell the peer. Doesn't wait for the send thread.
 */
int FileTransfer_cancel(
    _Inout_ PPEER_SESSION Session
);

/**
 * Handle an FT_XXX message. Receive thread.
 */
int FileTransfer_handleMessage(
    _Inout_ PPEER_SESSION Session,
    _In_ PVOID Data,
    _In_ ULONG DataSize
);

/**
 * The connection ends: cancel the transfer without a message, join the send thread.
 * Connection thread, before the channel is disconnected.
 */
void FileTransfer_teardown(
    _Inout_ PPEER_SESSION Session
);

#endif