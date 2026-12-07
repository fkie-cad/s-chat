#include <strsafe.h>

#include "../net/sock.h"
#include "../schannel/sec.h"

#include <mutex>

#include "MessageHandler.h"

#include "../dbg.h"
#include "../schannel/TlsSock.h"
#include "../utils/StringUtil.h"



static int handleTextMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session
);

static int handleHandshakeMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session,
    _In_ ULONG type
);


int handleMessage(
    _In_ PVOID data, 
    _In_ ULONG dataSize,
    _In_opt_ PVOID UserData,
    _In_ ULONG type,
    _Inout_ BOOL* running
)
{
    int s = 0;
    PSCHAT_BASE_HEADER bh = (PSCHAT_BASE_HEADER)data;

    PPEER_SESSION session = (PPEER_SESSION)UserData;

#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "handleMessage 0x%x:\n", bh->type);
#endif

    if ( dataSize < sizeof(SCHAT_BASE_HEADER) )
    {
        logger.logError(loggerId, SCHAT_ERROR_CORRUPTED_DATA, "message too short: 0x%x bytes\n", dataSize);
        showInfoStatus("Corrupted data");

        *running = FALSE;
        s = SCHAT_ERROR_CORRUPTED_DATA;
        goto clean;
    }

    // before the size check, so a peer with another version is reported as such
    if ( bh->version != SCHAT_PROTOCOL_VERSION )
    {
        logger.logError(loggerId, bh->version, "unsupported protocol version\n");
        showInfoStatus("The peer uses an incompatible version!");

        *running = FALSE;
        s = SCHAT_ERROR_VERSION;
        goto clean;
    }

    if ( dataSize < bh->size )
    {
        logger.logError(loggerId, SCHAT_ERROR_CORRUPTED_DATA, "corrupted message: 0x%x bytes, type 0x%x, size 0x%x\n", dataSize, bh->type, bh->size);
        PrintHexDump(dataSize, data);
        showInfoStatus("Corrupted data");

        *running = FALSE;
        s = SCHAT_ERROR_CORRUPTED_DATA;
        goto clean;
    }

    // until the handshake is done, only HELLO / WELCOME / REJECT are allowed
    if ( session->State != SESSION_STATE_READY )
    {
        s = handleHandshakeMessage(data, dataSize, session, type);
        if ( s != 0 )
            *running = FALSE;
        goto clean;
    }

    // not meant for us
    if ( bh->to != session->LocalId && bh->to != SCHAT_ID_ALL )
        goto clean;

    if ( bh->type == MSG_TYPE_TEXT )
    {
        s = handleTextMessage(
                data,
                dataSize,
                session
            );
    }
    else if ( bh->type >= MSG_TYPE_FT_FIRST && bh->type <= MSG_TYPE_FT_LAST )
    {
        s = FileTransfer_handleMessage(session, data, dataSize);
    }
    else if ( bh->type == MSG_TYPE_HELLO || bh->type == MSG_TYPE_WELCOME || bh->type == MSG_TYPE_REJECT )
    {
        // the handshake is done already
        logger.logError(loggerId, SCHAT_ERROR_PROTOCOL, "handshake message 0x%x after the handshake\n", bh->type);
        showInfoStatus("Protocol error");
        *running = FALSE;
        s = SCHAT_ERROR_PROTOCOL;
    }
    else 
    {
        // a newer peer with the same protocol version: skip what we don't know
        logger.logInfo(loggerId, 0, "skipped unknown message type 0x%x\n", bh->type);
    }

clean:
    
    return s;
}

int handleTextMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session
)
{
    int s = 0;

#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "MSG_TYPE_TEXT:\n");
#endif
    
    if ( dataSize < sizeof(SCHAT_MESSAGE_HEADER ) )
        return ERROR_INVALID_PARAMETER;
    
    
    PSCHAT_MESSAGE_HEADER message = (PSCHAT_MESSAGE_HEADER)data;
    ((CHAR*)data)[dataSize-1] = 0;
    if ( strlen(message->data)+1 >= (UINT32)-1 )
        return ERROR_INVALID_PARAMETER;
    message->data_ln = (uint32_t)strlen(message->data)+1;
    // UTF-8 on the wire, ANSI in the GUI
    char* text = StringUtil::utf8ToAnsi(message->data, '?');
    if ( text == NULL )
        return SCHAT_ERROR_NO_MEMORY;
#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "%s : %s\n", Session->Name, text);
#endif
    showMessages(Session->Name, text, FALSE);
    free(text);

    return s;
}

//
// handshake

/**
 * Copy the name of a HELLO / WELCOME into the session.
 */
static bool readHandshakeName(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session
)
{
    PSCHAT_HELLO_HEADER message = (PSCHAT_HELLO_HEADER)data;

    if ( dataSize < sizeof(SCHAT_HELLO_HEADER)
      || message->name_ln >= MAX_NAME_LN
      || message->name_ln > dataSize - offsetof(SCHAT_HELLO_HEADER, name) )
        return false;

    // UTF-8 on the wire, ANSI in the session
    CHAR utf8[MAX_NAME_LN];
    memcpy(utf8, message->name, message->name_ln);
    utf8[message->name_ln] = 0;

    char* name = StringUtil::utf8ToAnsi(utf8, '?');
    if ( name == NULL )
        return false;
    strncpy_s(Session->Name, MAX_NAME_LN, name, _TRUNCATE);
    free(name);

    return true;
}

int sendHandshake(
    _In_ PPEER_SESSION Session,
    _In_ UINT16 Type
)
{
    UCHAR buffer[sizeof(SCHAT_HELLO_HEADER) + MAX_NAME_LN];
    PSCHAT_HELLO_HEADER message = (PSCHAT_HELLO_HEADER)buffer;
    // UTF-8 on the wire
    char* name = StringUtil::ansiToUtf8(EngineConfig.Nick);
    if ( name == NULL )
        return SCHAT_ERROR_NO_MEMORY;

    // cut to the field size, but not within a UTF-8 sequence
    size_t nameLn = strnlen(name, MAX_NAME_LN - 1);
    while ( nameLn > 0 && (name[nameLn] & 0xC0) == 0x80 )
        nameLn--;
    UINT32 cbMessage = (UINT32)(sizeof(SCHAT_HELLO_HEADER) + nameLn);

    ZeroMemory(buffer, sizeof(buffer));
    initBaseHeader(&message->bh, Type, cbMessage, Session->LocalId, Session->PeerId);
    message->name_ln = (UINT32)nameLn;
    memcpy(message->name, name, nameLn);
    free(name);

    return TlsChannel_send(&Session->Channel, message, cbMessage);
}

static void sendReject(
    _In_ PPEER_SESSION Session,
    _In_ UINT32 Reason
)
{
    SCHAT_REJECT_HEADER message;

    ZeroMemory(&message, sizeof(message));
    initBaseHeader(&message.bh, MSG_TYPE_REJECT, sizeof(message), Session->LocalId, Session->PeerId);
    message.reason = Reason;

    TlsChannel_send(&Session->Channel, &message, sizeof(message));
}

/**
 * Messages before the handshake is done:
 * the host expects HELLO, the client WELCOME or REJECT.
 * Anything else ends the connection.
 */
int handleHandshakeMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session,
    _In_ ULONG type
)
{
    int s = 0;
    PSCHAT_BASE_HEADER bh = (PSCHAT_BASE_HEADER)data;
    CHAR info[MAX_NAME_LN + 0x20];

    if ( type == ENGINE_TYPE_SERVER && bh->type == MSG_TYPE_HELLO )
    {
        if ( !readHandshakeName(data, dataSize, Session) )
        {
            sendReject(Session, SCHAT_REJECT_PROTOCOL);
            s = SCHAT_ERROR_PROTOCOL;
            goto clean;
        }

        Session->PeerId = SCHAT_ID_FIRST_CLIENT;
        s = sendHandshake(Session, MSG_TYPE_WELCOME);
        if ( s != 0 )
            goto clean;

        // name and ids are complete, before the session is ready
        Session->State = SESSION_STATE_READY;
        sprintf_s(info, sizeof(info), "%s joined", Session->Name);
        showMessages(info, MSG_TYPE_INFO);
    }
    else if ( type == ENGINE_TYPE_CLIENT && bh->type == MSG_TYPE_WELCOME )
    {
        if ( bh->from != SCHAT_ID_HOST 
          || bh->to == SCHAT_ID_NONE 
          || bh->to == SCHAT_ID_HOST
          || !readHandshakeName(data, dataSize, Session) )
        {
            s = SCHAT_ERROR_PROTOCOL;
            goto clean;
        }

        Session->LocalId = bh->to;
        Session->PeerId = bh->from;
        // name and ids are complete, before the session is ready
        Session->State = SESSION_STATE_READY;
        sprintf_s(info, sizeof(info), "connected to %s", Session->Name);
        showMessages(info, MSG_TYPE_INFO);
    }
    else if ( type == ENGINE_TYPE_CLIENT && bh->type == MSG_TYPE_REJECT )
    {
        showInfoStatus("Rejected by the host");
        s = SCHAT_ERROR_REJECTED;
    }
    else
    {
        s = SCHAT_ERROR_PROTOCOL;
    }

clean:
    if ( s == SCHAT_ERROR_PROTOCOL )
    {
        logger.logError(loggerId, s, "unexpected handshake message 0x%x\n", bh->type);
        showInfoStatus("Protocol error");
    }

    return s;
}
