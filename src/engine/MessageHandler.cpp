#include <strsafe.h>

#include "../net/sock.h"
#include "../schannel/sec.h"

#include <shlwapi.h>

#include <mutex>
#include <new>

#include "MessageHandler.h"

#include "../dbg.h"
#include "../schannel/TlsSock.h"
#include "../files/Files.h"
#include "../utils/StringUtil.h"
#include "../gui/StringPool.h"



static int handleTextMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session
);

static int handleFTStatusMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session
);

static int handleFileInfoMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session,
    _In_ INT type
);

static int handleFileDataMessage(
    _In_ PVOID data, 
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session,
    _Out_ bool* ft_finished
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
    bool ft_finished = false;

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

    // stop the receiving loop
    if ( bh->flags & MSG_FLAG_STOP )
    {
        *running = FALSE;
    }
    
    if ( bh->type == MSG_TYPE_TEXT )
    {
        s = handleTextMessage(
                data,
                dataSize,
                session
            );
    }
    else if ( bh->type == MSG_TYPE_FT_STATUS )
    {
        s = handleFTStatusMessage(
                data, 
                dataSize,
                session
            );
    }
    else if ( bh->type == MSG_TYPE_FILE_INFO )
    {
        s = handleFileInfoMessage(
                data, 
                dataSize,
                session,
                type
            );
    }
    else if ( bh->type == MSG_TYPE_FILE_DATA )
    {
        s = handleFileDataMessage(
                data, 
                dataSize,
                session,
                &ft_finished
            );
    }
    else 
    {
        logger.logInfo(loggerId, 0, "Received unknown msg type:\n");
        PrintHexDump(dataSize, data);
        showInfoStatus("Unknown data");
        *running = FALSE;
        s = SCHAT_ERROR_UNKNOWN_DATA;
        goto clean;
    }

clean:
    if ( s != 0 || ft_finished )
    {
        if ( s != SCHAT_ERROR_MAX_FT )
        {
            cleanFileReceive(session, ft_finished, 0);
        }
    }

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

int handleFTStatusMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session
)
{
    int s = 0;

    UNREFERENCED_PARAMETER(dataSize);

#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "MSG_TYPE_FT_STATUS:\n");
#endif

    PSCHAT_FILE_STATUS_HEADER message = (PSCHAT_FILE_STATUS_HEADER)data;

    if ( dataSize < sizeof(SCHAT_FILE_STATUS_HEADER )
      || dataSize < offsetof(SCHAT_FILE_STATUS_HEADER, base_name)
      || message->base_name_ln >= dataSize - offsetof(SCHAT_FILE_STATUS_HEADER, base_name) )
        return -1;
    
    message->name[MAX_NAME_LN-1] = 0;
    message->base_name[message->base_name_ln] = 0;

    if ( message->bh.flags & MSG_FLAG_CANCEL )
    {
        showSentFileInfo(
            FT_INFO_LABEL_CANCELED,
            NULL,
            0,
            message->base_name,
            message->base_name_ln,
            Session->Name,
            false
        );
        return SCHAT_ERROR_FT_NOT_ACCEPTED;
    }
    else if ( message->bh.flags & MSG_FLAG_ACCEPT )
    {
        return 0;
    }
    else 
        return s;
}

int handleFileInfoMessage(
    _In_ PVOID data,
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session,
    _In_ INT type
)
{
    FILE* file = NULL;
    int s = 0;
    size_t path_ln;
    char* path = NULL;
    PCHAR sBaseName = NULL;

    // file transfer state of this session, under the names the code used before
    std::mutex& mtx = Session->FtMtx;
    FT_SEND_OBJECTS& ft_send_obj = Session->FtSend;
    FT_RECV_OBJECTS& ft_recv_obj = Session->FtRecv;
    PFILE_TRANSFER_DATA& ftd = Session->FtRecvFile;
    PFT_RECEIVE_THREAD_DATA& rtd = Session->FtRecvThreadData;
    HANDLE previousThread = NULL;

    mtx.lock();
    if ( ft_send_obj.flags&FT_FLAG_ACTIVE || ft_recv_obj.flags&FT_FLAG_ACTIVE )
    {
        mtx.unlock();
        return SCHAT_ERROR_MAX_FT;
    }
    // the previous receive thread has cleared FT_FLAG_ACTIVE and is about to return
    previousThread = ft_recv_obj.thread;
    initFTObject(&ft_recv_obj);
    ft_recv_obj.flags |= FT_FLAG_ACTIVE;
    mtx.unlock();

    if ( previousThread != NULL )
    {
        WaitForSingleObject(previousThread, INFINITE);
        CloseHandle(previousThread);
    }

#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "MSG_TYPE_FILE_INFO:\n");
#endif
    PSCHAT_FILE_INFO_HEADER info = (PSCHAT_FILE_INFO_HEADER)data;
    
    if ( dataSize < offsetof(SCHAT_FILE_INFO_HEADER, base_name) ||
     info->base_name_ln >= dataSize - offsetof(SCHAT_FILE_INFO_HEADER, base_name) )
    {
#ifdef ERROR_PRINT
        logger.logError(loggerId, GetLastError(), "base_name_ln exceeds dataSize!\n");
#endif
        goto clean;
    }

    info->name[MAX_NAME_LN-1] = 0;
    info->base_name[info->base_name_ln] = 0;
    ((CHAR*)data)[dataSize-1] = 0;
       
#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "file_size: 0x%llx\nbase_name: %s (0x%x)\n", info->file_size, info->base_name, info->base_name_ln);
    logger.logInfo(loggerId, 0, "hash: ");
    printBytes(info->sha256, SHA256_BYTES_LN, 0, "");
#endif

    if ( info->file_size == 0 )
    {
        s = SCHAT_ERROR_FILE_SIZE;
#ifdef ERROR_PRINT
        logger.logError(loggerId, s, "File size is 0.\n");
#endif
        goto clean;
    }

    path_ln = strlen(EngineConfig.FileDir) + info->base_name_ln + 2; // separator and terminating 0
    
    ftd = (PFILE_TRANSFER_DATA)malloc(sizeof(FILE_TRANSFER_DATA) + path_ln);

    if ( ftd == NULL )
    {
#ifdef ERROR_PRINT
        logger.logError(loggerId,  GetLastError(), "malloc FILE_TRANSFER_DATA failed\n");
#endif
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }

    // construct path
    path = ftd->path;
    if ( path == NULL )
    {
#ifdef ERROR_PRINT
        logger.logError(loggerId, GetLastError(), "malloc path failed\n");
#endif
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }
    sBaseName = PathFindFileNameA(info->base_name);
    StringCchPrintfA(path, path_ln, "%s\\%s", EngineConfig.FileDir, sBaseName);
    path[path_ln-1] = 0;
    ftd->path_ln = path_ln;
    strcpy_s(ftd->name, MAX_NAME_LN, info->name);
    ftd->name[MAX_NAME_LN-1] = 0;

#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "file path: %s\n", path);
#endif

    // open FILE*
    s = fopen_s(&file, path, "wb");
    if ( s != 0 )
    {
#ifdef ERROR_PRINT
        logger.logError(loggerId, GetLastError(), "open transfer file failed\n");
#endif
        s = SCHAT_ERROR_OPEN_FILE;
        goto clean;
    }

    // fill transfer struct
    ftd->file = file;
    ftd->size = (size_t)info->file_size;
    ftd->written = 0;
    
#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "%s : base_name: %s, size: 0x%llx\n", info->name, info->base_name, info->file_size);
#endif

    showSentFileInfo(
        FT_INFO_LABEL_SENDING,
        info->sha256,
        (size_t)info->file_size,
        info->base_name,
        info->base_name_ln,
        info->name,
        false
    );
    
    
    rtd = (PFT_RECEIVE_THREAD_DATA)malloc(sizeof(FT_RECEIVE_THREAD_DATA));
    if ( rtd == NULL )
    {
#ifdef ERROR_PRINT
        logger.logError(loggerId, GetLastError(), "malloc PFT_RECEIVE_THREAD_DATA failed\n");
#endif
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }
    ZeroMemory(rtd, sizeof(FT_RECEIVE_THREAD_DATA));
        
    rtd->Channel = new (std::nothrow) TLS_CHANNEL;
    if ( rtd->Channel == NULL )
    {
        s = SCHAT_ERROR_NO_MEMORY;
#ifdef ERROR_PRINT
        logger.logError(loggerId, s, "new TLS_CHANNEL failed\n");
#endif
        goto clean;
    }
    
    // start receiving loop thread with the connected socket
    ft_recv_obj.running = true;
    if ( ft_recv_obj.thread_id == 0 )
    {
        rtd->type = type;
        rtd->running = &ft_recv_obj.running;
        rtd->ftd = ftd;
        rtd->name = EngineConfig.Nick;
        rtd->Session = Session;

        ft_recv_obj.thread = CreateThread(
                                NULL,      // default security attributes
                                0,         // use default stack size  
                                recvFTDataThread,    // thread function name
                                rtd,     // argument to thread function 
                                CREATE_SUSPENDED,        // use default creation flags 
                                &ft_recv_obj.thread_id    // returns the thread identifier 
                            );
        if ( ft_recv_obj.thread == NULL )
        {
            // cleaned up later
            //free(rtd);
            //rtd = NULL;

            s = GetLastError();
#ifdef ERROR_PRINT
            logger.logError(loggerId, s, "CreateThread ft receive failed\n");
#endif
            goto clean;
        }

        ft_recv_obj.flags |= FT_FLAG_RUNNING;
        ResumeThread(ft_recv_obj.thread);
        //CloseHandle(ft_recv_obj.thread);
        //ft_recv_obj.thread = NULL;
    }

clean:
    //if ( s != 0 )
    //{
    //    ft_recv_obj.flags = 0;
    //};

    return s;
}

int handleFileDataMessage(
    _In_ PVOID data, 
    _In_ ULONG dataSize,
    _In_ PPEER_SESSION Session,
    _Out_ bool* ft_finished
)
{
    int s = 0;

    FILE* f = NULL;
    size_t size = 0;
    size_t written = 0;

    std::mutex& mtx = Session->FtMtx;
    PFILE_TRANSFER_DATA& ftd = Session->FtRecvFile;
    PFT_RECEIVE_THREAD_DATA& rtd = Session->FtRecvThreadData;

#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "MSG_TYPE_FILE_DATA:\n");
#endif
    *ft_finished = false;

    if ( ftd == NULL )
    {
        s = SCHAT_ERROR_OUT_OF_ORDER;
#ifdef ERROR_PRINT
        logger.logError(loggerId, s, "FILE_TRANSFER_DATA not initialized\n");
#endif
        return s;
    }

    PSCHAT_FILE_DATA_HEADER blob = (PSCHAT_FILE_DATA_HEADER)data;
    size_t block_size = dataSize - sizeof(SCHAT_BASE_HEADER);

    if ( block_size == 0 )
    {
        s = SCHAT_ERROR_FT_CANCELED;
#ifdef ERROR_PRINT
        logger.logError(loggerId, s, "Data message cancelled\n");
#endif
        goto clean;
    }

#ifdef DEBUG_PRINT_HEX_DUMP
    PrintHexDump((ULONG)block_size, blob->data);
#endif

    mtx.lock();
    f = ftd->file;
    size = ftd->size;
    written = ftd->written;
    mtx.unlock();

    s = saveFile(f, &written, blob->data, block_size);
    showProgress(written, ftd->size);
    
    mtx.lock();
    ftd->written = written;
    mtx.unlock();

    if ( written >= size )
    {
        fclose(f);
        mtx.lock();
        ftd->file = NULL;
        mtx.unlock();
    }

clean:
    // error or finished
    if ( s != 0 || ftd->file == NULL )
    {
        const char* label = (s==0)?FT_INFO_LABEL_RECEIVED:FT_INFO_LABEL_CANCELED;
        const char* name = (s==SCHAT_ERROR_FT_CANCELED) ? Session->Name : EngineConfig.Nick;
        bool self = (s==SCHAT_ERROR_FT_CANCELED) ? false : true;
        //if ( s == 0 )
        {
            sendReceivedFileInfo(
                s==0,
                ftd->path, 
                label,
                name,
                self,
                rtd->Channel,
                Session
            );
        }
        *ft_finished = (ftd->file == NULL);
    }

    return s;
}

void reapRecvThread(PPEER_SESSION Session)
{
    std::mutex& mtx = Session->FtMtx;
    FT_RECV_OBJECTS& ft_recv_obj = Session->FtRecv;
    
    mtx.lock();
    HANDLE t = ft_recv_obj.thread;
    ft_recv_obj.thread = NULL;
    ft_recv_obj.thread_id = 0;
    mtx.unlock();

    if ( t )
    {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
}

// Disconneting is the only option to tell the sender, that it's canceled.
// In case we don't want to send a received reply after each packet arrived.
// Sender will clean, if error occurs.
// Sending a cancelled msg would be nice, but the normal message socket would have to be used.
// This runs on a different thread and may be in use causing trouble.
// Creating another ft meta communication socket would be an option
void requestFileReceiveCancel(PPEER_SESSION Session)
{
    std::mutex& mtx = Session->FtMtx;
    FT_RECV_OBJECTS& ft_recv_obj = Session->FtRecv;
    PFILE_TRANSFER_DATA& ftd = Session->FtRecvFile;
    PFT_RECEIVE_THREAD_DATA& rtd = Session->FtRecvThreadData;

    // under the lock, cleanFileReceive can't delete rtd->Channel meanwhile
    std::lock_guard<std::mutex> lock(mtx);

    if ( ftd != NULL && ft_recv_obj.running )
    {
        const char* base_name = NULL;
        size_t base_name_ln = getBaseName(ftd->path, ftd->path_ln, &base_name);
        showSentFileInfo(
            FT_INFO_LABEL_CANCELED,
            NULL,
            ftd->size,
            base_name,
            base_name_ln,
            EngineConfig.Nick,
            true
        );
    }
    ft_recv_obj.running = false;

    if ( ft_recv_obj.thread != NULL )
        CancelSynchronousIo(ft_recv_obj.thread);

    // answer and close a pending accept dialog, the ft thread waits for the answer
    if ( Session->FtRecvAcceptRequest != NULL )
    {
        answerFileAcceptRequest(Session->FtRecvAcceptRequest, FT_ACCEPT_STOPPED);
        closeFileAcceptDialog();
    }
    
    // unblock a blocking handshake, recv or send
    if ( rtd != NULL && rtd->Channel != NULL )
        TlsChannel_abort(rtd->Channel, FALSE);
}

int cancelFileReceive(PPEER_SESSION Session)
{
    requestFileReceiveCancel(Session);
    reapRecvThread(Session);
    cleanFileReceive(Session, false, 0);

    return 0;
}

int cleanFileReceive(PPEER_SESSION Session, bool Success, DWORD OwnerThreadId)
{
    std::mutex& mtx = Session->FtMtx;
    FT_RECV_OBJECTS& ft_recv_obj = Session->FtRecv;
    PFILE_TRANSFER_DATA& ftd = Session->FtRecvFile;
    PFT_RECEIVE_THREAD_DATA& rtd = Session->FtRecvThreadData;

    PFT_RECEIVE_THREAD_DATA r = NULL;
    PFILE_TRANSFER_DATA     f = NULL;

    mtx.lock();
    // a newer transfer took over meanwhile, it isn't ours to clean
    if ( OwnerThreadId != 0 && ft_recv_obj.thread_id != OwnerThreadId )
    {
        mtx.unlock();
        return 0;
    }
    ft_recv_obj.running = false;
    // claim ownership atomically
    r = rtd;
    rtd = NULL;
    f = ftd;
    ftd = NULL;
    ft_recv_obj.flags = 0; // clears FT_FLAG_ACTIVE => next transfer allowed
    // thread / thread_id intentionally NOT touched here
    mtx.unlock();

    if ( r )
    {
        if ( r->Channel )
        {
            PCredHandle creds = (r->type == ENGINE_TYPE_CLIENT) ? &hClientCreds : &hServerCreds;
            disconnectFTRecvSocket(r->Channel, creds, r->type);
            TlsChannel_free(r->Channel);
            delete r->Channel;
        }
        free(r);
    }

    if ( f )
    {
        if ( f->file )
        {
            fclose(f->file);
            if ( !Success )
                remove(f->path);
        }
        free(f);
    }
    
    if ( r != NULL || f != NULL )
        showInfoStatus(Success ? SC_IS_FT_FINISHED : SC_IS_FT_CANCELED);
    togglePBar(FALSE);
    toggleFileBtn(FILE_TRANSFER_STATUS::STOPPED);
    
    return 0;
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
