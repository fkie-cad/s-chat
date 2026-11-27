#include "../net/sock.h" // before windows.h !!!

#include <strsafe.h>
#include <shlwapi.h>
#include <stddef.h>

#include "filetransfer.h"

#include "../dbg.h"
#include "../values.h"
#include "../files/Files.h"
#include "../utils/StringUtil.h"
#include "MessageHandler.h"
#include "../gui/StringPool.h"



typedef struct _FT_SEND_PARAMS {
    PPEER_SESSION Session;
    UINT32 Id;
} FT_SEND_PARAMS, *PFT_SEND_PARAMS;

static ULONG WINAPI sendThread(LPVOID Param);



/**
 * Show a "[label] file ..." info line in the chat.
 */
static void showFileInfo(
    _In_ const char* Label,
    _In_opt_ const UINT8* Sha256,
    _In_ UINT64 Size,
    _In_ const char* FileName,
    _In_ const char* Name,
    _In_ BOOL Self
)
{
    char sHash[SHA256_STRING_BUFFER_LN];
    size_t msgLn = 64 + SHA256_STRING_BUFFER_LN + strlen(FileName) + 2*strlen(Label);
    char* msg = (char*)malloc(msgLn);
    if ( msg == NULL )
        return;

    if ( Sha256 != NULL )
    {
        hashToString((PUINT8)Sha256, SHA256_BYTES_LN, sHash, SHA256_STRING_BUFFER_LN);
        StringCchPrintfA(msg, msgLn, "[%s]\r\nfile: %s\r\nsize: 0x%llx\r\nhash: %s\r\n[\\%s]\r\n", Label, FileName, Size, sHash, Label);
    }
    else
    {
        StringCchPrintfA(msg, msgLn, "[%s]\r\nfile: %s\r\nsize: 0x%llx\r\n[\\%s]\r\n", Label, FileName, Size, Label);
    }

    showMessages(Name, msg, Self);
    free(msg);
}

/**
 * Post the end of a transfer to the GUI.
 */
static void showTransferEnd(
    _In_ const char* Status
)
{
    togglePBar(FALSE);
    toggleFileBtn(FILE_TRANSFER_STATUS::STOPPED);
    showInfoStatus(Status);
}

/**
 * Send FT_ANSWER, FT_RESULT or FT_CANCEL.
 */
static int sendFtStatus(
    _In_ PPEER_SESSION Session,
    _In_ UINT16 Type,
    _In_ UINT32 Id,
    _In_ UINT32 Value
)
{
    SCHAT_FT_STATUS_HEADER message;

    ZeroMemory(&message, sizeof(message));
    initBaseHeader(&message.bh, Type, sizeof(message), Session->LocalId, Session->PeerId);
    message.id = Id;
    message.value = Value;

    return TlsChannel_send(&Session->Channel, &message, sizeof(message));
}

/**
 * Receiving side: close and delete an unfinished target file. FtMtx is held.
 */
static void dropTargetFile(
    _Inout_ PFT_TRANSFER Ft
)
{
    if ( Ft->File != NULL )
    {
        fclose(Ft->File);
        Ft->File = NULL;
    }
    if ( Ft->State == FT_STATE_RUNNING || Ft->State == FT_STATE_ENDED )
        remove(Ft->Path);
}

/**
 * Replace characters, Windows doesn't allow in a file name.
 */
static void sanitizeFileName(
    _Inout_ char* Name
)
{
    for ( char* c = Name; *c != 0; c++ )
    {
        if ( (UCHAR)*c < 0x20 || strchr("<>:\"/\\|?*", *c) != NULL )
            *c = '_';
    }
}

void FileTransfer_init(
    _Inout_ PPEER_SESSION Session
)
{
    std::lock_guard<std::mutex> lock(Session->FtMtx);
    ZeroMemory(&Session->Ft, sizeof(Session->Ft));
}



//
// sending side

int FileTransfer_offer(
    _Inout_ PPEER_SESSION Session,
    _In_ const char* Path
)
{
    int s = 0;
    PFT_TRANSFER ft = &Session->Ft;
    HANDLE previousThread = NULL;
    size_t fileSize = 0;
    CHAR fullPath[MAX_PATH];
    CHAR* baseName = NULL;
    DWORD fullPathLn;
    char* utf8Name = NULL;
    size_t nameLn;
    UINT32 id = 0;
    UINT32 cbMessage;
    UCHAR buffer[sizeof(SCHAT_FT_OFFER_HEADER) + 3*MAX_PATH];
    PSCHAT_FT_OFFER_HEADER message = (PSCHAT_FT_OFFER_HEADER)buffer;

    if ( !fileExists(Path) )
        return SCHAT_ERROR_FILE_NOT_FOUND;

    s = getFileSize(Path, &fileSize);
    if ( s != 0 || fileSize == 0 )
        return SCHAT_ERROR_FILE_SIZE;

    fullPathLn = GetFullPathNameA(Path, MAX_PATH, fullPath, &baseName);
    if ( fullPathLn == 0 || fullPathLn >= MAX_PATH || baseName == NULL || baseName[0] == 0 )
        return SCHAT_ERROR_FILE_NOT_FOUND;

    // UTF-8 on the wire
    utf8Name = StringUtil::ansiToUtf8(baseName);
    if ( utf8Name == NULL )
        return SCHAT_ERROR_NO_MEMORY;
    nameLn = strlen(utf8Name);
    if ( nameLn >= 3*MAX_PATH )
    {
        free(utf8Name);
        return SCHAT_ERROR_PATH_TOO_LONG;
    }

    Session->FtMtx.lock();
    if ( ft->State != FT_STATE_NONE )
    {
        Session->FtMtx.unlock();
        free(utf8Name);
        return SCHAT_ERROR_MAX_FT;
    }
    // the previous send thread has finished or is about to return
    previousThread = ft->Thread;
    ZeroMemory(ft, sizeof(*ft));
    // ids of both sides never collide: the own LocalId in the top byte
    Session->FtNextId = (Session->FtNextId + 1) & 0x00FFFFFF;
    if ( Session->FtNextId == 0 )
        Session->FtNextId = 1;
    id = (Session->LocalId << 24) | Session->FtNextId;
    ft->Id = id;
    ft->State = FT_STATE_OFFERED;
    ft->Outgoing = TRUE;
    ft->Size = fileSize;
    strcpy_s(ft->Path, MAX_PATH, fullPath);
    strcpy_s(ft->Name, MAX_PATH, baseName);
    Session->FtMtx.unlock();

    if ( previousThread != NULL )
    {
        WaitForSingleObject(previousThread, INFINITE);
        CloseHandle(previousThread);
    }

    ZeroMemory(message, sizeof(SCHAT_FT_OFFER_HEADER));
    cbMessage = (UINT32)(sizeof(SCHAT_FT_OFFER_HEADER) + nameLn);
    initBaseHeader(&message->bh, MSG_TYPE_FT_OFFER, cbMessage, Session->LocalId, Session->PeerId);
    message->id = id;
    message->size = fileSize;
    message->name_ln = (UINT32)nameLn;
    memcpy(message->name, utf8Name, nameLn);
    message->name[nameLn] = 0;
    free(utf8Name);

    s = TlsChannel_send(&Session->Channel, message, cbMessage);
    if ( s != 0 )
    {
        Session->FtMtx.lock();
        if ( ft->Id == id )
            ft->State = FT_STATE_NONE;
        Session->FtMtx.unlock();
        return s;
    }

    toggleFileBtn(FILE_TRANSFER_STATUS::ACTIVE);
    showFileInfo(FT_INFO_LABEL_SENDING, NULL, fileSize, baseName, EngineConfig.Nick, TRUE);

    return 0;
}

/**
 * FT_ANSWER: start the send thread or end the transfer.
 */
static int onAnswer(
    _Inout_ PPEER_SESSION Session,
    _In_ PSCHAT_FT_STATUS_HEADER Message
)
{
    PFT_TRANSFER ft = &Session->Ft;
    PFT_SEND_PARAMS params = NULL;
    BOOL started = FALSE;
    CHAR name[MAX_PATH];
    UINT64 size = 0;

    Session->FtMtx.lock();
    // late answer of an earlier, canceled transfer
    if ( ft->Id != Message->id || !ft->Outgoing || ft->State != FT_STATE_OFFERED )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    if ( Message->value )
    {
        params = (PFT_SEND_PARAMS)malloc(sizeof(FT_SEND_PARAMS));
        if ( params != NULL )
        {
            params->Session = Session;
            params->Id = ft->Id;
            ft->State = FT_STATE_RUNNING;
            // starts with taking FtMtx, so it waits until it's released below
            ft->Thread = CreateThread(NULL, 0, sendThread, params, 0, NULL);
            started = ( ft->Thread != NULL );
            if ( !started )
                free(params);
        }
    }
    if ( !started )
        ft->State = FT_STATE_NONE;
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    Session->FtMtx.unlock();

    if ( started )
    {
        togglePBar(TRUE);
        showInfoStatus(SC_IS_FT_ACCEPTED);
        return 0;
    }

    // accepted, but the send thread couldn't start
    if ( Message->value )
        sendFtStatus(Session, MSG_TYPE_FT_CANCEL, Message->id, FT_CANCEL_ERROR);

    showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, Session->Name, FALSE);
    showTransferEnd(Message->value ? SC_IS_FT_CANCELED : SC_IS_FT_REJECTED);

    return 0;
}

/**
 * Read the file in blocks, send them as FT_DATA, then FT_END with the hash.
 * Checks before each block, if the transfer is still its own and not canceled.
 */
static ULONG WINAPI sendThread(LPVOID Param)
{
    PFT_SEND_PARAMS params = (PFT_SEND_PARAMS)Param;
    PPEER_SESSION session = params->Session;
    UINT32 id = params->Id;
    PFT_TRANSFER ft = &session->Ft;
    int s = 0;
    FILE* file = NULL;
    PUCHAR buffer = NULL;
    PSCHAT_FT_DATA_HEADER message = NULL;
    SCHAT_FT_END_HEADER end;
    ULONG blockSize;
    size_t n;
    UINT64 offset = 0;
    UINT64 size = 0;
    CHAR path[MAX_PATH];
    CHAR name[MAX_PATH];
    BOOL stopped = FALSE;
    BOOL ownError = FALSE;

    free(params);

    session->FtMtx.lock();
    stopped = ( !ft->Outgoing || ft->Id != id || ft->Cancel );
    strcpy_s(path, MAX_PATH, ft->Path);
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    session->FtMtx.unlock();
    if ( stopped )
        return 0;

    blockSize = session->Channel.Sizes.cbMaximumMessage - (ULONG)offsetof(SCHAT_FT_DATA_HEADER, data);
    buffer = (PUCHAR)malloc(session->Channel.Sizes.cbMaximumMessage);
    if ( buffer == NULL )
    {
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }
    message = (PSCHAT_FT_DATA_HEADER)buffer;

    if ( fopen_s(&file, path, "rb") != 0 )
    {
        file = NULL;
        s = SCHAT_ERROR_OPEN_FILE;
        goto clean;
    }

    while ( offset < size )
    {
        session->FtMtx.lock();
        stopped = ( !ft->Outgoing || ft->Id != id || ft->Cancel );
        session->FtMtx.unlock();
        if ( stopped )
            goto clean;

        n = fread(message->data, 1, blockSize, file);
        if ( n == 0 )
        {
            // the file got shorter meanwhile
            s = SCHAT_ERROR_READ_FILE;
            goto clean;
        }

        ZeroMemory(message, offsetof(SCHAT_FT_DATA_HEADER, data));
        initBaseHeader(&message->bh, MSG_TYPE_FT_DATA, (UINT32)(offsetof(SCHAT_FT_DATA_HEADER, data) + n), session->LocalId, session->PeerId);
        message->id = id;
        message->offset = offset;

        s = TlsChannel_send(&session->Channel, message, message->bh.size);
        if ( s != 0 )
            goto clean;

        offset += n;
        showProgress((size_t)offset, (size_t)size);
    }
    fclose(file);
    file = NULL;

    // the receiver compares the hash of what it got with the file's
    ZeroMemory(&end, sizeof(end));
    initBaseHeader(&end.bh, MSG_TYPE_FT_END, sizeof(end), session->LocalId, session->PeerId);
    end.id = id;
    s = sha256File(path, end.sha256, SHA256_BYTES_LN);
    if ( s != 0 )
    {
        s = SCHAT_ERROR_CALCULATE_HASH;
        goto clean;
    }

    // before sending FT_END, the result may come right after it
    session->FtMtx.lock();
    stopped = ( !ft->Outgoing || ft->Id != id || ft->Cancel );
    if ( !stopped )
    {
        memcpy(ft->Sha256, end.sha256, SHA256_BYTES_LN);
        ft->State = FT_STATE_ENDED;
    }
    session->FtMtx.unlock();
    if ( stopped )
        goto clean;

    s = TlsChannel_send(&session->Channel, &end, sizeof(end));

clean:
    if ( file != NULL )
        fclose(file);
    if ( buffer != NULL )
        free(buffer);

    if ( s != 0 )
    {
        // still our transfer: end it and tell the peer, if the connection is still there
        session->FtMtx.lock();
        ownError = ( ft->Outgoing && ft->Id == id && ft->State != FT_STATE_NONE );
        if ( ownError )
            ft->State = FT_STATE_NONE;
        session->FtMtx.unlock();

        if ( ownError )
        {
            logger.logError(loggerId, s, "sending file failed\n");
            sendFtStatus(session, MSG_TYPE_FT_CANCEL, id, FT_CANCEL_ERROR);
            showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, EngineConfig.Nick, TRUE);
            showTransferEnd(SC_IS_FT_CANCELED);
        }
    }

    return 0;
}

/**
 * FT_RESULT: the receiver checked the hash.
 */
static int onResult(
    _Inout_ PPEER_SESSION Session,
    _In_ PSCHAT_FT_STATUS_HEADER Message
)
{
    PFT_TRANSFER ft = &Session->Ft;
    CHAR name[MAX_PATH];
    UINT64 size = 0;
    UINT8 hash[SHA256_BYTES_LN];

    Session->FtMtx.lock();
    if ( ft->Id != Message->id || !ft->Outgoing 
      || (ft->State != FT_STATE_RUNNING && ft->State != FT_STATE_ENDED) )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    ft->State = FT_STATE_NONE;
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    memcpy(hash, ft->Sha256, SHA256_BYTES_LN);
    Session->FtMtx.unlock();

    if ( Message->value == FT_RESULT_OK )
    {
        showFileInfo(FT_INFO_LABEL_RECEIVED, hash, size, name, Session->Name, FALSE);
        showTransferEnd(SC_IS_FT_FINISHED);
    }
    else
    {
        showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, Session->Name, FALSE);
        showTransferEnd(SC_IS_FT_HASH_MISMATCH);
    }

    return 0;
}



//
// receiving side

/**
 * FT_OFFER: register the transfer and ask the user, nobody waits for the answer.
 */
static int onOffer(
    _Inout_ PPEER_SESSION Session,
    _In_ PSCHAT_FT_OFFER_HEADER Message,
    _In_ ULONG DataSize
)
{
    PFT_TRANSFER ft = &Session->Ft;
    HANDLE previousThread = NULL;
    BOOL busy = FALSE;
    char* utf8Name = NULL;
    char* ansiName = NULL;
    char* baseName = NULL;
    CHAR path[MAX_PATH];
    HRESULT hr = E_FAIL;

    if ( DataSize < sizeof(SCHAT_FT_OFFER_HEADER)
      || Message->name_ln == 0
      || Message->name_ln > DataSize - offsetof(SCHAT_FT_OFFER_HEADER, name) )
        return SCHAT_ERROR_CORRUPTED_DATA;

    // UTF-8 on the wire, ANSI on disk, characters the code page can't show become '_'
    utf8Name = (char*)malloc(Message->name_ln + 1);
    if ( utf8Name == NULL )
        return SCHAT_ERROR_NO_MEMORY;
    memcpy(utf8Name, Message->name, Message->name_ln);
    utf8Name[Message->name_ln] = 0;
    ansiName = StringUtil::utf8ToAnsi(utf8Name, '_');
    free(utf8Name);
    if ( ansiName == NULL )
        return SCHAT_ERROR_NO_MEMORY;

    // no directories, no characters Windows doesn't allow
    baseName = PathFindFileNameA(ansiName);
    sanitizeFileName(baseName);
    if ( baseName[0] != 0 && strspn(baseName, ".") != strlen(baseName) )
        hr = StringCchPrintfA(path, MAX_PATH, "%s\\%s", EngineConfig.FileDir, baseName);
    if ( FAILED(hr) )
    {
        // can't be stored here
        free(ansiName);
        sendFtStatus(Session, MSG_TYPE_FT_ANSWER, Message->id, FALSE);
        return 0;
    }

    Session->FtMtx.lock();
    if ( ft->State != FT_STATE_NONE )
    {
        busy = TRUE;
    }
    else
    {
        // a previous send thread has finished or is about to return
        previousThread = ft->Thread;
        ZeroMemory(ft, sizeof(*ft));
        ft->Id = Message->id;
        ft->State = FT_STATE_OFFERED;
        ft->Outgoing = FALSE;
        ft->Size = Message->size;
        strcpy_s(ft->Path, MAX_PATH, path);
        strcpy_s(ft->Name, MAX_PATH, baseName);
    }
    Session->FtMtx.unlock();

    if ( previousThread != NULL )
    {
        WaitForSingleObject(previousThread, INFINITE);
        CloseHandle(previousThread);
    }

    if ( busy )
    {
        // one transfer at a time
        free(ansiName);
        sendFtStatus(Session, MSG_TYPE_FT_ANSWER, Message->id, FALSE);
        return 0;
    }

    showFileInfo(FT_INFO_LABEL_SENDING, NULL, Message->size, baseName, Session->Name, FALSE);
    if ( !postFileOffer(Message->id, baseName) )
        FileTransfer_answer(Session, Message->id, FALSE);

    free(ansiName);
    return 0;
}

int FileTransfer_answer(
    _Inout_ PPEER_SESSION Session,
    _In_ UINT32 Id,
    _In_ BOOL Accept
)
{
    PFT_TRANSFER ft = &Session->Ft;
    BOOL createFailed = FALSE;
    CHAR name[MAX_PATH];
    UINT64 size = 0;
    int s = 0;

    Session->FtMtx.lock();
    // canceled by the peer meanwhile
    if ( ft->Id != Id || ft->Outgoing || ft->State != FT_STATE_OFFERED )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    if ( Accept && fopen_s(&ft->File, ft->Path, "wb") != 0 )
    {
        ft->File = NULL;
        createFailed = TRUE;
    }
    Accept = Accept && !createFailed;
    if ( Accept )
    {
        ft->State = FT_STATE_RUNNING;
        ft->Done = 0;
    }
    else
    {
        ft->State = FT_STATE_NONE;
    }
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    Session->FtMtx.unlock();

    s = sendFtStatus(Session, MSG_TYPE_FT_ANSWER, Id, Accept);

    if ( Accept )
    {
        togglePBar(TRUE);
        toggleFileBtn(FILE_TRANSFER_STATUS::ACTIVE);
        showInfoStatus(SC_IS_FT_ACCEPTED);
    }
    else
    {
        showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, EngineConfig.Nick, TRUE);
        showTransferEnd(createFailed ? SC_ES_FT_CREATE_FILE : SC_IS_FT_REJECTED);
    }

    return s;
}

/**
 * FT_DATA: write the block, it has to follow the data received so far.
 */
static int onData(
    _Inout_ PPEER_SESSION Session,
    _In_ PSCHAT_FT_DATA_HEADER Message,
    _In_ ULONG DataLn
)
{
    PFT_TRANSFER ft = &Session->Ft;
    BOOL failed = FALSE;
    UINT64 done = 0;
    UINT64 size = 0;
    CHAR name[MAX_PATH];

    Session->FtMtx.lock();
    // data of a canceled transfer, still on its way
    if ( ft->Id != Message->id || ft->Outgoing || ft->State != FT_STATE_RUNNING )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    if ( Message->offset != ft->Done 
      || ft->Done + DataLn > ft->Size 
      || fwrite(Message->data, 1, DataLn, ft->File) != DataLn )
    {
        failed = TRUE;
        dropTargetFile(ft);
        ft->State = FT_STATE_NONE;
        strcpy_s(name, MAX_PATH, ft->Name);
    }
    else
    {
        ft->Done += DataLn;
    }
    done = ft->Done;
    size = ft->Size;
    Session->FtMtx.unlock();

    if ( failed )
    {
        logger.logError(loggerId, SCHAT_ERROR_WRITE_FILE, "receiving file failed\n");
        sendFtStatus(Session, MSG_TYPE_FT_CANCEL, Message->id, FT_CANCEL_ERROR);
        showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, EngineConfig.Nick, TRUE);
        showTransferEnd(SC_IS_FT_CANCELED);
        return 0;
    }

    showProgress((size_t)done, (size_t)size);
    return 0;
}

/**
 * FT_END: close the file, compare the hash, send the result.
 */
static int onEnd(
    _Inout_ PPEER_SESSION Session,
    _In_ PSCHAT_FT_END_HEADER Message
)
{
    PFT_TRANSFER ft = &Session->Ft;
    BOOL complete = FALSE;
    BOOL valid = FALSE;
    CHAR path[MAX_PATH];
    CHAR name[MAX_PATH];
    UINT64 size = 0;
    UINT8 hash[SHA256_BYTES_LN];

    Session->FtMtx.lock();
    if ( ft->Id != Message->id || ft->Outgoing || ft->State != FT_STATE_RUNNING )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    complete = ( ft->Done == ft->Size );
    fclose(ft->File);
    ft->File = NULL;
    // checking the hash, a cancel meanwhile deletes the file
    ft->State = FT_STATE_ENDED;
    strcpy_s(path, MAX_PATH, ft->Path);
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    Session->FtMtx.unlock();

    // takes a moment for big files
    if ( complete && sha256File(path, hash, SHA256_BYTES_LN) == 0 )
        valid = ( memcmp(hash, Message->sha256, SHA256_BYTES_LN) == 0 );

    Session->FtMtx.lock();
    if ( ft->Id != Message->id || ft->State != FT_STATE_ENDED )
    {
        // canceled while checking
        Session->FtMtx.unlock();
        return 0;
    }
    ft->State = FT_STATE_NONE;
    Session->FtMtx.unlock();

    if ( !valid )
        remove(path);

    sendFtStatus(Session, MSG_TYPE_FT_RESULT, Message->id, valid ? FT_RESULT_OK : FT_RESULT_HASH_MISMATCH);

    if ( valid )
    {
        showFileInfo(FT_INFO_LABEL_RECEIVED, hash, size, name, EngineConfig.Nick, TRUE);
        showTransferEnd(SC_IS_FT_FINISHED);
    }
    else
    {
        showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, EngineConfig.Nick, TRUE);
        showTransferEnd(SC_IS_FT_HASH_MISMATCH);
    }

    return 0;
}



//
// both sides

int FileTransfer_cancel(
    _Inout_ PPEER_SESSION Session
)
{
    PFT_TRANSFER ft = &Session->Ft;
    UINT32 id;
    CHAR name[MAX_PATH];
    UINT64 size = 0;

    Session->FtMtx.lock();
    if ( ft->State == FT_STATE_NONE )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    id = ft->Id;
    if ( ft->Outgoing )
        ft->Cancel = TRUE;
    else
        dropTargetFile(ft);
    ft->State = FT_STATE_NONE;
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    Session->FtMtx.unlock();

    showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, EngineConfig.Nick, TRUE);
    showTransferEnd(SC_IS_FT_CANCELED);

    return sendFtStatus(Session, MSG_TYPE_FT_CANCEL, id, FT_CANCEL_USER);
}

/**
 * FT_CANCEL of the peer.
 */
static int onCancel(
    _Inout_ PPEER_SESSION Session,
    _In_ PSCHAT_FT_STATUS_HEADER Message
)
{
    PFT_TRANSFER ft = &Session->Ft;
    BOOL offered = FALSE;
    CHAR name[MAX_PATH];
    UINT64 size = 0;

    Session->FtMtx.lock();
    // already ended or canceled here
    if ( ft->Id != Message->id || ft->State == FT_STATE_NONE )
    {
        Session->FtMtx.unlock();
        return 0;
    }
    offered = ( !ft->Outgoing && ft->State == FT_STATE_OFFERED );
    if ( ft->Outgoing )
        ft->Cancel = TRUE;
    else
        dropTargetFile(ft);
    ft->State = FT_STATE_NONE;
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    Session->FtMtx.unlock();

    // the user may still see the accept dialog
    if ( offered )
        closeFileAcceptDialog();

    showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, Session->Name, FALSE);
    showTransferEnd(SC_IS_FT_CANCELED);

    return 0;
}

int FileTransfer_handleMessage(
    _Inout_ PPEER_SESSION Session,
    _In_ PVOID Data,
    _In_ ULONG DataSize
)
{
    PSCHAT_BASE_HEADER bh = (PSCHAT_BASE_HEADER)Data;

    if ( bh->type == MSG_TYPE_FT_OFFER )
        return onOffer(Session, (PSCHAT_FT_OFFER_HEADER)Data, DataSize);

    if ( bh->type == MSG_TYPE_FT_DATA )
    {
        if ( DataSize < offsetof(SCHAT_FT_DATA_HEADER, data) )
            return SCHAT_ERROR_CORRUPTED_DATA;
        return onData(Session, (PSCHAT_FT_DATA_HEADER)Data, DataSize - (ULONG)offsetof(SCHAT_FT_DATA_HEADER, data));
    }

    if ( bh->type == MSG_TYPE_FT_END )
    {
        if ( DataSize < sizeof(SCHAT_FT_END_HEADER) )
            return SCHAT_ERROR_CORRUPTED_DATA;
        return onEnd(Session, (PSCHAT_FT_END_HEADER)Data);
    }

    // FT_ANSWER, FT_RESULT, FT_CANCEL
    if ( DataSize < sizeof(SCHAT_FT_STATUS_HEADER) )
        return SCHAT_ERROR_CORRUPTED_DATA;

    if ( bh->type == MSG_TYPE_FT_ANSWER )
        return onAnswer(Session, (PSCHAT_FT_STATUS_HEADER)Data);
    if ( bh->type == MSG_TYPE_FT_RESULT )
        return onResult(Session, (PSCHAT_FT_STATUS_HEADER)Data);
    if ( bh->type == MSG_TYPE_FT_CANCEL )
        return onCancel(Session, (PSCHAT_FT_STATUS_HEADER)Data);

    return SCHAT_ERROR_UNKNOWN_DATA;
}

void FileTransfer_teardown(
    _Inout_ PPEER_SESSION Session
)
{
    PFT_TRANSFER ft = &Session->Ft;
    HANDLE thread = NULL;
    BOOL active = FALSE;
    BOOL offered = FALSE;
    CHAR name[MAX_PATH];
    UINT64 size = 0;

    Session->FtMtx.lock();
    active = ( ft->State != FT_STATE_NONE );
    offered = ( active && !ft->Outgoing && ft->State == FT_STATE_OFFERED );
    if ( active && !ft->Outgoing )
        dropTargetFile(ft);
    ft->Cancel = TRUE;
    ft->State = FT_STATE_NONE;
    thread = ft->Thread;
    ft->Thread = NULL;
    strcpy_s(name, MAX_PATH, ft->Name);
    size = ft->Size;
    Session->FtMtx.unlock();

    if ( offered )
        closeFileAcceptDialog();

    if ( active )
    {
        showFileInfo(FT_INFO_LABEL_CANCELED, NULL, size, name, EngineConfig.Nick, TRUE);
        showTransferEnd(SC_IS_FT_LOST);
    }

    // stops before its next block
    if ( thread != NULL )
    {
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
    }
}