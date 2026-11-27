#include "../net/sock.h" // before windows.h !!!

#include <strsafe.h>
#include <string>

#include "filetransfer.h"

#include "../dbg.h"
#include "../values.h"
#include "../schannel/TlsSock.h"
#include "../files/Files.h"
#include "../utils/StringUtil.h"
#include "MessageHandler.h"
#include "../gui/StringPool.h"



void initFTObject(
    _Out_ PFT_OBJECTS obj
)
{
    ZeroMemory(obj, sizeof(*obj));
}

void showSentFileInfo(
    _In_ const char* label,
    _In_opt_ uint8_t* sha256,
    _In_ size_t size,
    _In_ const char* base_name,
    _In_ size_t base_name_ln,
    _In_ const char* name,
    _In_ bool self
)
{
    char sHash[SHA256_STRING_BUFFER_LN];
    if ( sha256 != NULL )
        hashToString(sha256, SHA256_BYTES_LN, sHash, SHA256_STRING_BUFFER_LN);
    
    size_t msgd_ln = 52 + SHA256_STRING_LN + base_name_ln + (2*strlen(label));
    char* msgd = new char[msgd_ln];

    if ( sha256 != NULL )
        StringCchPrintfA(msgd, msgd_ln, "[%s]\r\nfile: %s\r\nsize: 0x%zx\r\nhash: %s\r\n[\\%s]\r\n", label, base_name, size, sHash, label);
    else
        StringCchPrintfA(msgd, msgd_ln, "[%s]\r\nfile: %s\r\n[\\%s]\r\n", label, base_name, label); 
    
    showMessages(name, msgd, self);
    delete[] msgd;
}

void sendReceivedFileInfo(
    _In_ bool success,
    _In_ const char* path, 
    _In_ const char* label,
    _In_ const char* name,
    _In_ bool self,
    _In_ PTLS_CHANNEL Channel,
    _In_ PPEER_SESSION Session
)
{
    uint8_t hash[SHA256_BYTES_LN];
    char sHash[SHA256_STRING_BUFFER_LN];
    if ( success )
    {
        int s = sha256File(path, hash, SHA256_BYTES_LN);
        if ( s != 0 )
        {
            logger.logError(loggerId, s, "Calculating hash failed!\n");
            showInfoStatus("ERROR: Calculating hash failed!\n");
            return;
        }
        hashToString(hash, SHA256_BYTES_LN, sHash, SHA256_STRING_BUFFER_LN);
    }

    const char* base_name = NULL;
    size_t base_name_ln = getBaseName(path, strlen(path), &base_name);

    size_t msgd_ln = 24+SHA256_STRING_BUFFER_LN + base_name_ln + (2*strlen(label));
    char* msgd = (char*)malloc(msgd_ln);
    if ( msgd == NULL )
    {
        logger.logError(loggerId, SCHAT_ERROR_NO_MEMORY, "malloc message failed\n");
        return;
    }
    if ( success )
        sprintf_s(msgd, msgd_ln, "[%s]\r\nfile: %s\r\nhash: %s\r\n[\\%s]", label, base_name, sHash, label); 
    else
        sprintf_s(msgd, msgd_ln, "[%s]\r\nfile: %s\r\n[\\%s]", label, base_name, label); 

    showMessages(name, msgd, self);

    // UTF-8 on the wire
    char* text = StringUtil::ansiToUtf8(msgd);
    free(msgd);
    if ( text == NULL )
    {
        logger.logError(loggerId, SCHAT_ERROR_NO_MEMORY, "converting message failed\n");
        return;
    }
    size_t textLn = strlen(text);
    size_t msgb_size = sizeof(SCHAT_MESSAGE_HEADER) + textLn;

    PSCHAT_MESSAGE_HEADER message = (PSCHAT_MESSAGE_HEADER)malloc(msgb_size);
    if ( message == NULL )
    {
        logger.logError(loggerId, SCHAT_ERROR_NO_MEMORY, "malloc message failed\n");
        free(text);
        return;
    }
    ZeroMemory(message, msgb_size);
    initBaseHeader(&message->bh, MSG_TYPE_TEXT, (uint32_t)msgb_size, Session->LocalId, Session->PeerId);
    message->bh.flags = MSG_FLAG_STOP;
    message->data_ln = (uint32_t)textLn;
    memcpy(message->data, text, textLn);
    free(text);

    // showMessages(msg, TRUE);
    int n = TlsChannel_send(Channel, message, (ULONG)msgb_size);
    if ( n != 0 )
    {
        logger.logError(loggerId, n, "error sending data\n");
        //showInfoStatus("error sending data");
    }

    free(message);
}

int sendAcceptedFileInfo(
    _In_ bool Accepted,
    _In_ const char* name,
    _In_ const char* path,
    _In_ size_t path_ln,
    _In_ PTLS_CHANNEL Channel,
    _In_ PPEER_SESSION Session
)
{
    int s = 0;
    
    const char* base_name = NULL;
    size_t base_name_ln = getBaseName(path, path_ln, &base_name);

    size_t msgb_size = sizeof(SCHAT_FILE_STATUS_HEADER) + base_name_ln;
    ULONG flag = Accepted ? MSG_FLAG_ACCEPT : MSG_FLAG_CANCEL;

    PSCHAT_FILE_STATUS_HEADER message = (PSCHAT_FILE_STATUS_HEADER)malloc(msgb_size);
    if ( message == NULL )
    {
        s = SCHAT_ERROR_NO_MEMORY;
        logger.logError(loggerId, s, "malloc message failed\n");
        return s;
    }
    ZeroMemory(message, msgb_size);
    initBaseHeader(&message->bh, MSG_TYPE_FT_STATUS, (uint32_t)msgb_size, Session->LocalId, Session->PeerId);
    message->bh.flags = MSG_FLAG_STOP | flag;
    message->base_name_ln = (uint32_t)base_name_ln;
    memcpy(message->base_name, base_name, base_name_ln); // strcpy_s aborts due to wrong checks
    message->base_name[base_name_ln] = 0;
    strcpy_s(message->name, MAX_NAME_LN, name);
    message->name[MAX_NAME_LN-1] = 0;

    if ( !Accepted )
    {
        showSentFileInfo(
            FT_INFO_LABEL_CANCELED,
            NULL,
            0,
            base_name,
            base_name_ln,
            name,
            true
        );
    }

    s = TlsChannel_send(Channel, message, (ULONG)msgb_size);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "error sending data\n");
        //showInfoStatus("error sending data");
    }

    free(message);

    return s;
}

int saveFile(
    _In_ FILE* File, 
    _In_ size_t* FileWritten,
    _In_ uint8_t* buffer, 
    _In_ size_t buffer_ln
)
{
    int s = 0;

    if ( !File )
        return SCHAT_ERROR_WRITE_FILE;

    size_t bWritten = fwrite(buffer, 1, buffer_ln, File);
    if ( bWritten != buffer_ln )
    {
        s = SCHAT_ERROR_WRITE_FILE;
        logger.logError(loggerId, s, "writing file failed\n");
        return s;
    }
    (*FileWritten) += bWritten;
    
    return s;
}

ULONG WINAPI recvFTDataThread(
    LPVOID lpParam
)
{
    int s = 0;
    int answer = IDNO;
    PFT_RECEIVE_THREAD_DATA rtd = (PFT_RECEIVE_THREAD_DATA)(lpParam);

    uint8_t other_ft_cert_hash[SHA256_BYTES_LN];
    
    const char* base_name = NULL;
    PFT_ACCEPT_REQUEST acceptRequest = NULL;
    
    SOCKADDR_STORAGE raddr;
    socklen_t raddr_ln;
    PBYTE handshakeBuffer = NULL;
    PTLS_CHANNEL channel = rtd->Channel;
    PPEER_SESSION session = rtd->Session;

    handshakeBuffer = (PBYTE)HeapAlloc(GetProcessHeap(), 0, IO_BUFFER_SIZE);
    if ( handshakeBuffer == NULL )
    {
        s = SCHAT_ERROR_NO_MEMORY;
        logger.logError(loggerId, s, "allocate handshake buffer failed!\n");
        goto clean;
    }

    ZeroMemory(other_ft_cert_hash, SHA256_BYTES_LN);

    // accept new ft socket connection
    if ( rtd->type == ENGINE_TYPE_SERVER )
    {
        // accept blocking receive thread
        s = acceptTLSSocket(
                ListenSocket, 
                &channel->Socket, 
                &channel->Context, 
                &hServerCreds, 
                handshakeBuffer, 
                IO_BUFFER_SIZE,
                other_ft_cert_hash,
                &raddr,
                &raddr_ln
            );
        if ( s != 0 )
            goto clean;
#ifdef DEBUG_PRINT
        logger.logInfo(loggerId, 0, "FT Accepted\n");
#endif
    }
    // or connect to an accepting socket
    else if ( rtd->type == ENGINE_TYPE_CLIENT )
    {
        s = connectTLSSocket(
                session->Ip, 
                session->Port, 
                session->Family, 
                &channel->Socket, 
                &channel->Context, 
                &hClientCreds,
                other_ft_cert_hash
            );
        if ( s != 0 )
        {
            goto clean;
        }
#ifdef DEBUG_PRINT
        logger.logInfo(loggerId, 0, "FT Connected\n");
#endif
    }

    // compare ft certificate hash to main connection certificate
    if ( memcmp(session->CertHash, other_ft_cert_hash, CERT_HASH_BYTES_LN) != 0 )
    {
        s = SCHAT_ERROR_FT_CERT_MISSMATCH;
        logger.logError(loggerId, s, "SCHAT_ERROR_FT_CERT_MISSMATCH\n");
        goto clean;
    }

    s = TlsChannel_setup(channel, FALSE);
    if ( s != 0 )
        goto clean;

    //
    // ask the user on the GUI thread : accept file ?

    getBaseName(rtd->ftd->path, rtd->ftd->path_ln, &base_name);
    acceptRequest = postFileAcceptRequest(base_name);
    if ( acceptRequest != NULL )
    {
        // a cancel answers the request too, see requestFileReceiveCancel
        session->FtMtx.lock();
        session->FtRecvAcceptRequest = acceptRequest;
        // canceled before the request was registered
        if ( !session->FtRecv.running )
        {
            answerFileAcceptRequest(acceptRequest, FT_ACCEPT_STOPPED);
            closeFileAcceptDialog();
        }
        session->FtMtx.unlock();

        WaitForSingleObject(acceptRequest->AnswerEvent, INFINITE);
        answer = acceptRequest->Answer;

        session->FtMtx.lock();
        session->FtRecvAcceptRequest = NULL;
        session->FtMtx.unlock();
        releaseFileAcceptRequest(acceptRequest);
    }

    if ( answer == FT_ACCEPT_STOPPED )
    {
        s = SCHAT_ERROR_FT_CANCELED;
        goto clean;
    }

    s = sendAcceptedFileInfo(
        answer == IDYES,
        rtd->name,
        rtd->ftd->path,
        rtd->ftd->path_ln,
        channel,
        session
    );
    
    if ( answer != IDYES || s != 0 )
    {
        s = SCHAT_ERROR_FT_NOT_ACCEPTED;
        goto clean;
    }
    showInfoStatus(SC_IS_FT_ACCEPTED);


    //
    // enter receiving loop
    //

    togglePBar(TRUE);
    toggleFileBtn(FILE_TRANSFER_STATUS::ACTIVE);

    *(rtd->running) = TRUE;
    s = receiveSChannelData(
            channel->Socket, 
            &hServerCreds, 
            &hClientCreds, 
            &channel->Context, 
            session, 
            channel->ReceiveBuffer, 
            channel->ReceiveBufferSize, 
            rtd->type,
            rtd->running
        );
    if ( s != 0 )
        goto clean;

clean:
    // Always clean up here: the receive loop may never have been entered, or it may have
    // been stopped by a cancel. Does nothing, if the MessageHandler cleaned up already.
    cleanFileReceive(session, false, GetCurrentThreadId());

    // after the cleanup's status, so it stays visible
    if ( s == SCHAT_ERROR_FT_NOT_ACCEPTED )
        showInfoStatus(SC_IS_FT_REJECTED);

    if ( handshakeBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, handshakeBuffer);

    return s;
}

int disconnectFTRecvSocket(
    _Inout_ PTLS_CHANNEL Channel,
    _In_ PCredHandle Creds,
    _In_ INT type
)
{
    int s = 0;
#ifdef DEBUG_PRINT
        logger.logInfo(loggerId, 0, "disconnectFTRecvSocket\n");
#endif
    
    s = TlsChannel_disconnect(Channel, Creds, type);
    
    if ( s == SEC_E_OK )
    {
        logger.logInfo(loggerId, 0, "SUCCESS: FT Socket terminated\n");
    }
    else
    {
        logger.logError(loggerId, s, "Disconnecting from server\n");
    }
    
    return s;
}
