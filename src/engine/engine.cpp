#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h> // before windows.h !!!
#include <windows.h>
#include <WINIOCTL.H>
#include <Ws2tcpip.h>
#include <strsafe.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <mutex>
#include <string>

#include "../dbg.h"
#include "../warnings.h"
#include "../version.h"
#include "../crypto/windows/HasherCNG.h"
#include "engine.h"
#include "../schannel/common.h"
#include "../schannel/TlsSock.h"
#include "../crypto/windows/HasherCNG.h"
#include "../files/Files.h"
#include "filetransfer.h"
#include "MessageHandler.h"
#include "../gui/StringPool.h"



static SOCKET ConnectSocket = INVALID_SOCKET;
SOCKET ListenSocket = INVALID_SOCKET;

char target_ip[MAX_IP_STR_LN] = {0};
//static char* connected_ip = NULL;
//static char* connected_port = NULL;
char target_port[MAX_PORT_STR_LN] = {0};
ADDRESS_FAMILY family = AF_UNSPEC;
const char* nick = NULL;
char other_name[MAX_NAME_LN];
uint8_t other_cert_hash[CERT_HASH_BYTES_LN];
static int engine_type = ENGINE_TYPE_NONE;
static const char* log_dir = NULL;
const char* cert_dir = NULL;
const char* file_dir = NULL;

int last_type = 0;

static UCHAR gBuffer[IO_BUFFER_SIZE];

FT_SEND_OBJECTS ft_send_obj;
FT_RECV_OBJECTS ft_recv_obj;
std::mutex ft_send_mtx; // initialization problem, when in FT_SOBJECTS

PSecurityFunctionTable g_pSSPI;

// certs will contain a handle to their cert store
HCERTSTORE hMyCertStore = NULL; 
//BOOL fContextInitialized = false; //
CredHandle hClientCreds; //
CredHandle hServerCreds;
CtxtHandle hContext; //
//BOOL cCredsInitialized = false;
//BOOL sCredsInitialized = false; //

SecPkgContext_StreamSizes Sizes; //
PBYTE SendBuffer = NULL;
ULONG SendBufferSize = 0;
PBYTE ReceiveBuffer = NULL;
ULONG ReceiveBufferSize = 0;

BOOL fClientAuth = true;

static BOOL wsaStarted = false;
//static BOOL logInitialized = false;
static BOOL receiving = false;
static BOOL listening = false;

#include "../guiBridge.h"



void closeLog();
int handleConnection(char* msg, uint32_t msg_len);
int sendMessages(char* buffer, uint32_t size);

ULONG WINAPI sendDataThread(
    LPVOID lpParam
);
int cleanFtSendConnection(
    SOCKET* Socket,
    PCtxtHandle Context,
    int Type
);

void initObjects();
void initFTObject(
    _Out_ PFT_OBJECTS obj
);



void initObjects()
{
    ZeroMemory(&hContext, sizeof(hContext));
    ZeroMemory(&hClientCreds, sizeof(hClientCreds));
    ZeroMemory(&hServerCreds, sizeof(hServerCreds));
    initFTObject(&ft_send_obj);
    initFTObject(&ft_recv_obj);
}

int initClient(
    char* Ip, 
    char* Port,
    ADDRESS_FAMILY Family,
    char* CertName
)
{
    int s = 0;
    PADDRINFOA addr_info = NULL;
    u_long iMode = 1;

    StringCbPrintfA(target_ip, sizeof(target_ip), "%s", Ip);
    StringCbPrintfA(target_port, sizeof(target_port), "%s", Port);
    family = Family;

    //initLog("client");
    logger.logInfo(loggerId, 0, "initClient\n");
    logger.logInfo(loggerId, 0, "  ip: %s\n", Ip);
    logger.logInfo(loggerId, 0, "  port: %s\n", Port);
    logger.logInfo(loggerId, 0, "  family: %u\n", family);
    logger.logInfo(loggerId, 0, "  cert: %s\n", CertName);
    //logger.logInfo(loggerId, 0, " - dp level: %u\n", DEBUG_PRINT);

    if ( Ip == NULL || strlen(Ip) == 0 )
    {
        s = SCHAT_ERROR_NO_IP;
        logger.logError(loggerId, s, "No ip!\n");
        return s;
    }

    if ( family != AF_INET && family != AF_INET6 )
    {
        s = SCHAT_ERROR_WRONG_IPV;
        logger.logError(loggerId, s, "Wrong ip version!\n");
        return s;
    }

    if ( Port == NULL || strlen(Port) == 0 )
    {
        s = SCHAT_ERROR_NO_PORT;
        logger.logError(loggerId, s, "No port!\n");
        return s;
    }

    if ( CertName == NULL || strlen(CertName) == 0 )
    {
        s = SCHAT_ERROR_NO_CERT;
        logger.logError(loggerId, s, "No cert name!\n");
        return s;
    }

    initObjects();
    
    if ( !initSecurityInterface() )
    {
        s = SCHAT_ERROR_INIT_SEC_INTERFACE;
        logger.logError(loggerId, s, "initializing the security library failed\n");
        goto clean;
    }

    //printSecPackages(out);

    s = CreateCredentials(
            CertName, 
            &hClientCreds, 
            SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO,
            SECPKG_CRED_OUTBOUND
    );
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "creating credentials failed\n");
        s = SCHAT_ERROR_CREATE_CREDENTIALS;
        goto clean;
    }

    s = connectTLSSocket(
            Ip, 
            Port, 
            family, 
            &ConnectSocket, 
            &hContext, 
            &hClientCreds,
            other_cert_hash
        );
    if ( s != 0 )
        goto clean;
    wsaStarted = true;
    
    char hash[CERT_HASH_STRING_BUFFER_LN];
    hashToString(other_cert_hash, CERT_HASH_BYTES_LN, hash, CERT_HASH_STRING_BUFFER_LN);
    showCertSha(hash);

    s = readStreamEncryptionProperties(&Sizes, &hContext);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "readStreamEncryptionProperties failed!\n");
        s = SCHAT_ERROR_GET_SIZES;
        goto clean;
    }

    s = allocateBuffer(&Sizes, &SendBuffer, &SendBufferSize);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate SendBuffer failed!\n");
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }
    s = allocateBuffer(&Sizes, &ReceiveBuffer, &ReceiveBufferSize);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate ReceiveBuffer failed!\n");
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }

    // unblock socket
    s = ioctlsocket(ConnectSocket, FIONBIO, &iMode);
    if ( s != 0 )
    {
        logger.logError(loggerId, getLastSError(), "ioctlsocket failed!\n");
        s = SCHAT_ERROR_IOCTL_SOCKET;
        goto clean;
    }

    engine_type = ENGINE_TYPE_CLIENT;

clean:
    if ( addr_info != NULL )
        freeaddrinfo(addr_info);
    
    if ( s != 0 )
    {
        cleanClient();
    }

    return s;
}

int initServer(
    char* Ip, 
    char* Port,
    ADDRESS_FAMILY Family,
    char* CertName
)
{
    int s = 0;
    //target_ip = ip;
    //target_port = port;
    family = Family;
    int iOptval = 1;
    
    PADDRINFOA addr_info = NULL;
    
    //initLog("server");
    logger.logInfo(loggerId, 0, "initServer\n");
    logger.logInfo(loggerId, 0, "  ip: %s\n", Ip);
    logger.logInfo(loggerId, 0, "  port: %s\n", Port);
    logger.logInfo(loggerId, 0, "  family: %u\n", family);
    logger.logInfo(loggerId, 0, "  cert: %s\n", CertName);

    // may be empty for servers
    if ( Ip != NULL && Ip[0] == 0 )
    {
        Ip = NULL;
    }

    if ( family != AF_INET && family != AF_INET6 )
    {
        s = SCHAT_ERROR_WRONG_IPV;
        logger.logError(loggerId, s, "Wrong ip version!\n");
        return s;
    }

    if ( Port == NULL || strlen(Port) == 0 )
    {
        s = SCHAT_ERROR_NO_PORT;
        logger.logError(loggerId, s, "No port!\n");
        return s;
    }

    if ( CertName == NULL || strlen(CertName) == 0 )
    {
        s = SCHAT_ERROR_NO_CERT;
        logger.logError(loggerId, s, "No cert name!\n");
        return s;
    }
    
    initObjects();
    
    if ( !initSecurityInterface() )
    {
        s = SCHAT_ERROR_INIT_SEC_INTERFACE;
        logger.logError(loggerId, s, "initializing the security library failed!\n");
        goto clean;
    }

    // Create credentials.
    s = CreateCredentials(
        CertName, 
        &hServerCreds, 
        SCH_USE_STRONG_CRYPTO, 
        SECPKG_CRED_INBOUND
    );
    if ( s != 0 )
    {
        s = SCHAT_ERROR_CREATE_CREDENTIALS;
        logger.logError(loggerId, s, "creating credentials failed\n");
        goto clean;
    }
    //sCredsInitialized = true;

    logger.logInfo(loggerId, 0, "initConnection\n");
    s = initConnection(&addr_info, family, Ip, Port, &ListenSocket, AI_PASSIVE);
    if ( s != 0 )
    {
        s = SCHAT_ERROR_INIT_CONNECTION;
        logger.logError(loggerId, s, "initConnection failed\n");
        goto clean;
    }
    wsaStarted = true;
    
    logger.logInfo(loggerId, 0, "connection initialized\n");
    
    s = setsockopt(ListenSocket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char*)&iOptval, sizeof(iOptval));
    if ( s == SOCKET_ERROR)
    {
        printf("setsockopt for SO_EXCLUSIVEADDRUSE failed with error: 0x%x\n", WSAGetLastError());
        return -1;
    }

    logger.logInfo(loggerId, 0, "bind\n");
    // Setup the TCP listening socket
    errno = 0;
    s = bind(ListenSocket, addr_info->ai_addr, (int)addr_info->ai_addrlen);
    if ( s == SOCKET_ERROR )
    {
        logger.logError(loggerId, getLastSError(), "bind failed\n");
        s = SCHAT_ERROR_BIND;
        goto clean;
    }
    logger.logInfo(loggerId, 0, "socket bound\n");

    freeaddrinfo(addr_info);
    addr_info = NULL;

    errno = 0;
    s = listen(ListenSocket, MAX_CONN);
    if ( s == SOCKET_ERROR )
    {
        logger.logError(loggerId, getLastSError(), "listen failed\n");
        s = SCHAT_ERROR_LISTEN;
        goto clean;
    }
    logger.logInfo(loggerId, 0, "listening\n");

    engine_type = ENGINE_TYPE_SERVER;

clean:
    if ( addr_info != NULL )
        freeaddrinfo(addr_info);
    
    if ( s != 0 )
    {
        cleanClient();
    }

    return s;
}

int client_handleConnections(char* Msg, uint32_t MsgLen)
{
    int s = 0;
    listening = true;
    while ( listening )
    {
        s = handleConnection(Msg, MsgLen);
        logger.logInfo(loggerId, 0, "\n\n");
    }

    return s;
}

int handleConnection(
    char* Msg, 
    uint32_t MsgLen
)
{
    int s = 0;
    int i;

    u_long iMode = 1;
    SOCKADDR_STORAGE raddr = { 0 };
    socklen_t raddr_ln = 0;
    PSOCKADDR addr4 = NULL;
    PSOCKADDR_IN6 addr6 = NULL;
    uint16_t port = 0;
    
    s = acceptTLSSocket(
            ListenSocket, 
            &ConnectSocket, 
            &hContext, 
            &hServerCreds, 
            gBuffer, 
            sizeof(gBuffer),
            other_cert_hash,
            &raddr,
            &raddr_ln
        );
    if ( s != 0 )
        goto clean;
    
    //
    // fill target ip and port for possible file transfers

    if ( raddr.ss_family == AF_INET )
    {
        if ( raddr_ln < sizeof(SOCKADDR) )
            goto clean;
        addr4 = (PSOCKADDR)&raddr;
            
        port = ntohs( MAKE_UINT16(&addr4->sa_data[0]) );
        StringCbPrintfA(target_port, sizeof(target_port), "%u", port);
            
        char* ip_str = target_ip;
        size_t rest_size = sizeof(target_ip);
        StringCbPrintfExA(ip_str, rest_size, &ip_str, &rest_size, 0, "%u", (uint8_t)addr4->sa_data[2]);
        for ( i=3; i<6; i++ )
            StringCbPrintfExA(ip_str, rest_size, &ip_str, &rest_size, 0, ".%u", (uint8_t)addr4->sa_data[i]);
    }
    else
    {
        if ( raddr_ln < sizeof(SOCKADDR_IN6) )
            goto clean;

        addr6 = (PSOCKADDR_IN6)&raddr;

        port = ntohs( addr6->sin6_port );
        StringCbPrintfA(target_port, sizeof(target_port), "%u", port);
            
        char* ip_str = target_ip;
        size_t rest_size = sizeof(target_ip);

        StringCbPrintfExA(ip_str, rest_size, &ip_str, &rest_size, 0, "%x", ntohs(addr6->sin6_addr.u.Word[0]));
        for ( i=1; i<8; i++ )
            StringCbPrintfExA(ip_str, rest_size, &ip_str, &rest_size, 0, ":%x", ntohs(addr6->sin6_addr.u.Word[i]));
    }

    //
    // show cert hash

#ifdef GUI
    char hash[CERT_HASH_STRING_BUFFER_LN];
    hashToString(other_cert_hash, CERT_HASH_BYTES_LN, hash, CERT_HASH_STRING_BUFFER_LN);
    showCertSha(hash);
#endif

    s = readStreamEncryptionProperties(&Sizes, &hContext);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "readStreamEncryptionProperties failed!\n");
        s = SCHAT_ERROR_GET_SIZES;
        goto clean;
    }

    s = allocateBuffer(&Sizes, &SendBuffer, &SendBufferSize);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate SendBuffer failed!\n");
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }
    s = allocateBuffer(&Sizes, &ReceiveBuffer, &ReceiveBufferSize);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate ReceiveBuffer failed!\n");
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }

    // unblock socket
    s = ioctlsocket(ConnectSocket, FIONBIO, &iMode);
    if ( s != 0 )
    {
        logger.logError(loggerId, getLastSError(), "ioctlsocket failed\n");
        s = SCHAT_ERROR_IOCTL_SOCKET;
        goto clean;
    }

#ifdef GUI
    showConnStatus("Connected");
    changeIcon(CONNECTION_STATUS::CONNECTED);
#endif

    // Receive until interrupted
    s = receiveMessages(
            Msg, 
            MsgLen,
            &raddr,
            raddr_ln
        );
#ifdef GUI
    showConnStatus("Disonnected");
    if ( listening )
        changeIcon(CONNECTION_STATUS::LISTENING);
#endif
    if ( s != 0 )
    {
        logger.logError(loggerId, getLastSError(), "receiveMessages failed\n");
        s = SCHAT_ERROR_RECEIVE_MESSAGES;
        goto clean;
    }

clean:
    client_cancelFileTransfer();

    s = Disconnect(&ConnectSocket, &hServerCreds, &hContext, ENGINE_TYPE_SERVER);

    if ( s != SEC_E_OK )
    {
        logger.logError(loggerId, s, "Disconnecting from client\n");
    }
    
    // closed by Disconect for sure
    //closeSocket(&ConnectSocket);

    if ( SendBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, SendBuffer);
    SendBuffer = NULL;

    if ( ReceiveBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, ReceiveBuffer);
    ReceiveBuffer = NULL;

    last_type = 0;

//#ifdef GUI
//    showCertSha("");
//#endif

    return s;
}

#define LOG_HEADER_SIZE (0x100)
int receiveMessages(
    char* Msg, 
    uint32_t MsgLen,
    SOCKADDR_STORAGE* RAddr,
    socklen_t RAddrLn
)
{
    (void)Msg;
    (void)MsgLen;
    int s = 0;
    SYSTEMTIME sts;
    GetLocalTime(&sts);
    logger.logInfo(
        loggerId, 0,
        "\n\nreceive started: %02u.%02u.%04u %02u:%02u:%02u\n---------------------------------------\n",
        sts.wDay, sts.wMonth, sts.wYear, 
        sts.wHour, sts.wMinute, sts.wSecond
    );
    
    char header[LOG_HEADER_SIZE];
    int offset = 0;

    if ( RAddrLn > 0 )
    {
        PSOCKADDR addr4 = NULL;
        PSOCKADDR_IN6 addr6 = NULL;
        uint16_t port;
        if ( RAddr->ss_family == AF_INET && RAddrLn >= sizeof(SOCKADDR) )
        {
            addr4 = (PSOCKADDR)RAddr;
            port = ntohs( MAKE_UINT16(&addr4->sa_data[0]) );
            offset += sprintf_s(&header[offset], LOG_HEADER_SIZE-offset, "ip: %u.%u.%u.%u\r\n", (uint8_t)addr4->sa_data[2], (uint8_t)addr4->sa_data[3], (uint8_t)addr4->sa_data[4], (uint8_t)addr4->sa_data[5]);
            offset += sprintf_s(&header[offset], LOG_HEADER_SIZE-offset, "port: 0x%x (%u)\r\n", port, port);
        }
        else if ( RAddrLn >= sizeof(SOCKADDR_IN6) )
        {
            addr6 = (PSOCKADDR_IN6)RAddr;
#ifdef _WIN32
            offset += sprintf_s(&header[offset], LOG_HEADER_SIZE-offset, "ip: %x:%x:%x:%x:%x:%x:%x:%x\r\n", 
            ntohs(addr6->sin6_addr.u.Word[0]), ntohs(addr6->sin6_addr.u.Word[1]), ntohs(addr6->sin6_addr.u.Word[2]), ntohs(addr6->sin6_addr.u.Word[3]), ntohs(addr6->sin6_addr.u.Word[4]), ntohs(addr6->sin6_addr.u.Word[5]), ntohs(addr6->sin6_addr.u.Word[6]), ntohs(addr6->sin6_addr.u.Word[7]));
#else
            offset += sprintf_s(&header[offset], LOG_HEADER_SIZE-offset, "ip: %x:%x:%x:%x:%x:%x:%x:%x\r\n", 
            ntohs(addr6->ssin6_addr.s6_addr16[0]), ntohs(addr6->ssin6_addr.s6_addr16[1]), ntohs(addr6->ssin6_addr.s6_addr16[2]), ntohs(addr6->ssin6_addr.s6_addr16[3]), ntohs(addr6->ssin6_addr.s6_addr16[4]), ntohs(addr6->ssin6_addr.s6_addr16[5]), ntohs(addr6->ssin6_addr.s6_addr16[6]), ntohs(addr6->ssin6_addr.s6_addr16[7]));
#endif
            offset += sprintf_s(&header[offset], LOG_HEADER_SIZE-offset, "port: 0x%x (%u)\r\n", ntohs(addr6->sin6_port), ntohs(addr6->sin6_port));
        }
    }
    sprintf_s(&header[offset], LOG_HEADER_SIZE-offset, 
        "connected\r\n"
        "\r\n"
        "--------------------- %02u.%02u.%04u %02u:%02u:%02u --------------------------\r\n\r\n", 
        sts.wDay, sts.wMonth, sts.wYear, sts.wHour, sts.wMinute, sts.wSecond);
    header[LOG_HEADER_SIZE-1] = 0;
    showMessages(header, MSG_TYPE_INFO);

    if ( engine_type == ENGINE_TYPE_NONE )
    {
        s = SCHAT_ERROR_NOT_INITIALIZED;
        logger.logError(loggerId, s, "Not initialized yet.");
        return s;
    }

    //PCredHandle creds = (engine_type == ENGINE_TYPE_CLIENT)
    //    ? &hClientCreds
    //    : &hServerCreds;

    PCredHandle sCreds = NULL;
    PCredHandle cCreds = NULL;
    if ( engine_type == ENGINE_TYPE_CLIENT )
    {
        sCreds = &hServerCreds;
        cCreds = &hClientCreds;
    }
    else
    {
        sCreds = &hClientCreds;
        cCreds = &hServerCreds;
    }

    receiving = true;
    s = receiveSChannelData(
        ConnectSocket, 
        sCreds, 
        cCreds, 
        &hContext, 
        &Sizes, 
        ReceiveBuffer, 
        ReceiveBufferSize,
        engine_type,
        &receiving
    );

    logger.logInfo(loggerId, 0, "Receiving stopped: 0x%x\n", s);

    GetLocalTime(&sts);
    logger.logInfo(
        loggerId, 0,
        "---------------------------------------\nconnection stopped: %02u.%02u.%04u %02u:%02u:%02u\n\n",
        sts.wDay, sts.wMonth, sts.wYear, 
        sts.wHour, sts.wMinute, sts.wSecond
    );
    sprintf_s(
        header, LOG_HEADER_SIZE, 
        "\r\n--------------------- %02u.%02u.%04u %02u:%02u:%02u --------------------------\r\n"
        "\r\n"
        "disconnected\r\n\r\n", 
        sts.wDay, sts.wMonth, sts.wYear, sts.wHour, sts.wMinute, sts.wSecond
    );
    header[LOG_HEADER_SIZE-1] = 0;
    showMessages(header, MSG_TYPE_INFO);
    

    return s;
}
#undef LOG_HEADER_SIZE

#ifndef GUI
int sendMessages(
    char* buffer, 
    uint32_t size
)
{
    int s = 0;
    while ( 1 )
    {
        ZeroMemory(buffer, size);
        
        printf("Type a message:\n");
        fgets((char*)buffer, size, stdin);
        ULONG to_write = (ULONG)strlen((char*)buffer);
        if ( to_write >= size )
        {
            to_write = size-1;
        }
        if ( to_write > 0 && buffer[to_write-1] == '\n' )
        {
            to_write--;
        }
        if ( buffer[0] == 'q' )
        {
            printf("Quitting!\n");
            break;
        }
        buffer[to_write] = 0;

        s = sendMessage(buffer, to_write+1);
        if ( s != 0 )
            break;
    }

    return s;
}
#endif

int client_sendMessage(
    char* Msg, 
    uint32_t MsgLen
)
{
    int s = 0;

    //if ( !logInitialized )
    //    initLog(REL_NAME);

    if ( ConnectSocket == INVALID_SOCKET )
    {
        s = SCHAT_ERROR_INVALID_SOCKET;
        logger.logError(loggerId, s, "ConnectSocket invalid\n");
        return s;
    }
    //uint32_t max_data_size = Sizes.cbMaximumMessage - sizeof(MESSAGE_HEADER);
    uint32_t cbMessage = sizeof(SCHAT_MESSAGE_HEADER) + MsgLen;
    if ( cbMessage >= Sizes.cbMaximumMessage )
    {
        s = SCHAT_ERROR_MESSAGE_TOO_BIG;
        logger.logError(loggerId, s, "msg too big\n");
        return s;
    }
    
    PSCHAT_MESSAGE_HEADER message = (PSCHAT_MESSAGE_HEADER)(SendBuffer + Sizes.cbHeader);
    ZeroMemory(message, sizeof(SCHAT_MESSAGE_HEADER));
    message->bh.size = cbMessage;
    message->bh.type = MSG_TYPE_TEXT;
    strcpy_s(message->name, MAX_NAME_LN, nick);
    message->name[MAX_NAME_LN-1] = 0;
    memcpy(message->data, Msg, MsgLen);
    message->data[MsgLen] = 0;
    message->data_ln = MsgLen;

    // show message to myself
    showMessages(message, TRUE);
#ifdef DEBUG_PRINT_MESSAGE
    logger.logInfo(loggerId, 0, "you: %s\n", message->data);
#endif

    // send to recipient
    int n = sendSChannelData(
        (PUCHAR)message, 
        (ULONG)message->bh.size, 
        ConnectSocket, 
        &hContext,
        &Sizes,
        SendBuffer,
        SendBufferSize
    );
    if ( n != 0 )
    {
        logger.logError(loggerId, n, "error sending data\n");
    }
    return n;
}


int client_sendFile(
    char* Path, 
    uint32_t PathLen,
    char* Ip, 
    char* Port,
    ADDRESS_FAMILY Family
)
{
    // Currently not supporting sending and receiving files at once.
    // Would be possible though with layout changes in gui.

    ft_send_mtx.lock();
    if ( ft_send_obj.flags&FT_FLAG_ACTIVE || ft_recv_obj.flags&FT_FLAG_ACTIVE )
    {
        ft_send_mtx.unlock();
        return SCHAT_ERROR_MAX_FT;
    }
    initFTObject(&ft_send_obj);
    ft_send_obj.flags |= FT_FLAG_ACTIVE;
    ft_send_mtx.unlock();
    
    uint32_t cbMessage = 0;
    int s = 0;
    PSCHAT_FILE_INFO_HEADER message = NULL;
    size_t file_size;
    CHAR full_path[MAX_PATH];
    CHAR* base_name = NULL;
    ULONG full_path_ln;
    ULONG base_name_ln;
    uint8_t hash[SHA256_BYTES_LN];

    //
    // check status

    if ( ConnectSocket == INVALID_SOCKET )
    {
        s = SCHAT_ERROR_INVALID_SOCKET;
        logger.logError(loggerId, s, "ConnectSocket invalid\n");
        goto clean;
    }
    
    //
    // check params

    //if ( ip == NULL || strlen(ip) == 0 )
    //{
    //    StringCbPrintfA(target_ip, sizeof(target_ip), "%s", ip);
    //    s = SCHAT_ERROR_NO_IP;
    //    logger.logError(loggerId, s, "No ip!\n");
    //    goto clean;
    //}

    //if ( family_ != AF_INET && family_ != AF_INET6 )
    //{
    //    s = SCHAT_ERROR_WRONG_IPV;
    //    logger.logError(loggerId, s, "Wrong ip version!\n");
    //    goto clean;
    //}

    //if ( port == NULL || strlen(port) == 0 )
    //{
    //    s = SCHAT_ERROR_NO_PORT;
    //    logger.logError(loggerId, s, "No port!\n");
    //    goto clean;
    //}
    
    // should be set already
    //StringCbPrintfA(target_ip, sizeof(target_ip), "%s", ip);
    //StringCbPrintfA(target_port, sizeof(target_port), "%s", port);
    //family = family_;


    //
    // fill header

    if ( sizeof(SCHAT_FILE_INFO_HEADER) + PathLen >= Sizes.cbMaximumMessage )
    {
        s = SCHAT_ERROR_PATH_TOO_LONG;
        logger.logError(loggerId, s, "File path too long\n");
        goto clean;
    }

    if ( !fileExists(Path) )
    {
        s = SCHAT_ERROR_FILE_NOT_FOUND;
        logger.logError(loggerId, s, "file not found!\n");
        goto clean;
    }

    file_size = 0;
    s = getFileSize(Path, &file_size);
    if ( s != 0 || file_size == 0 )
    {
        s = SCHAT_ERROR_FILE_SIZE;
        logger.logError(loggerId, s, "getFileSize failed or returned 0\n");
        goto clean;
    }
    
    full_path_ln = GetFullPathNameA(Path, MAX_PATH, full_path, &base_name);
    if ( full_path_ln == 0 || full_path_ln >= MAX_PATH )
    {
        logger.logError(loggerId, GetLastError(), "GetFullPathName failed!\n");
        s = SCHAT_ERROR_FILE_NOT_FOUND;
        goto clean;
    }
    if ( base_name == NULL || base_name[0] == 0 )
    {
        s = SCHAT_ERROR_FILE_NOT_FOUND;
        logger.logError(loggerId, s, "file_name too short!\n");
        goto clean;
    }
    base_name_ln = (ULONG)strlen(base_name);

    s = sha256File(full_path, hash, SHA256_BYTES_LN);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "Calculating hash failed!\n");
        s = SCHAT_ERROR_CALCULATE_HASH;
        goto clean;
    }
    

    //
    // send info header to the other side
    // TODO: move after the call to connect/create a ft socket

    message = (PSCHAT_FILE_INFO_HEADER)(SendBuffer + Sizes.cbHeader);
    ZeroMemory(message, sizeof(SCHAT_FILE_INFO_HEADER));
    cbMessage = sizeof(SCHAT_FILE_INFO_HEADER) + base_name_ln;
    message->bh.size = cbMessage;
    message->bh.type = MSG_TYPE_FILE_INFO;
    if ( ft_send_obj.flags&FT_FLAG_CANCEL )
        message->bh.flags = MSG_FLAG_STOP;
    strcpy_s(message->name, MAX_NAME_LN, nick);
    message->name[MAX_NAME_LN-1] = 0;
    message->file_size = file_size;
    memcpy(message->sha256, hash, SHA256_BYTES_LN);
    message->base_name_ln = base_name_ln;
    memcpy(message->base_name, base_name, base_name_ln); // strcpy_s aborts due to wrong checks
    message->base_name[base_name_ln] = 0;

#ifdef DEBUG_PRINT
    logger.logInfo(loggerId, 0, "sending\nfile_size: 0x%zx\nbase_name: %s (0x%x)\n", message->file_size, message->base_name, message->base_name_ln);
    logger.logInfo(loggerId, 0, "hash: ");
    printBytes(message->sha256, SHA256_BYTES_LN, 0, "");
#endif

    s = sendSChannelData(
        (PUCHAR)message, 
        (ULONG)message->bh.size, 
        ConnectSocket, 
        &hContext,
        &Sizes,
        SendBuffer,
        SendBufferSize
    );
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "error sending data\n");
        goto clean;
    }
    
    // show accepted file to send in chat
    showSentFileInfo(
        FT_INFO_LABEL_SENDING,
        hash,
        file_size,
        base_name,
        base_name_ln,
        nick,
        true
    );


    //
    // create thread to connect/accept new socket and send the file 

    if ( ft_send_obj.thread_id == 0 )
    {
        size_t tp_s = sizeof(FT_SEND_THREAD_DATA)+full_path_ln;
        PFT_SEND_THREAD_DATA tp = (PFT_SEND_THREAD_DATA)malloc(tp_s);
        if ( tp == NULL )
        {
            s = SCHAT_ERROR_NO_MEMORY;
            logger.logError(loggerId, s, "malloc DATA_THREAD_PARAMS failed!\n");
            goto clean;
        }
        tp->file_size = file_size;
        //strcpy_s(tp->path, len, path);
        strcpy_s(tp->ip, MAX_IP_STR_LN, Ip);
        strcpy_s(tp->port, MAX_PORT_STR_LN, Port);
        tp->family = family;
        memcpy(tp->path, full_path, full_path_ln);
        tp->path[full_path_ln] = 0;
        tp->path_ln = full_path_ln;

        ft_send_obj.thread = CreateThread(
                                NULL,      // default security attributes
                                0,         // use default stack size  
                                sendDataThread,    // thread function name
                                tp,     // argument to thread function 
                                CREATE_SUSPENDED,        // use default creation flags 
                                &ft_send_obj.thread_id    // returns the thread identifier 
                            );
        if ( ft_send_obj.thread == NULL )
        {
            free(tp);
            tp = NULL;

            s = GetLastError();
            logger.logError(loggerId, s, "CreateThread ft receive failed\n");
            goto clean;
        }

        ft_send_obj.flags |= FT_FLAG_RUNNING;
        ResumeThread(ft_send_obj.thread);
        //CloseHandle(ft_send_obj.thread);
        //ft_send_obj.thread = NULL;
    }

clean:
    if ( s != 0 )
    {
        ft_send_obj.flags = 0;
    };

    return s;
}

// TODO: move to filetransfer.cpp
// This is done in a new thread with ft sockets to don't block sender until receiver answers
ULONG WINAPI sendDataThread(LPVOID Param)
{
    PFT_SEND_THREAD_DATA tp = (PFT_SEND_THREAD_DATA)(Param);
    int s = 0;
    size_t i;
    size_t offset;
    size_t bRead = 0;
    
    ULONG cbMessage;
    PSCHAT_FILE_DATA_HEADER message = NULL;
    uint8_t* buffer = NULL;
    ULONG buffer_size = 0;

    ULONG block_size;
    size_t nParts;
    size_t rest;

    FILE* file = NULL;

    bool cancel_loop = false;
    BOOL running = true;

    uint8_t other_ft_cert_hash[CERT_HASH_BYTES_LN];
    
    SOCKADDR_STORAGE raddr;
    socklen_t raddr_ln;

    PCredHandle cCreds = NULL;
    PCredHandle sCreds = NULL;

    if ( engine_type == ENGINE_TYPE_CLIENT )
    {
        cCreds = &hClientCreds;
        sCreds = &hServerCreds;
    }
    else
    {
        cCreds = &hServerCreds;
        sCreds = &hClientCreds;
    }
    
    // local connection and send buffer
    s = allocateBuffer(&Sizes, &buffer, &buffer_size);
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "allocate send file buffer failed!\n");
        s = SCHAT_ERROR_NO_MEMORY;
        goto clean;
    }


    // A client sending a file will connect a new socket to the accepting server.
    // The accept is triggerd by the receiving FILE_INFO_HEADER.
    // The connect may appear befor the accept though.
    if ( engine_type == ENGINE_TYPE_CLIENT )
    {
        s = connectTLSSocket(
                tp->ip, 
                tp->port, 
                tp->family, 
                &ft_send_obj.Socket, 
                &ft_send_obj.Context, 
                &hClientCreds,
                other_ft_cert_hash
            );
        if ( s != 0 )
        {
            goto clean;
        }
        logger.logInfo(loggerId, 0, "FT Connected\n");
    }
    // A server will (blocking) accept a new connection by the client.
    // The client connect is triggered by receiving the FILE_INFO_HEADER.
    else if ( engine_type == ENGINE_TYPE_SERVER )
    {
        s = acceptTLSSocket(
                ListenSocket, 
                &ft_send_obj.Socket, 
                &ft_send_obj.Context, 
                &hServerCreds, 
                buffer, 
                buffer_size,
                other_ft_cert_hash,
                &raddr,
                &raddr_ln
            );
        if ( s != 0 )
            goto clean;

        logger.logInfo(loggerId, 0, "FT accepted\n");
    }
    else
    { 
        s = SCHAT_ERROR_UNKNOWN_ENGINE;
        logger.logError(loggerId, s, "SCHAT_ERROR_UNKNOWN_ENGINE\n");
        goto clean;
    }

    // compare ft certificate hash to main connection certificate
    if ( memcmp(other_cert_hash, other_ft_cert_hash, CERT_HASH_BYTES_LN) != 0 )
    {
        s = SCHAT_ERROR_FT_CERT_MISSMATCH;
        logger.logError(loggerId, s, "SCHAT_ERROR_FT_CERT_MISSMATCH\n");
        goto clean;
    }
    
    // send file info not until here
    // ...


    //
    // wait for accepting answer

    other_name[0] = 0;
    s = receiveSChannelData(
            ft_send_obj.Socket,
            sCreds,
            cCreds,
            &ft_send_obj.Context,
            &Sizes,
            buffer, 
            buffer_size,
            engine_type,
            &running
        );
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "receving ft accept answer\n");
        //s = SCHAT_ERROR_FT_NOT_ACCEPTED;
        goto clean;
    }


    //
    // Then the data is sent over the new (accepted or connected) ft_send_obj.Socket
    // If sending is canceled, a 0 data package is sent and the canceled answer is awaited
    //
    togglePBar(true);
    toggleFileBtn(FILE_TRANSFER_STATUS::ACTIVE);

    errno = 0;
    file = fopen(tp->path, "rb");
    s = errno;
    if ( s != 0 )
    {
        logger.logError(loggerId, s, "file open failed!\n");
        s = SCHAT_ERROR_SENDING_DATA;
        goto clean;
    }
    
    ft_send_mtx.lock();
    ft_send_obj.running = true;
    ft_send_mtx.unlock();

    block_size = Sizes.cbMaximumMessage - sizeof(SCHAT_BASE_HEADER);
    nParts = tp->file_size / block_size;
    rest = tp->file_size % block_size;
    cbMessage = Sizes.cbMaximumMessage;
    offset = 0;

    logger.logInfo(loggerId, 0, "nParts: 0x%zx\n", nParts);
    logger.logInfo(loggerId, 0, "block_size: 0x%x\n", block_size);
    logger.logInfo(loggerId, 0, "rest: 0x%zx\n", rest);

    for ( i = 0; i < nParts; i++ )
    {
        message = (PSCHAT_FILE_DATA_HEADER)(buffer + Sizes.cbHeader);
        ZeroMemory(message, sizeof(SCHAT_FILE_DATA_HEADER));
        message->bh.type = MSG_TYPE_FILE_DATA;
        if ( ft_send_obj.flags&FT_FLAG_CANCEL
            || !ft_send_obj.running )
        {
            message->bh.flags = MSG_FLAG_STOP;
            block_size = 0;
            cancel_loop = true;
            cbMessage = (ULONG)(sizeof(SCHAT_BASE_HEADER));
        }
        else
        {
            fseek(file, offset, SEEK_SET);
            errno = 0;
            bRead = fread(message->data, 1, block_size, file);
            s = errno;
            if ( bRead != block_size || s != 0 )
            {
                logger.logError(loggerId, s, "reading data\n");
                s = SCHAT_ERROR_SENDING_DATA;
                goto clean;
            }
        }
        message->bh.size = cbMessage;

        offset += block_size;

        showProgress(offset, tp->file_size);

        s = sendSChannelData(
                (PUCHAR)message, 
                (ULONG)message->bh.size, 
                ft_send_obj.Socket, 
                &ft_send_obj.Context,
                &Sizes,
                buffer,
                buffer_size
            );
        if ( s != 0 )
        {
            logger.logError(loggerId, s, "sending data\n");
            s = SCHAT_ERROR_SENDING_DATA;
            goto clean;
        }

        if ( cancel_loop )
            goto sending_finished;
    }

    if ( rest != 0 )
    {
        message = (PSCHAT_FILE_DATA_HEADER)(buffer + Sizes.cbHeader);
        ZeroMemory(message, sizeof(SCHAT_FILE_DATA_HEADER));
        message->bh.type = MSG_TYPE_FILE_DATA;
        if ( ft_send_obj.flags&FT_FLAG_CANCEL )
        {
            message->bh.flags = MSG_FLAG_STOP;
            rest = 0;
            cancel_loop = true;
        }
        else
        {
            fseek(file, offset, SEEK_SET);
            errno = 0;
            bRead = fread(message->data, 1, rest, file);
            s = errno;
            if ( bRead != rest || s != 0 )
            {
                logger.logError(loggerId, s, "reading data\n");
                s = SCHAT_ERROR_SENDING_DATA;
                goto clean;
            }
        }

        cbMessage = (ULONG)(sizeof(SCHAT_BASE_HEADER) + rest);
        message->bh.size = cbMessage;
        
        offset += rest;

        showProgress(offset, tp->file_size);

        s = sendSChannelData(
                (PUCHAR)message, 
                (ULONG)message->bh.size, 
                ft_send_obj.Socket, 
                &ft_send_obj.Context,
                &Sizes,
                buffer,
                buffer_size
            );
        if ( s != 0 )
        {
            logger.logError(loggerId, s, "sending data\n");
            s = SCHAT_ERROR_SENDING_DATA;
            goto clean;
        }

        if ( cancel_loop )
            goto sending_finished;
    }

sending_finished:
    // All data is sent or canceled.

    // Show canceld message, if so
    if ( cancel_loop )
    {
        logger.logInfo(loggerId, 0, "FT Data canceled\n");
    }

    // wait for a finished reply before cleaning the connection and exiting the thread
    // If not waited, cancel finishes quicker but other side receives corrupted data.
    logger.logInfo(loggerId, 0, "FT Data sent, waiting for reply\n");
    // reset to running, if canceled
    ft_send_mtx.lock();
    ft_send_obj.running = true;
    ft_send_mtx.unlock();

    s = receiveSChannelData(
            ft_send_obj.Socket,
            sCreds,
            cCreds,
            &ft_send_obj.Context,
            &Sizes,
            buffer,
            buffer_size,
            engine_type,
            &ft_send_obj.running
        );
    if ( s != 0 )
    {
        if ( s != SEC_I_CONTEXT_EXPIRED )
        {
            logger.logError(loggerId, s, "receving ft finished answer\n");
            s = SCHAT_ERROR_RECEIVE_MESSAGES;
            goto clean;
        }
    }
    logger.logInfo(loggerId, 0, "FT Data received reply\n");

clean:
    if ( s == SCHAT_ERROR_SENDING_DATA )
    {
        const char* base_name = NULL;
        size_t base_name_ln = getBaseName(tp->path, tp->path_ln, &base_name);
        showSentFileInfo(
            FT_INFO_LABEL_CANCELED,
            NULL,
            tp->file_size,
            base_name,
            base_name_ln,
            other_name,
            false
        );
        s = StringCchPrintfA((char*)buffer, buffer_size, "Filetransfer Error: 0x%x", s);
        showInfoStatus((char*)buffer);
    }
    else
    {
        showInfoStatus(SC_IS_FT_FINISHED);
    }

    togglePBar(false);
    toggleFileBtn(FILE_TRANSFER_STATUS::STOPPED);

    if ( file != NULL )
        fclose(file);
    if ( tp != NULL )
        free(tp);
    if ( buffer != NULL )
        HeapFree(GetProcessHeap(), 0, buffer);
    cleanFtSendConnection(&ft_send_obj.Socket, &ft_send_obj.Context, engine_type);
    ft_send_obj.thread_id = 0;
    ft_send_obj.flags = 0;
    ft_send_obj.running = false;

    return 0;
}

int cleanFtSendConnection(
    SOCKET* Socket,
    PCtxtHandle Context,
    int Type
)
{
    int s = 0;
    logger.logInfo(loggerId, 0, "cleanFtSendConnection()\n");
    s = Disconnect(Socket, &hClientCreds, Context, Type);
    if ( s != 0 )
        logger.logError(loggerId, s, "disconnecting ft from server failed.\n");
    else
        logger.logInfo(loggerId, 0, "Disconnected ft connection successfully.\n");

    initFTObject(&ft_send_obj);

    return s;
}

int client_cancelFileTransfer()
{
    // unblock accept / connect
    // ???
    
    ft_send_mtx.lock();
    ft_send_obj.flags |= FT_FLAG_CANCEL;
    ft_send_mtx.unlock();

    cancelFileReceive();
    
    return 0;
};

int cleanClient()
{
    int s = 0;
    
    if ( wsaStarted )
    {
        client_cancelFileTransfer();
        reapRecvThread();
            
        // ConnectSocket is closed in Disconnect for sure
        //closeSocket(&ConnectSocket);
        closeSocket(&ListenSocket);
        closeSocket(&ft_send_obj.Socket);

        HANDLE st = ft_send_obj.thread;
        if ( st )
        {
            WaitForSingleObject(st, JOIN_TIMEOUT);
            CloseHandle(st);
            ft_send_obj.thread = NULL;
            ft_send_obj.thread_id = 0;
        }

        receiving = false;
        listening = false;

        s = Disconnect(&ConnectSocket, &hClientCreds, &hContext, engine_type);
        if ( s != 0 )
        {
            logger.logError(loggerId, s, "disconnecting from server failed\n");
        }
    
        if ( wsaStarted )
            WSACleanup();
    }
    wsaStarted = false;
    logger.logInfo(loggerId, 0, "cleanClient()\n");
    SChannel_clean(&hContext, &hClientCreds, &hServerCreds, &hMyCertStore);

    engine_type = ENGINE_TYPE_NONE;
    

    if ( SendBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, SendBuffer);
    SendBuffer = NULL;

    if ( ReceiveBuffer != NULL )
        HeapFree(GetProcessHeap(), 0, ReceiveBuffer);
    ReceiveBuffer = NULL;
    
    last_type = 0;

    return EXIT_SUCCESS;
}

void initLog(const char* Label)
{
    int s = 0;

    //if ( logInitialized )
    //    return;


    SYSTEMTIME sts;
    GetLocalTime(&sts);
    
    const char* d = (log_dir==NULL) ? "." : log_dir;
    char out_path[MAX_PATH];
    RtlZeroMemory(out_path, MAX_PATH);
    StringCchPrintfA(
        out_path, MAX_PATH, 
        "%s\\%s-%02u.%02u.%04u-%02u.%02u.%02u.log", 
        d,
        Label,
        sts.wDay, sts.wMonth, sts.wYear, sts.wHour, sts.wMinute, sts.wSecond);
    
    s = logger.openFile(out_path, loggerId);
    if ( s != 0 )
    {
        SetLastError(s);
        return;
    }

    //logInitialized = true;
}

void closeLog()
{
   logger.closeFile(loggerId);
   //logInitialized = false;
}

void client_setNick(const char* Nick)
{
    nick = Nick;
}

void client_setLogDir(const char* Path)
{
    log_dir = Path;
}

void client_setCertDir(const char* Path)
{
    cert_dir = Path;
}

void client_setFileDir(const char* Path)
{
    file_dir = Path;
}
