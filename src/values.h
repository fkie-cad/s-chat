#ifndef VALUES_H
#define VALUES_H

#include <windows.h>

#include <stdint.h>
#include <stdlib.h>

#include "errorCodes.h"
#include "structs.h"
#include "crypto/windows/HasherCNG.h"



#define MESSAGE_SIZE (0x1000)
#define RESPONSE_SIZE (0x1000)

#define MAX_NAME_LN (0x40)

#define ENGINE_TYPE_NONE (0)
#define ENGINE_TYPE_SERVER (1)
#define ENGINE_TYPE_CLIENT (2)
#define ENGINE_TYPE_SERVER_FT (3)
#define ENGINE_TYPE_CLIENT_FT (4)

// timmeout for joining threads
#define JOIN_TIMEOUT (1000)


#define MAX_IP_STR_LN (0x28)
#define MAX_PORT_STR_LN (0x6)

// hash type for displaying certificate hash to the user
#define CERT_HASH_TYPE_SHA1 (128)
#define CERT_HASH_TYPE_SHA256 (256)

#define CERT_HASH_TYPE CERT_HASH_TYPE_SHA1

#if CERT_HASH_TYPE == CERT_HASH_TYPE_SHA1
#define CERT_HASH_STRING_BUFFER_LN SHA1_STRING_BUFFER_LN
#define CERT_HASH_BYTES_LN SHA1_BYTES_LN
#elif CERT_HASH_TYPE == CERT_HASH_TYPE_SHA256
#define CERT_HASH_STRING_BUFFER_LN SHA256_STRING_BUFFER_LN
#define CERT_HASH_BYTES_LN SHA256_BYTES_LN
#endif


#ifndef ADDRESS_FAMILY
typedef USHORT ADDRESS_FAMILY;
#endif 


#pragma pack(1)
typedef struct _SCHAT_BASE_HEADER {
    UINT16 version; // SCHAT_PROTOCOL_VERSION
    UINT16 type; // MSG_TYPE_XXX
    UINT32 size; // size of the whole message: SCHAT_BASE_HEADER + other header + data
    UINT32 from; // id of the sender, see SCHAT_ID_XXX
    UINT32 to; // id of the recipient, SCHAT_ID_ALL: everybody
    UINT32 flags; // see MSG_FLAG_XXX
} SCHAT_BASE_HEADER, *PSCHAT_BASE_HEADER;
#pragma pack()


#pragma pack(1)
// HELLO (client -> host) and WELCOME (host -> client): the sender's name
typedef struct _SCHAT_HELLO_HEADER {
    SCHAT_BASE_HEADER bh;
    UINT32 name_ln; // without terminating 0
    char name[1];
} SCHAT_HELLO_HEADER, *PSCHAT_HELLO_HEADER;
#pragma pack()


#pragma pack(1)
typedef struct _SCHAT_REJECT_HEADER {
    SCHAT_BASE_HEADER bh;
    UINT32 reason; // SCHAT_REJECT_XXX
} SCHAT_REJECT_HEADER, *PSCHAT_REJECT_HEADER;
#pragma pack()


#pragma pack(1)
typedef struct _SCHAT_MESSAGE_HEADER {
    SCHAT_BASE_HEADER bh;
    UINT32 data_ln;
    char data[1];
} SCHAT_MESSAGE_HEADER, *PSCHAT_MESSAGE_HEADER;
#pragma pack()


#pragma pack(1)
typedef struct _SCHAT_FILE_INFO_HEADER {
    SCHAT_BASE_HEADER bh;
    UINT64 file_size;
    UINT8 sha256[SHA256_BYTES_LN];
    char name[MAX_NAME_LN];
    UINT32 base_name_ln;
    char base_name[1];
} SCHAT_FILE_INFO_HEADER, *PSCHAT_FILE_INFO_HEADER;
#pragma pack()


#pragma pack(1)
typedef struct _SCHAT_FILE_STATUS_HEADER {
    SCHAT_BASE_HEADER bh;
    char name[MAX_NAME_LN];
    UINT32 base_name_ln;
    char base_name[1];
} SCHAT_FILE_STATUS_HEADER, *PSCHAT_FILE_STATUS_HEADER;
#pragma pack()


#pragma pack(1)
typedef struct _SCHAT_FILE_DATA_HEADER {
    SCHAT_BASE_HEADER bh;
    UINT8 data[1];
} SCHAT_FILE_DATA_HEADER, *PSCHAT_FILE_DATA_HEADER;
#pragma pack()


#define SCHAT_PROTOCOL_VERSION (2)

// ids of the participants, the host hands them out
#define SCHAT_ID_NONE (0)
#define SCHAT_ID_HOST (1)
#define SCHAT_ID_FIRST_CLIENT (2)
#define SCHAT_ID_ALL (0xFFFFFFFF)

#define MSG_TYPE_HELLO     (0x0001) // client -> host, first message
#define MSG_TYPE_WELCOME   (0x0002) // host -> client, answer to HELLO, to: the client's id
#define MSG_TYPE_REJECT    (0x0003) // host -> client, then the connection is closed
#define MSG_TYPE_TEXT      (0x0010)
#define MSG_TYPE_FILE_INFO (0x0020)
#define MSG_TYPE_FT_STATUS (0x0021)
#define MSG_TYPE_FILE_DATA (0x0022)

#define MSG_FLAG_STOP   (0x1) // stop the receiving loop after handling a message
#define MSG_FLAG_ACCEPT (0x2) // accept sth. 
#define MSG_FLAG_CANCEL (0x4) // cancel sth.

// reasons of a REJECT
#define SCHAT_REJECT_PROTOCOL (1) // unexpected or malformed handshake


/**
 * Fill the base header of a message, the flags are left as they are.
 */
inline void initBaseHeader(
    _Inout_ PSCHAT_BASE_HEADER Header,
    _In_ UINT16 Type,
    _In_ UINT32 Size,
    _In_ UINT32 From,
    _In_ UINT32 To
)
{
    Header->version = SCHAT_PROTOCOL_VERSION;
    Header->type = Type;
    Header->size = Size;
    Header->from = From;
    Header->to = To;
}

typedef struct _CONNECTION_DATA
{
    CHAR ip[MAX_IP_STR_LN];
    CHAR port[MAX_PORT_STR_LN];
    CHAR name[MAX_NAME_LN];
    CHAR CertThumb[SHA1_STRING_BUFFER_LN];
    ADDRESS_FAMILY family;
} CONNECTION_DATA, *PCONNECTION_DATA;

typedef struct _PREFERENCES_DATA
{
    CHAR LogDir[MAX_PATH];
    CHAR CertDir[MAX_PATH];
    CHAR FileDir[MAX_PATH];
} PREFERENCES_DATA, *PPREFERENCES_DATA;

typedef struct _APP_CONFIG
{
    CHAR Nick[MAX_NAME_LN];
    CHAR CertDir[MAX_PATH];
    CHAR FileDir[MAX_PATH];
} APP_CONFIG, *PAPP_CONFIG;

typedef struct _COMFIRM_CLOSE_PARAMS {
    const char* Status;
    const char* Suggestion;
} COMFIRM_CLOSE_PARAMS, *PCOMFIRM_CLOSE_PARAMS;

#endif 
