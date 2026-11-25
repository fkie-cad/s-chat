#ifndef GUI_BRIDGE_H
#define GUI_BRIDGE_H

#include <windows.h>
#include <richedit.h>

#include "values.h"
#include "schannel/connection.h"
#include "gui/gui.h"

#define MSG_TYPE_INFO (0x1)
#define MSG_TYPE_LOCAL (0x2)
#define MSG_TYPE_REMOTE (0x3)

/**
 * The show* and togglePBar functions may be called from any thread.
 * They post a copy of their data to the main window, the GUI thread
 * applies it in onGuiBridgeMessage (changeIcon/toggleFileBtn in gui.cpp).
 */
#define WM_APP_CONN_STATUS  (WM_APP + 1) // lParam: PCHAR, malloc'ed
#define WM_APP_INFO_STATUS  (WM_APP + 2) // wParam: fade, lParam: PCHAR, malloc'ed
#define WM_APP_CHAT_MESSAGE (WM_APP + 3) // wParam: self, lParam: PGUI_CHAT_MESSAGE, malloc'ed
#define WM_APP_INFO_MESSAGE (WM_APP + 4) // lParam: PCHAR, malloc'ed
#define WM_APP_PROGRESS     (WM_APP + 5) // values kept in guiBridge.cpp, coalesced
#define WM_APP_PBAR         (WM_APP + 6) // wParam: show
#define WM_APP_GUI_FIRST    WM_APP_CONN_STATUS
#define WM_APP_GUI_LAST     WM_APP_PBAR

// handled in gui.cpp
#define WM_APP_ICON         (WM_APP + 7) // wParam: CONNECTION_STATUS
#define WM_APP_FILE_BTN     (WM_APP + 8) // wParam: FILE_TRANSFER_STATUS
#define WM_APP_CONNECTION_ENDED (WM_APP + 9) // wParam: connection generation
#define WM_APP_FT_ACCEPT        (WM_APP + 10) // lParam: PFT_ACCEPT_REQUEST, one reference for the GUI thread
#define WM_APP_FT_ACCEPT_CLOSE  (WM_APP + 11) // close an open accept dialog

// answer of a request, that was stopped instead of answered by the user
#define FT_ACCEPT_STOPPED (-1)

/**
 * Asks the user on the GUI thread, whether to accept a file transfer.
 * Shared by the ft receive thread and the GUI thread, the last release frees it.
 */
typedef struct _FT_ACCEPT_REQUEST {
    volatile LONG RefCount;
    volatile LONG Answer; // 0 until answered: IDYES, IDNO, IDCANCEL or FT_ACCEPT_STOPPED
    HANDLE AnswerEvent;   // set with the first answer
    CHAR Text[1];
} FT_ACCEPT_REQUEST, *PFT_ACCEPT_REQUEST;

void setConnStatusOutput(
    _In_ HWND Output_
);

void setInfoStatusOutput(
    _In_ HWND Output_
);

void setMessageOutput(
    _In_ HWND MessageOutput_
);

void setFilePBar(
    _In_ HWND hwdn
);

//void setThumbPrintOutput(
//    _In_ HWND ThumbPrintOutput_
//);

void showConnStatus(
    _In_ const char* msg
);

void showInfoStatus(
    _In_ const char* msg,
    _In_ bool fade=true
);

void checkFillingState(
    _In_ HWND ctrl, 
    _In_ SIZE_T NextLength, 
    _In_ INT Type
);

void AppendWindowTextA(
    _In_ HWND ctrl, 
    _In_ PCHAR Text, 
    _In_opt_ PARAFORMAT* fmt
);

void showMessages(
    _In_ const char* name, 
    _In_ const char* text, 
    _In_ BOOL self
);

void showMessages(
    _In_ char* message, 
    _In_ UINT type
);

void showCertSha(
    _In_ const char* hash
);

void showProgress(
    _In_ size_t v, 
    _In_ size_t s
);

void togglePBar(
    _In_ BOOL state
);

/**
 * GUI thread only: applies a WM_APP_GUI_FIRST..WM_APP_GUI_LAST message.
 */
LRESULT onGuiBridgeMessage(
    _In_ UINT Message,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
);

/**
 * Post an accept request for BaseName to the GUI thread.
 * Returns the caller's reference, or NULL if it couldn't be posted.
 */
PFT_ACCEPT_REQUEST postFileAcceptRequest(
    _In_ const char* BaseName
);

/**
 * Answer the request, any thread. The first answer wins.
 */
void answerFileAcceptRequest(
    _In_ PFT_ACCEPT_REQUEST Request,
    _In_ LONG Answer
);

void releaseFileAcceptRequest(
    _In_ PFT_ACCEPT_REQUEST Request
);

/**
 * Close the accept dialog, if one is open.
 */
void closeFileAcceptDialog();

#endif
