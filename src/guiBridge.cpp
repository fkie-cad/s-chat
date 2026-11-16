#include "guiBridge.h"

#include <string.h>
#include <stdint.h>
#include <Mmsystem.h>
#include <Commctrl.h>

#include <atomic>

#include "dbg.h"

//PARAFORMAT InfoFmt;
//PARAFORMAT LocalFmt;
//PARAFORMAT RemoteFmt;
//bool InfoFmtInitialized = false;
//bool LocalFmtInitialized = false;
//bool RemoteFmtInitialized = false;

#define MSG_TYPE_NONE (0)
#define MSG_TYPE_SELF (1)
#define MSG_TYPE_OTHER (2)

typedef struct _GUI_CHAT_MESSAGE {
    CHAR Name[MAX_NAME_LN];
    CHAR Text[1];
} GUI_CHAT_MESSAGE, *PGUI_CHAT_MESSAGE;

// GUI thread only
static HWND InfoStatusOpt = NULL;
static HWND ConnStatusOpt = NULL;
static HWND MessageOutput = NULL;
static HWND FilePBar = NULL;
static int LastMessageType = MSG_TYPE_NONE;

// shared with worker threads
static std::atomic<size_t> ProgressValue(0);
static std::atomic<size_t> ProgressSize(0);
static std::atomic<bool> ProgressPending(false);
static std::atomic<bool> SoundPlaying(false);

extern HWND MainWindow;
extern HGLOBAL notify_snd;

extern SIZE_T MessageOptMaxText;
extern SIZE_T MessageOptFillThreash;
extern SIZE_T MessageOptDeleteSize;


//void initFormats()
//{
//    if ( !InfoFmtInitialized )
//    {
//        ZeroMemory(&InfoFmt, sizeof(InfoFmt));
//        InfoFmt.cbSize = sizeof(InfoFmt);
//        InfoFmt.dwMask = PFM_ALIGNMENT;
//        InfoFmt.wAlignment = PFA_CENTER;
//
//        InfoFmtInitialized = true;
//    }
//    if ( !LocalFmtInitialized )
//    {
//        ZeroMemory(&LocalFmt, sizeof(LocalFmt));
//        LocalFmt.cbSize = sizeof(LocalFmt);
//        LocalFmt.dwMask = PFM_ALIGNMENT;
//        LocalFmt.wAlignment = PFA_RIGHT;
//
//        LocalFmtInitialized = true;
//    }
//    if ( !RemoteFmtInitialized )
//    {
//        ZeroMemory(&RemoteFmt, sizeof(RemoteFmt));
//        RemoteFmt.cbSize = sizeof(RemoteFmt);
//        RemoteFmt.dwMask = PFM_ALIGNMENT;
//        RemoteFmt.wAlignment = PFA_LEFT;
//
//        RemoteFmtInitialized = true;
//    }
//}

static PCHAR copyText(
    _In_ const char* Text
)
{
    size_t size = strlen(Text) + 1;
    PCHAR copy = (PCHAR)malloc(size);
    if ( copy != NULL )
        memcpy(copy, Text, size);
    return copy;
}

/**
 * Post Payload to the GUI thread, which frees it after use.
 * Frees it here, if posting fails (window gone, queue full).
 */
static void postToGui(
    _In_ UINT Message,
    _In_ WPARAM wParam,
    _In_opt_ PVOID Payload
)
{
    if ( MainWindow == NULL || !PostMessageA(MainWindow, Message, wParam, (LPARAM)Payload) )
        free(Payload);
}

void setConnStatusOutput(
    _In_ HWND Output_
)
{
    ConnStatusOpt = Output_;
}

void setInfoStatusOutput(
    _In_ HWND Output_
)
{
    InfoStatusOpt = Output_;
}

void setMessageOutput(
    _In_ HWND MessageOutput_
)
{
    MessageOutput = MessageOutput_;
}

void setFilePBar(
    _In_ HWND hwdn
)
{
    FilePBar = hwdn;
}

void showConnStatus(
    _In_ const char* msg
)
{
    postToGui(WM_APP_CONN_STATUS, 0, copyText(msg));
}

VOID CALLBACK InfoStatusTimerProc(HWND hwnd, UINT message, UINT idTimer, DWORD dwTime)
{ 
    (hwnd);(message);(idTimer);(dwTime);
    SetWindowTextA(InfoStatusOpt, "");
} 

void showInfoStatus(
    _In_ const char* msg,
    _In_ bool fade
)
{
    postToGui(WM_APP_INFO_STATUS, fade, copyText(msg));
}


/**
 * Check text box filling
 * 
 * Type 1:
 * If filling exceeds threshold, delete some chars.
 * TODO: opt in for autosaving these chars
 */
void checkFillingState(
    _In_ HWND ctrl, 
    _In_ SIZE_T NextLength, 
    _In_ INT Type
)
{
    (Type);
    SIZE_T TextSize = GetWindowTextLengthA(ctrl) + NextLength;

    //std::string ms = "message size: "+std::to_string(TextSize)+" / "+std::to_string(MessageOptFillThreash);
    //showInfoStatus(ms.c_str());

    if ( GetWindowTextLengthA(ctrl) < MessageOptDeleteSize )
        return;

    if ( TextSize > MessageOptFillThreash )
    {
        // get the current selection
        //DWORD StartPos, EndPos;
        //SendMessageA(ctrl, EM_GETSEL, (WPARAM)(&StartPos), (WPARAM)(&EndPos));

        // select some text at the beginning
        SendMessageA(ctrl, EM_SETSEL, 0, (WPARAM)MessageOptDeleteSize);
    
        // insert clear the selection
        SendMessageA(ctrl, EM_REPLACESEL, FALSE, NULL);
    
        // restore the previous selection
        //SendMessageA(ctrl, EM_SETSEL, StartPos, EndPos);

        // scroll to end
        SendMessageA(ctrl, EM_SCROLL, SB_BOTTOM, 0L);
    }
}

//#include <richedit.h>
void AppendWindowTextA(
    _In_ HWND ctrl, 
    _In_ PCHAR Text, 
    _In_opt_ PARAFORMAT* fmt
)
{
    int outLength;

    checkFillingState(ctrl, strlen(Text)+3, 1);

    // get the current selection
    DWORD StartPos, EndPos;
    SendMessageA(ctrl, EM_GETSEL, (WPARAM)(&StartPos), (WPARAM)(&EndPos));

    // move the caret to the end of the text, replace text
    outLength = GetWindowTextLengthA(ctrl);
    SendMessageA(ctrl, EM_SETSEL, outLength, outLength);
    SendMessageA(ctrl, EM_REPLACESEL, TRUE, (LPARAM)(Text));
    
    outLength = GetWindowTextLengthA(ctrl);
    SendMessageA(ctrl, EM_SETSEL, outLength, outLength);
    SendMessageA(ctrl, EM_REPLACESEL, TRUE, (LPARAM)("\r\n"));
    
    (fmt);
    //if ( fmt != NULL )
    //{
    //    SendMessage(ctrl, EM_SETSEL, outLength, outLength+oldLength);
    //    SendMessage(ctrl, EM_SETPARAFORMAT, 0, (LPARAM)fmt);

    //    CHARFORMATA cfmt;
    //    ZeroMemory(&cfmt, sizeof(cfmt));
    //    cfmt.cbSize = sizeof(cfmt);
    //    cfmt.dwMask = CFM_COLOR;
    //    if ( fmt->wAlignment == PFA_LEFT )
    //        cfmt.crTextColor = RGB(0,100,100);
    //    else if ( fmt->wAlignment == PFA_RIGHT )
    //        cfmt.crTextColor = RGB(100,100,0);
    //    else
    //        cfmt.crTextColor = RGB(0,0,0);
    //    SendMessage(ctrl, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cfmt);
    //}

    // restore the previous selection
    SendMessageA(ctrl, EM_SETSEL, StartPos, EndPos);

    // scroll to end
    SendMessageA(ctrl, EM_SCROLL, SB_BOTTOM, 0L);
}

BOOL playSound(
    _In_ HGLOBAL hRes
)
{ 
    BOOL s = 0; 
    LPCSTR res; 

    res = (LPCSTR)LockResource(hRes);
    if ( res != NULL )
    { 
        s = sndPlaySoundA(res, SND_MEMORY | SND_SYNC | SND_NODEFAULT); 
        UnlockResource(hRes); 
    } 
 
    return s; 
} 

ULONG WINAPI notify(
    _In_ LPVOID lpParam
)
{
    (lpParam);

    if ( notify_snd != NULL )
        playSound(notify_snd);
    SoundPlaying = false;
    return 0;
}

#define TIMEUINT_TO_CHAR2(_i_, _s_) { \
    if ( _i_ < 0 || _i_ > 60 ) { _s_[0] = 0; _s_[1] = 0; }\
    else if ( _i_ < 10 ) { _s_[0] = '0'; _s_[1] = (char)(_i_+0x30); }\
    else { _s_[0] = (char)((_i_/10)+0x30); _s_[1] = (char)((_i_%10)+0x30); } \
    _s_[2] = 0; \
} 

void showMessages(
    _In_ PSCHAT_MESSAGE_HEADER message, 
    _In_ BOOL self
)
{
    size_t textSize = strlen(message->data) + 1;
    PGUI_CHAT_MESSAGE chat = (PGUI_CHAT_MESSAGE)malloc(sizeof(GUI_CHAT_MESSAGE) + textSize);
    if ( chat == NULL )
        return;

    memcpy(chat->Name, message->name, MAX_NAME_LN);
    chat->Name[MAX_NAME_LN-1] = 0;
    memcpy(chat->Text, message->data, textSize);

    postToGui(WM_APP_CHAT_MESSAGE, self, chat);
}

void showMessages(
    _In_ char* message, 
    _In_ UINT type
)
{
    (type);
    postToGui(WM_APP_INFO_MESSAGE, 0, copyText(message));
}

void showCertSha(
    _In_ const char* hash
)
{
    char msg[CERT_HASH_STRING_BUFFER_LN + 7];
    sprintf_s(msg, (CERT_HASH_STRING_BUFFER_LN + 7), "cert: %s", hash);
    showMessages(msg, MSG_TYPE_INFO);
}

void showProgress(
    _In_ size_t v, 
    _In_ size_t s
)
{
    ProgressValue = v;
    ProgressSize = s;

    // at most one progress message waits in the queue, it shows the latest values
    if ( !ProgressPending.exchange(true) )
    {
        if ( MainWindow == NULL || !PostMessageA(MainWindow, WM_APP_PROGRESS, 0, 0) )
            ProgressPending = false;
    }
}

void togglePBar(
    _In_ BOOL state
)
{
    postToGui(WM_APP_PBAR, state, NULL);
}



//
// GUI thread

static void onChatMessage(
    _In_ PGUI_CHAT_MESSAGE Chat,
    _In_ BOOL Self
)
{
    int type = (Self) ? MSG_TYPE_SELF : MSG_TYPE_OTHER;
    SIZE_T msgSize = strlen(Chat->Name) + strlen(Chat->Text) + 0x20;
    PCHAR msg = (PCHAR)malloc(msgSize);
    int w = 0;
    if ( msg == NULL )
        return;

    if ( LastMessageType != type )
    {
        SYSTEMTIME sts;
        GetLocalTime(&sts);

        char hours[3];
        char minutes[3];
        TIMEUINT_TO_CHAR2(sts.wHour, hours);
        TIMEUINT_TO_CHAR2(sts.wMinute, minutes);

        w = sprintf_s(
            msg, msgSize, 
            "\r\n== %s (%s:%s) ==\r\n", 
            Chat->Name, hours, minutes);
    }
    sprintf_s(&msg[w], msgSize-w, "%s", Chat->Text);

    LastMessageType = type;
    AppendWindowTextA(MessageOutput, msg, NULL);

    free(msg);

    if ( !Self && GetForegroundWindow() != MainWindow && !SoundPlaying.exchange(true) )
    {
        HANDLE soundThread = CreateThread(NULL, 0, notify, NULL, 0, NULL);
        if ( soundThread != NULL )
            CloseHandle(soundThread);
        else
            SoundPlaying = false;
    }
}

#define PG_STRING_SIZE (0x40)
static void onProgress()
{
    ProgressPending = false;

    size_t v = ProgressValue;
    size_t s = ProgressSize;
    if ( s == 0 )
        return;

    uint8_t percent = (uint8_t) ( (float)v / s*100 );
    char pc[PG_STRING_SIZE];
    sprintf_s(pc, PG_STRING_SIZE, "0x%zx / 0x%zx (%u%%)", v, s, percent);

    if ( InfoStatusOpt != NULL )
    {
        KillTimer(MainWindow, IDT_INFO_TIMER);
        SetWindowTextA(InfoStatusOpt, pc);
    }

    if ( FilePBar != NULL )
        SendMessage(FilePBar, PBM_SETPOS, percent, 0);
}
#undef PG_STRING_SIZE

#define SHOW_STATUS_DURATION (5000)
LRESULT onGuiBridgeMessage(
    _In_ UINT Message,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
)
{
    PVOID payload = (PVOID)lParam;

    switch ( Message )
    {
        case WM_APP_CONN_STATUS:
            if ( payload != NULL && ConnStatusOpt != NULL )
                SetWindowTextA(ConnStatusOpt, (PCHAR)payload);
            break;

        case WM_APP_INFO_STATUS:
            if ( payload != NULL && InfoStatusOpt != NULL )
            {
                KillTimer(MainWindow, IDT_INFO_TIMER); 
                if ( wParam )
                    SetTimer(MainWindow, IDT_INFO_TIMER, SHOW_STATUS_DURATION, (TIMERPROC) InfoStatusTimerProc);
                SetWindowTextA(InfoStatusOpt, (PCHAR)payload);
            }
            break;

        case WM_APP_CHAT_MESSAGE:
            if ( payload != NULL && MessageOutput != NULL )
                onChatMessage((PGUI_CHAT_MESSAGE)payload, (BOOL)wParam);
            break;

        case WM_APP_INFO_MESSAGE:
            if ( payload != NULL && MessageOutput != NULL )
            {
                AppendWindowTextA(MessageOutput, (PCHAR)payload, NULL);
                // an info line ends a run of messages, the next one gets a name header again
                LastMessageType = MSG_TYPE_NONE;
            }
            break;

        case WM_APP_PROGRESS:
            onProgress();
            break;

        case WM_APP_PBAR:
            if ( FilePBar != NULL )
                ShowWindow(FilePBar, (wParam) ? SW_SHOW : SW_HIDE);
            break;

        default:
            break;
    }

    free(payload);
    return 0;
}
#undef SHOW_STATUS_DURATION

//
// file accept request

PFT_ACCEPT_REQUEST postFileAcceptRequest(
    _In_ const char* BaseName
)
{
    size_t textSize = strlen(BaseName) + 7; // "File: " and terminating 0
    PFT_ACCEPT_REQUEST request = (PFT_ACCEPT_REQUEST)malloc(sizeof(FT_ACCEPT_REQUEST) + textSize);
    if ( request == NULL )
        return NULL;

    request->AnswerEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if ( request->AnswerEvent == NULL )
    {
        free(request);
        return NULL;
    }
    request->RefCount = 2; // caller and GUI thread
    request->Answer = 0;
    sprintf_s(request->Text, textSize, "File: %s", BaseName);

    if ( MainWindow == NULL || !PostMessageA(MainWindow, WM_APP_FT_ACCEPT, 0, (LPARAM)request) )
    {
        CloseHandle(request->AnswerEvent);
        free(request);
        return NULL;
    }

    return request;
}

void answerFileAcceptRequest(
    _In_ PFT_ACCEPT_REQUEST Request,
    _In_ LONG Answer
)
{
    if ( InterlockedCompareExchange(&Request->Answer, Answer, 0) == 0 )
        SetEvent(Request->AnswerEvent);
}

void releaseFileAcceptRequest(
    _In_ PFT_ACCEPT_REQUEST Request
)
{
    if ( InterlockedDecrement(&Request->RefCount) == 0 )
    {
        CloseHandle(Request->AnswerEvent);
        free(Request);
    }
}

void closeFileAcceptDialog()
{
    if ( MainWindow != NULL )
        PostMessageA(MainWindow, WM_APP_FT_ACCEPT_CLOSE, 0, 0);
}
