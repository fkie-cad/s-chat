//#include <windows>

// because of int to char conversion in <algorithm>
#pragma warning( disable : 4244 )

#include <string.h>
#include <stdlib.h>

#include <algorithm>
#include <sstream>
#include <exception>

#include "StringUtil.h"



const char* StringUtil::ltrim(const char* s)
{
    size_t n = strlen(s);
    size_t i = 0;
    while ( i < n )
    {
        if ( s[i] != ' ' )
            break;
        i++;
    }
    return &s[i];
}

const char* StringUtil::rtrim(char* s)
{
    if ( !s || s[0] == 0 )
        return s;

    size_t n = strlen(s);
    size_t i = n - 1;
    while ( i >= 0 )
    {
        if ( s[i] != ' ' )
            break;

        if ( i > 0 )
            i--;
        else
            break;
    }
    s[i+1] = 0;
    return s;
}

const char* StringUtil::trim(char* s)
{
    return ltrim(rtrim(s));
}

int StringUtil::CountLines(
    uint8_t* Buffer,
    size_t BufferSize,
    uint32_t* NrLines
)
{
    int status = 0;
    char* ptr = NULL;
    uint32_t count = 0;
    ptr = (char*)Buffer;
    size_t end = (size_t)Buffer + BufferSize;

    while ( (size_t)ptr < end )
    {
        if ( *ptr == '\n' )
        {
            count++;
        }
        ptr++;
    }

    if ( Buffer[BufferSize - 1] != '\n' )
    {
        count++;
    }

    *NrLines = count;

    return status;
}

bool StringUtil::startsWith(const char *pre, const char *str)
{
    if ( pre == NULL || str == NULL )
        return false;

    size_t lenpre = strlen(pre),
           lenstr = strlen(str);
    return lenstr < lenpre 
        ? false 
        : memcmp(pre, str, lenpre) == 0;
}

void StringUtil::split(const std::string& s, char delim, std::vector<std::string>* elems)
{
    std::stringstream ss;
    ss.str(s);
    std::string item;
    while (getline(ss, item, delim))
    {
        elems->push_back(item);
    }
}

std::vector<std::string> StringUtil::split(const std::string &s, char delim)
{
    std::vector<std::string> elems;
    split(s, delim, &elems);
    return elems;
}

bool StringUtil::toBool(std::string value)
{
    bool b = false;
    try
    {
        uint64_t v = stoul(value, nullptr, 10);
        b = (v != 0);
    }
    catch ( std::logic_error& e )
    {
        (e);
        std::transform(value.begin(), value.end(), value.begin(), ::tolower);
        std::istringstream(value) >> std::boolalpha >> b;
    }
    return b;
}

bool StringUtil::getFormatedTime(char* buffer, size_t n, bool lineBreak, const char* prefix, const char* postfix)
{
    SYSTEMTIME sts;
    GetLocalTime(&sts);
    char lb[0x3];
    if ( lineBreak )
    {
        lb[0] = '\r';
        lb[1] = '\n';
        lb[2] = 0;
    }
    else
    {
        lb[0] = 0;
    }

    int s = sprintf_s(
        buffer, n,
        "%s%02u.%02u.%04u %02u:%02u:%02u%s%s",
        prefix,
        sts.wDay, sts.wMonth, sts.wYear, 
        sts.wHour, sts.wMinute, sts.wSecond,
        postfix,
        lb
    );
    buffer[n-1] = 0;
    return s != -1;
}

/**
 * Convert between code pages via UTF-16.
 * Replacement is used for characters, ToCp can't show (not for CP_UTF8).
 */
static char* convertCodePage(const char* In, UINT FromCp, UINT ToCp, char Replacement)
{
    char* out = NULL;
    WCHAR* wide = NULL;
    char replacement[2] = { Replacement, 0 };
    // WideCharToMultiByte doesn't take a default char for UTF-8
    LPCSTR defaultChar = ( ToCp == CP_UTF8 ) ? NULL : replacement;

    int wideLn = MultiByteToWideChar(FromCp, 0, In, -1, NULL, 0);
    if ( wideLn <= 0 )
        return NULL;
    wide = (WCHAR*)malloc(wideLn * sizeof(WCHAR));
    if ( wide == NULL )
        return NULL;
    MultiByteToWideChar(FromCp, 0, In, -1, wide, wideLn);

    int outLn = WideCharToMultiByte(ToCp, 0, wide, -1, NULL, 0, defaultChar, NULL);
    if ( outLn > 0 )
    {
        out = (char*)malloc(outLn);
        if ( out != NULL )
            WideCharToMultiByte(ToCp, 0, wide, -1, out, outLn, defaultChar, NULL);
    }

    free(wide);
    return out;
}

char* StringUtil::ansiToUtf8(const char* Ansi)
{
    return convertCodePage(Ansi, CP_ACP, CP_UTF8, 0);
}

char* StringUtil::utf8ToAnsi(const char* Utf8, char Replacement)
{
    return convertCodePage(Utf8, CP_UTF8, CP_ACP, Replacement);
}