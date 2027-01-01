#pragma once

#include "win.h"

typedef ULONG_PTR Socket;
typedef struct { DWORD size; char* data; } Buffer;
typedef struct { ULONG_PTR status, bytes, offset; HANDLE event; } Overlapped;

#define WS __declspec(dllimport)
#define FIONBIO ((long)0x8004667e)
#define WSAEWOULDBLOCK 10035
#define SOL_SOCKET 0xffff
#define SO_SNDBUF 0x1001
#define SO_RCVBUF 0x1002
WS int WSAStartup(WORD, void*);
WS int WSACleanup(void);
WS int WSAGetLastError(void);
WS Socket socket(int, int, int);
WS int closesocket(Socket);
WS int listen(Socket, int);
WS int send(Socket, const char*, int, int);
WS int recv(Socket, char*, int, int);

typedef struct Result {
    int flags, family, type, protocol;
    ULONG_PTR size;
    void* name;
    BYTE* address;
    struct Result* next;
} Result;
WS int getaddrinfo(const char*, const char*, Result*, Result**);
WS int GetAddrInfoW(const unsigned short*, const unsigned short*, Result*, Result**);
WS void freeaddrinfo(Result*);
WS void FreeAddrInfoW(Result*);
