#pragma once

#include "win.h"

typedef ULONG_PTR Socket;
typedef struct { DWORD size; char* data; } Buffer;
typedef struct { ULONG_PTR status, bytes, offset; HANDLE event; } Overlapped;

#define WS __declspec(dllimport)
WS int WSAStartup(WORD, void*);
WS int WSACleanup(void);
WS int WSAGetLastError(void);
WS Socket socket(int, int, int);
WS int closesocket(Socket);
WS int listen(Socket, int);
WS int send(Socket, const char*, int, int);
WS int recv(Socket, char*, int, int);
