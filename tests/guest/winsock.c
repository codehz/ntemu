#include "winsock.h"

typedef struct { WORD family, port; DWORD address; BYTE pad[8]; } Addr;
WS int bind(Socket, const Addr*, int);
WS int getsockname(Socket, Addr*, int*);
WS int sendto(Socket, const char*, int, int, const Addr*, int);
WS int recvfrom(Socket, char*, int, int, Addr*, int*);
WS int WSARecvFrom(Socket, Buffer*, DWORD, DWORD*, DWORD*, Addr*, int*, Overlapped*, void*);
WS int WSASendTo(Socket, Buffer*, DWORD, DWORD*, DWORD, const Addr*, int, Overlapped*, void*);
WS int ioctlsocket(Socket, long, DWORD*);
WS BOOL CancelIoEx(HANDLE, Overlapped*);
WS HANDLE CreateIoCompletionPort(HANDLE, HANDLE, ULONG_PTR, DWORD);
WS BOOL GetQueuedCompletionStatus(HANDLE, DWORD*, ULONG_PTR*, void**, DWORD);
WS DWORD GetLastError(void);
typedef struct { DWORD count; Socket sockets[2]; } Set;
typedef struct { long seconds, usec; } Timeout;
typedef struct { Socket fd; short events, returned; } PollFd;
WS int select(int, Set*, Set*, Set*, const Timeout*);
WS int WSAPoll(PollFd*, DWORD, int);
typedef struct { long mask; int errors[10]; } NetworkEvents;
WS int WSAEventSelect(Socket, HANDLE, long);
WS int WSAEnumNetworkEvents(Socket, HANDLE, NetworkEvents*);
static void fail(char* msg) { test_fail(msg, WSAGetLastError() | 1); }

static void udp_async(Socket a, Socket b, Addr local) {
    DWORD mode = 1, flags = 0, n = 0;
    char data[8];
    Addr peer;
    int size = sizeof(peer);
    if (ioctlsocket(a, 0x8004667e, &mode) || recvfrom(a, data, 8, 0, &peer, &size) != -1 ||
        WSAGetLastError() != 10035) fail("would block\n");
    HANDLE port = CreateIoCompletionPort((HANDLE)a, 0, 0x321, 1);
    HANDLE event = CreateEventA(0, 1, 0, 0);
    Buffer rx[] = {{1, data}, {7, data + 1}}, tx[] = {{2, "ab"}, {1, "c"}};
    Overlapped read = {0}, write = {0};
    write.event = event;
    if (!port || !event || WSARecvFrom(a, rx, 2, &n, &flags, &peer, &size, &read, 0) != -1 ||
        WSAGetLastError() != 997) fail("udp pending\n");
    if (WSASendTo(b, tx, 2, &n, 0, &local, 16, &write, 0) && WSAGetLastError() != 997) fail("udp send\n");
    if (WaitForSingleObject(event, 2000) || write.status || write.bytes != 3) fail("udp send event\n");
    ULONG_PTR key;
    void* ctx;
    if (!GetQueuedCompletionStatus(port, &n, &key, &ctx, 2000) || key != 0x321 || ctx != &read || n != 3 ||
        data[0] != 'a' || data[2] != 'c' || size != 16 || peer.address != local.address) fail("udp packet\n");
    if (WSARecvFrom(a, rx, 2, &n, &flags, &peer, &size, &read, 0) != -1 || WSAGetLastError() != 997 ||
        !CancelIoEx((HANDLE)a, &read) || GetQueuedCompletionStatus(port, &n, &key, &ctx, 2000) ||
        GetLastError() != 995 || ctx != &read || key != 0x321) fail("udp cancel\n");
    // Queue the datagram first so the receive completes inline. The low bit
    // suppresses only the port, not the explicit event or byte count.
    HANDLE ready = CreateEventA(0, 1, 0, 0);
    read.event = (HANDLE)((ULONG_PTR)ready | 1);
    if (!ready || sendto(b, "xyz", 3, 0, &local, 16) != 3 ||
        WSARecvFrom(a, rx, 2, &n, &flags, &peer, &size, &read, 0) ||
        WaitForSingleObject(ready, 0) || read.status || read.bytes != 3 || data[2] != 'z' ||
        GetQueuedCompletionStatus(port, &n, &key, &ctx, 0) || GetLastError() != 258) fail("udp inline event\n");
    CloseHandle(ready);
    CloseHandle(event);
    CloseHandle(port);
}

WS int connect(Socket, const Addr*, int);
WS Socket accept(Socket, Addr*, int*);
WS int shutdown(Socket, int);

static void async_poll(Socket a, Socket b, Addr local) {
    DWORD (__stdcall *ioctl)(Socket, HANDLE, void*, void*, ULONG_PTR*, DWORD, void*, DWORD, void*, DWORD) =
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
    struct { long long timeout; DWORD count, unique; Socket socket; DWORD mask, status; } p = {-20000000,1,0,a,1,0};
    HANDLE ev = CreateEventA(0, 1, 0, 0);
    ULONG_PTR iosb[2];
    if (ioctl(a, ev, 0, 0, iosb, 0x12024, &p, 32, &p, 32) != 259 || !CancelIoEx((HANDLE)a, (void*)iosb) ||
        WaitForSingleObject(ev, 1000) || (DWORD)iosb[0] != 0xc0000120) fail("poll cancel\n");
    if (ioctl(a, ev, 0, 0, iosb, 0x12024, &p, 32, &p, 32) != 259 ||
        sendto(b, "p", 1, 0, &local, 16) != 1 || WaitForSingleObject(ev, 1000) ||
        iosb[0] || iosb[1] != 32 || p.count != 1 || p.mask != 1) fail("poll pending\n");
    char ch;
    if (recvfrom(a, &ch, 1, 0, 0, 0) != 1 || ch != 'p') fail("poll drain\n");
    CloseHandle(ev);
}

WS BOOL DeviceIoControl(HANDLE, DWORD, void*, DWORD, void*, DWORD, DWORD*, Overlapped*);

static void poll_local_close(void) {
    HANDLE helper = CreateFileA("\\\\.\\GLOBALROOT\\Device\\Afd\\PollTest", 0x100000, 3, 0, 3, 0x40000000, 0);
    HANDLE port = CreateIoCompletionPort(helper, 0, 42, 1);
    Socket watched = socket(2, 2, 17);
    if (helper == INVALID_HANDLE_VALUE || !port || watched == (Socket)-1) fail("poll helper\n");
    struct { long long timeout; DWORD count, unique; Socket socket; DWORD mask, status; } p =
        {0x7fffffffffffffffLL, 1, 0, watched, 0x21, 0};
    Overlapped ov = {0};
    DWORD bytes;
    ULONG_PTR key;
    void* ctx;
    if (DeviceIoControl(helper, 0x12024, &p, sizeof(p), &p, sizeof(p), &bytes, &ov) || GetLastError() != 997)
        fail("local close pending\n");
    if (closesocket(watched) || !GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) ||
        bytes != sizeof(p) || ctx != &ov || key != 42 || p.count != 1 || p.mask != 32 || p.status)
        fail("local close packet\n");
    CloseHandle(helper);
    CloseHandle(port);
}

WS int WSAIoctl(Socket, DWORD, void*, DWORD, void*, DWORD, DWORD*, void*, void*);
WS int setsockopt(Socket, int, int, const void*, int);
WS int getsockopt(Socket, int, int, void*, int*);
WS int getpeername(Socket, Addr*, int*);

static void udp_message(Socket a, Socket b, Addr local) {
    typedef struct { Addr* address; int length; Buffer* data; DWORD count; Buffer control; DWORD flags; } Msg;
    typedef struct { ULONG_PTR length; DWORD level, type, address, index, extra; } Packet;
    DWORD rxid[] = {0xf689d7c8, 0x436b6f1f, 0x4fe5538a, 0x22c351e3};
    DWORD txid[] = {0xa441e712, 0x43ca754f, 0xee0da784, 0x6d60cf44};
    int (*receive)(Socket, Msg*, DWORD*, Overlapped*, void*) = 0;
    int (*transmit)(Socket, Msg*, DWORD, DWORD*, Overlapped*, void*) = 0;
    DWORD n, enabled = 1;
    if (WSAIoctl(a, 0xc8000006, rxid, 16, &receive, sizeof(receive), &n, 0, 0) ||
        WSAIoctl(b, 0xc8000006, txid, 16, &transmit, sizeof(transmit), &n, 0, 0) ||
        setsockopt(a, 0, 19, &enabled, 4)) fail("packet info setup\n");
    Addr peer;
    char data[4];
    Buffer rx = {sizeof(data), data}, tx = {3, "pkt"};
    Packet in = {0}, out = {28, 0, 51, local.address};
    Msg request = {&peer, 16, &rx, 1, {sizeof(in), (char*)&in}};
    Msg send = {&local, 16, &tx, 1, {sizeof(out), (char*)&out}};
    Overlapped ov = {0};
    ov.event = CreateEventA(0, 1, 0, 0);
    if (!ov.event || receive(a, &request, &n, &ov, 0) != -1 || WSAGetLastError() != 997) fail("RecvMsg pending\n");
    if (transmit(b, &send, 0, &n, 0, 0) || n != 3) fail("SendMsg\n");
    if (WaitForSingleObject(ov.event, 2000) || ov.status || ov.bytes != 3 || data[2] != 't' ||
        peer.address != local.address || request.flags || request.control.size != 24 || in.length != 24 ||
        in.level || in.type != 19 || in.address != local.address || !in.index) fail("RecvMsg packet info\n");
    CloseHandle(ov.event);
}
static void connect_ex(Socket server, Addr local, DWORD initial) {
    DWORD id[] = {0x25a207b9, 0x4660ddf3, 0xe576e98e, 0x3e06748c};
    BOOL (__stdcall *start)(Socket, Addr*, int, void*, DWORD, DWORD*, Overlapped*) = 0;
    Socket s = socket(2, 1, 6);
    Addr src = {2, 0, 0x0100007f};
    DWORD n;
    if (bind(s, &src, 16) || WSAIoctl(s, 0xc8000006, id, 16, &start, sizeof(start), &n, 0, 0)) fail("ConnectEx lookup\n");
    Overlapped ov = {0};
    ov.event = CreateEventA(0, 1, 0, 0);
    if (!start(s, &local, 16, initial ? "first" : 0, initial, &n, &ov) && WSAGetLastError() != 997)
        fail("ConnectEx submit\n");
    if (WaitForSingleObject(ov.event, 2000) || ov.status || ov.bytes != initial) fail("ConnectEx result\n");
    Addr remote;
    int len = 16;
    if (setsockopt(s, 0xffff, 0x7010, 0, 0) || getpeername(s, &remote, &len) || remote.port != local.port)
        fail("connect context\n");
    Socket peer = accept(server, 0, 0);
    char buf[5];
    if (initial && (recv(peer, buf, 5, 0) != 5 || buf[0] != 'f' || buf[4] != 't')) fail("initial send\n");
    if (peer == (Socket)-1 || closesocket(peer) || closesocket(s)) fail("ConnectEx close\n");
    CloseHandle(ov.event);
}

typedef BOOL (*AcceptFn)(Socket, Socket, void*, DWORD, DWORD, DWORD, DWORD*, Overlapped*);
typedef void (*AddressFn)(void*, DWORD, DWORD, DWORD, Addr**, int*, Addr**, int*);
static AcceptFn accept_ex;
static AddressFn addresses;

static void accept_extensions(Socket server, Addr local) {
    DWORD id[] = {0xb5367df1, 0x11cfcbac, 0x8000ca95, 0x92a1485f}, n;
    if (WSAIoctl(server, 0xc8000006, id, 16, &accept_ex, sizeof(accept_ex), &n, 0, 0)) fail("AcceptEx lookup\n");
    ++id[0];
    if (WSAIoctl(server, 0xc8000006, id, 16, &addresses, sizeof(addresses), &n, 0, 0)) fail("address lookup\n");
    for (DWORD initial = 0; initial <= 8; initial += 8) {
        Socket peer = socket(2, 1, 6), client = socket(2, 1, 6);
        char buf[72];
        Overlapped ov = {0};
        ov.event = CreateEventA(0, 1, 0, 0);
        if (accept_ex(server, peer, buf, initial, 32, 32, &n, &ov) || WSAGetLastError() != 997)
            fail("AcceptEx pending\n");
        if (connect(client, &local, 16)) fail("AcceptEx connect\n");
        if (initial && (WaitForSingleObject(ov.event, 10) != WAIT_TIMEOUT || send(client, "hi", 2, 0) != 2))
            fail("AcceptEx early\n");
        if (WaitForSingleObject(ov.event, 2000) || ov.status || ov.bytes != (initial ? 2 : 0) ||
            (initial && (buf[0] != 'h' || buf[1] != 'i'))) fail("AcceptEx data\n");
        Addr *here, *there, src;
        int a, b, len = 16;
        addresses(buf, initial, 32, 32, &here, &a, &there, &b);
        if (getsockname(client, &src, &len) || a != 16 || b != 16 || !here || !there || here->port != local.port ||
            there->port != src.port || here->address != local.address || there->address != local.address)
            fail("AcceptEx addresses\n");
        if (setsockopt(peer, 0xffff, 0x700b, &server, sizeof(server)) || getpeername(peer, &src, &len) ||
            src.port != there->port || send(peer, "x", 1, 0) != 1 || recv(client, buf, 1, 0) != 1 || buf[0] != 'x')
            fail("accept context\n");
        closesocket(peer);
        closesocket(client);
        CloseHandle(ov.event);
    }
}

static void connect_event(Addr local, int expected) {
    Socket client = socket(2, 1, 6);
    HANDLE event = CreateEventA(0, 1, 0, 0);
    NetworkEvents events;
    if (WSAEventSelect(client, event, 16)) fail("event select\n");
    if (connect(client, &local, 16) && WSAGetLastError() != 10035) fail("event connect\n");
    if (WaitForSingleObject(event, 2000) || WSAEnumNetworkEvents(client, event, &events) ||
        events.mask != 16 || events.errors[4] != expected) fail("connect notification\n");
    closesocket(client);
    CloseHandle(event);
}

static void tcp_errors(void) {
    // Keep the port allocated but not listening so refusal is deterministic.
    Socket server = socket(2, 1, 6), client = socket(2, 1, 6);
    Addr local = {2, 0, 0x0100007f};
    int len = 16;
    if (bind(server, &local, 16) || getsockname(server, &local, &len)) fail("error bind\n");
    connect_event(local, 10061);
    if (connect(client, &local, len) != -1 || WSAGetLastError() != 10061) fail("refused\n");
    closesocket(client);
    client = socket(2, 1, 6);
    if (listen(server, 4) || connect(client, &local, len)) fail("reset connect\n");
    Socket peer = accept(server, 0, 0);
    // Subscribing to both FD_READ and FD_ACCEPT must not turn incoming
    // bytes on a connected stream into a pending connection notification.
    HANDLE event = CreateEventA(0, 1, 0, 0);
    NetworkEvents events;
    char byte;
    DWORD blocking = 0;
    if (WSAEventSelect(client, event, 1 | 8) || send(peer, "z", 1, 0) != 1 ||
        WaitForSingleObject(event, 2000) || WSAEnumNetworkEvents(client, event, &events) ||
        events.mask != 1 || recv(client, &byte, 1, 0) != 1 || byte != 'z' ||
        WSAEventSelect(client, 0, 0) || ioctlsocket(client, FIONBIO, &blocking)) fail("read notification\n");
    CloseHandle(event);
    connect_event(local, 0);
    WORD abortive[] = {1, 0};
    if (setsockopt(peer, 0xffff, 0x80, abortive, 4) || closesocket(peer)) fail("reset close\n");
    char data;
    if (recv(client, &data, 1, 0) != -1 || WSAGetLastError() != 10054) fail("reset receive\n");
    closesocket(client);
    closesocket(server);
}

// Cancel after the connection has reached the initial-data phase. Reuse the
// same accept socket and OVERLAPPED immediately after the event is signaled.
static void cancel_initial(Socket server, Addr local) {
    Socket peer = socket(2, 1, 6);
    Overlapped op = {0};
    op.event = CreateEventA(0, 1, 0, 0);
    DWORD n;
    char buf[65];
    for (int pass = 0; pass < 2; ++pass) {
        Socket client = socket(2, 1, 6);
        if (accept_ex(server, peer, buf, 1, 32, 32, &n, &op) || WSAGetLastError() != 997 ||
            connect(client, &local, 16) || WaitForSingleObject(op.event, 10) != WAIT_TIMEOUT)
            fail("pending initial read\n");
        if (!pass) {
            if (!CancelIoEx((HANDLE)server, &op) || WaitForSingleObject(op.event, 2000) ||
                (DWORD)op.status != 0xc0000120) fail("cancel initial read\n");
        } else if (send(client, "z", 1, 0) != 1 || WaitForSingleObject(op.event, 2000) ||
                   op.status || op.bytes != 1 || buf[0] != 'z') fail("reuse initial read\n");
        closesocket(client);
    }
    closesocket(peer);
    CloseHandle(op.event);
}

static void stress_accept(Socket server, Addr local) {
    enum { width = 8, rounds = 8 };
    HANDLE port = CreateIoCompletionPort((HANDLE)server, 0, 0xace, 1);
    if (!port) fail("accept port\n");
    static Overlapped ops[width];
    static char buffers[width][65];
    Socket peers[width], clients[width];
    DWORD bytes;
    ULONG_PTR key;
    void* ctx;
    for (int round = 0; round < rounds; ++round) {
        DWORD seen = 0, payloads = 0;
        for (int i = 0; i < width; ++i) {
            peers[i] = socket(2, 1, 6);
            test_zero(&ops[i], sizeof(ops[i]));
            if (accept_ex(server, peers[i], buffers[i], 1, 32, 32, &bytes, &ops[i]) || WSAGetLastError() != 997)
                fail("batch accept\n");
        }
        // Cancel one slot before any connections exist, then reuse it.
        int slot = round % width;
        if (!CancelIoEx((HANDLE)server, &ops[slot]) || GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) ||
            GetLastError() != 995 || ctx != &ops[slot] || key != 0xace || bytes) fail("accept cancellation\n");
        if (accept_ex(server, peers[slot], buffers[slot], 1, 32, 32, &bytes, &ops[slot]) || WSAGetLastError() != 997)
            fail("accept reuse\n");
        for (int i = 0; i < width; ++i) {
            clients[i] = socket(2, 1, 6);
            char id = (char)(round * width + i);
            if (connect(clients[i], &local, 16) || send(clients[i], &id, 1, 0) != 1) fail("batch send\n");
        }
        for (int i = 0; i < width; ++i) {
            if (!GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 2000) || key != 0xace || bytes != 1)
                fail("batch completion\n");
            int j = 0;
            while (j < width && ctx != &ops[j]) ++j;
            if (j == width || (seen & (1u << j)) || ops[j].status || ops[j].bytes != 1) fail("duplicate accept\n");
            seen |= 1u << j;
            int id = buffers[j][0] - round * width;
            if (id < 0 || id >= width || (payloads & (1u << id))) fail("batch payload\n");
            payloads |= 1u << id;
        }
        for (int i = 0; i < width; ++i)
            if (closesocket(peers[i]) || closesocket(clients[i])) fail("batch close\n");
    }
    if (GetQueuedCompletionStatus(port, &bytes, &key, &ctx, 0) || GetLastError() != WAIT_TIMEOUT)
        fail("extra completion\n");
    CloseHandle(port);
}

static void tcp_short_send(Socket sender, Socket receiver) {
    enum { total = 1024 * 1024 };
    static char payload[total], buf[32768];
    DWORD mode = 1, seed = 1;
    int capacity = 65536;
    if (setsockopt(sender, SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) ||
        setsockopt(receiver, SOL_SOCKET, SO_RCVBUF, &capacity, sizeof(capacity)) ||
        ioctlsocket(sender, FIONBIO, &mode) || ioctlsocket(receiver, FIONBIO, &mode))
        fail("short send setup\n");
    for (int i = 0; i < total; ++i) {
        seed = seed * 1664525u + 1013904223u;
        payload[i] = (char)(seed >> 24);
    }

    // Withhold reads until the sender stalls. Drain exactly the accepted
    // prefix before waiting for writability and retrying the unsent suffix.
    int sent = 0, received = 0, partial = 0, blocked = 0;
    for (int step = 0; step < 1024; ++step) {
        if (sent < total) {
            int n = send(sender, payload + sent, total - sent, 0);
            if (n == -1) {
                if (WSAGetLastError() != WSAEWOULDBLOCK) fail("short send error\n");
                if (!partial) fail("missing short send\n");
                blocked = 1;
            } else {
                if (n <= 0 || n > total - sent) fail("short send count\n");
                if (n < total - sent) partial = 1;
                sent += n;
                if (sent < total) continue;
                if (!blocked) fail("missing send backpressure\n");
                if (shutdown(sender, 1)) fail("short send shutdown\n");
            }
        }
        while (received < sent || sent == total) {
            Set rd = {1, {receiver}};
            Timeout timeout = {2, 0};
            if (select(0, &rd, 0, 0, &timeout) != 1) fail("short send read wait\n");
            int n = recv(receiver, buf, sizeof(buf), 0);
            if (!n && received == total) return;
            if (n <= 0 || n > sent - received) fail("short send stream length\n");
            for (int i = 0; i < n; ++i)
                if (buf[i] != payload[received++]) fail("short send data\n");
        }
        Set wr = {1, {sender}};
        Timeout timeout = {2, 0};
        if (select(0, 0, &wr, 0, &timeout) != 1) fail("short send resume\n");
    }
    fail("short send step limit\n");
}

static void tcp_loopback(void) {
    Socket server = socket(2, 1, 6), client = socket(2, 1, 6);
    Addr local = {2, 0, 0x0100007f}, remote;
    int len = 16;
    tcp_errors();
    if (bind(server, &local, len) || listen(server, 4) || getsockname(server, &local, &len)) fail("listen\n");
    if (connect(client, &local, len)) fail("connect\n");
    Set rd = {1, {server}};
    Timeout timeout = {1, 0};
    if (select(0, &rd, 0, 0, &timeout) != 1) fail("listen select\n");
    Socket peer = accept(server, &remote, &len);
    if (peer == (Socket)-1 || remote.address != local.address || !remote.port) fail("accept\n");
    char buf[8];
    if (send(client, "tcp", 3, 0) != 3 || shutdown(client, 1)) fail("send tcp\n");
    if (recv(peer, buf, 3, 0) != 3 || buf[0] != 't' || buf[2] != 'p' || recv(peer, buf, 1, 0)) fail("tcp eof\n");
    if (send(peer, "r", 1, 0) != 1 || recv(client, buf, 1, 0) != 1 || buf[0] != 'r') fail("reply\n");
    tcp_short_send(peer, client);
    connect_ex(server, local, 0);
    connect_ex(server, local, 5);
    accept_extensions(server, local);
    cancel_initial(server, local);
    stress_accept(server, local);
    if (closesocket(peer) || closesocket(client) || closesocket(server)) fail("tcp close\n");
}

void mainCRTStartup(void) {
    ULONG_PTR data[64];
    int rc = WSAStartup(0x202, data);
    if (rc) test_fail("startup\n", rc);
    Socket a = socket(2, 2, 17), b = socket(2, 2, 17);
    if (a == (Socket)-1 || b == (Socket)-1) fail("socket\n");
    DWORD enable = 1, value = 0;
    int length = sizeof(value);
    if (setsockopt(a, SOL_SOCKET, 0x3005, &enable, sizeof(enable)) ||
        getsockopt(a, SOL_SOCKET, 0x3005, &value, &length) || value != 1 || length != 4 ||
        getsockopt(b, SOL_SOCKET, 0x3005, &value, &length) || value) fail("random port option\n");
    Addr local = {2, 0, 0x0100007f}, peer;
    int size = sizeof(local);
    if (bind(a, &local, size) || bind(b, &local, size)) fail("bind\n");
    if (getsockname(a, &local, &size) || !local.port || size != 16) fail("name\n");
    Set rd = {2, {b, a}};
    Timeout timeout = {0, 10000};
    if (select(0, &rd, 0, 0, &timeout) || rd.count) fail("select timeout\n");
    if (sendto(b, "udp", 3, 0, &local, size) != 3) fail("send\n");
    PollFd fds[] = {{b, 0x100, 0}, {a, 0x100, 0}};
    if (WSAPoll(fds, 2, 1000) != 1 || fds[0].returned || !(fds[1].returned & 0x100)) fail("poll ready\n");
    rd.count = 2;
    rd.sockets[0] = b;
    rd.sockets[1] = a;
    if (select(0, &rd, 0, 0, &timeout) != 1 || rd.count != 1 || rd.sockets[0] != a) fail("select ready\n");
    char buf[8];
    if (recvfrom(a, buf, 8, 0, &peer, &size) != 3 || peer.address != local.address || !peer.port ||
        buf[0] != 'u' || buf[1] != 'd' || buf[2] != 'p') fail("receive\n");
    udp_message(a, b, local);
    async_poll(a, b, local);
    udp_async(a, b, local);
    if (closesocket(a) || closesocket(b)) fail("close\n");
    tcp_loopback();
    poll_local_close();
    if (WSACleanup()) fail("cleanup\n");
    test_out("winsock ok\n");
    ExitProcess(0);
}
