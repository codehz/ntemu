#pragma once
#include "win.h"

__declspec(dllimport) HANDLE CreateIconFromResourceEx(void*, DWORD, BOOL, DWORD, int, int, unsigned);

// RIFF ACON containing three CUR files. Four unequal steps revisit frame 0,
// and the first step is not the first image in the file.
static void* animation_resource(DWORD* size) {
    enum { side = 24, dib = 40 + side * side * 4 + side * 4, cur = 22 + dib };
    static struct {
        DWORD riff, size, acon, anih, length, header, frames, steps, width, height, depth, planes, rate, flags;
        DWORD rates, rates_size, delays[4], seq, seq_size, order[4], list, list_size, fram;
        unsigned char data[3 * (8 + cur)];
    } ani = {
        0x46464952, 0, 0x4e4f4341, 0x68696e61, 36, 36, 3, 4, 0, 0, 0, 0, 6, 3,
        0x65746172, 16, {6, 12, 9, 18}, 0x20716573, 16, {1, 0, 2, 0},
        0x5453494c, 4 + sizeof(ani.data), 0x6d617266, {0}
    };
    static const DWORD colors[] = {0xffff6600, 0xff0088ff, 0xff00cc66};
    static const unsigned char hotspots[] = {7, 5, 9};
    for (unsigned i = 0; i < 3; ++i) {
        unsigned char* p = ani.data + i * (8 + cur);
        // Packed little-endian CUR directory followed by a bottom-up DIB.
        p[0] = 'i'; p[1] = 'c'; p[2] = 'o'; p[3] = 'n';
        p[4] = cur & 255; p[5] = cur >> 8;
        p += 8;
        p[2] = 2; p[4] = 1; p[6] = p[7] = side;
        p[10] = hotspots[i]; p[12] = 7;
        p[14] = dib & 255; p[15] = dib >> 8; p[18] = 22;
        p += 22;
        p[0] = 40; p[4] = side; p[8] = 2 * side; p[12] = 1; p[14] = 32;
        p += 40;
        for (int y = side - 1; y >= 0; --y) for (int x = 0; x < side; ++x) {
            int dx = x - hotspots[i], dy = y - 7;
            int r = dx * dx + dy * dy;
            DWORD pixel = r <= 25 ? (!dx || !dy ? colors[i] : 0xffffffff) :
                          r <= 36 ? 0xff101820 : (x >= 12 && x < 22 && y >= 13 && y < 22) ? colors[i] : 0;
            for (int b = 0; b < 4; ++b) *p++ = (unsigned char)(pixel >> (8 * b));
        }
    }
    *size = (DWORD)(ani.data + sizeof(ani.data) - (unsigned char*)&ani);
    ani.size = *size - 8;
    return &ani;
}

static HANDLE animated_cursor(void) {
    DWORD size;
    void* data = animation_resource(&size);
    return CreateIconFromResourceEx(data, size, 0, 0x30000, 24, 24, 0);
}
