#pragma once
#include "nt.hpp"

namespace nt::keyboard {
// Indexed by evdev code. Low byte is the message VK, then set-1 scan
// and extended bit, already aligned for shifting into the message LPARAM.
constexpr u32 physical(u32 code, bool numeric) {
    constexpr u8 base[] = {
        0,27,'1','2','3','4','5','6','7','8','9','0',0xbd,0xbb,8,9,
        'Q','W','E','R','T','Y','U','I','O','P',0xdb,0xdd,13,17,
        'A','S','D','F','G','H','J','K','L',0xba,0xde,0xc0,16,0xdc,
        'Z','X','C','V','B','N','M',0xbc,0xbe,0xbf,16,0x6a,18,32,20,
        0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x90,0x91,
        0x67,0x68,0x69,0x6d,0x64,0x65,0x66,0x6b,0x61,0x62,0x63,0x60,0x6e
    };
    constexpr u8 navigation[] = {36,38,33,0x6d,37,12,39,0x6b,35,40,34,45,46};
    if (code < sizeof(base)) {
        u32 vk = code >= 71 && !numeric ? navigation[code - 71] : base[code];
        return vk | (code << 8) | (code == 69 ? 0x10000 : 0);
    }
    switch (code) {
        case 86: return 0x056e2;
        case 87: return 0x0577a;
        case 88: return 0x0587b;
        case 96: return 0x11c0d;
        case 97: return 0x11d11;
        case 98: return 0x1356f;
        case 99: return 0x1372c;
        case 100: return 0x13812;
        case 102: return 0x14724;
        case 103: return 0x14826;
        case 104: return 0x14921;
        case 105: return 0x14b25;
        case 106: return 0x14d27;
        case 107: return 0x14f23;
        case 108: return 0x15028;
        case 109: return 0x15122;
        case 110: return 0x1522d;
        case 111: return 0x1532e;
        case 119: return 0x04513;
        case 125: return 0x15b5b;
        case 126: return 0x15c5c;
        case 127: // KEY_COMPOSE (PC application key)
        case 139: return 0x15d5d; // KEY_MENU
        default: return 0;
    }
}

constexpr u32 sided(u32 vk, u32 scan) {
    if (vk == 16) return (scan & 255) == 0x36 ? 0xa1 : 0xa0;
    if (vk == 17 || vk == 18) return 0xa2 + (vk - 17) * 2 + (scan > 255);
    return vk;
}

// Queue snapshot bits 2..4 double as accelerator flags; bits 5..10
// distinguish the sides even when key-up has already reached the server.
constexpr u32 modifier_bit(u32 vk) {
    if (vk >= 16 && vk <= 18) return 4u << (vk - 16);
    if (vk >= 0xa0 && vk <= 0xa5) return 32u << (vk - 0xa0);
    return 0;
}
} // namespace nt::keyboard
