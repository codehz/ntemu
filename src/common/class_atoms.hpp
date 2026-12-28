#pragma once
#include <string_view>
#include "nt.hpp"

namespace nt {

// USER32's lazy registration table (x64 RVA d9150, stride 64) supplies
// the SERVERINFO indices, not the string atom values. Reserve those once
// in the session atom table so CreateWindow by atom sees the same IDs.
struct ClassAtom {
    u16 index, atom;
    std::u16string_view name;
};
inline constexpr ClassAtom class_atoms[] = {
    {0, 0xc000, u"Button"}, {1, 0xc001, u"Edit"}, {2, 0xc002, u"Static"},
    {3, 0xc003, u"ListBox"}, {4, 0xc004, u"ScrollBar"}, {5, 0xc005, u"ComboBox"},
    {6, 0xc006, u"MDIClient"}, {7, 0xc007, u"ComboLBox"},
    {9, 0xc009, u"DDEMLMom"}, {11, 0xc00b, u"DDEMLAnsiClient"},
    {12, 0xc00c, u"DDEMLUnicodeClient"}, {13, 0xc00d, u"DDEMLAnsiServer"},
    {14, 0xc00e, u"DDEMLUnicodeServer"}, {15, 0xc00f, u"IME"},
    {16, 0xc010, u"Ghost"}, {18, 32770, u"#32770"}, {20, 0xc014, u"UMenu"},
};

inline void init_class_atoms(u64 server_info) {
    auto atoms = reinterpret_cast<u16*>(server_info + 0x364);
    for (auto& entry : class_atoms) atoms[entry.index] = entry.atom;
}

} // namespace nt
