#pragma once
#include <map>
#include <string>
#include "nt.hpp"

namespace nt::proto {
struct BufIn;
struct BufOut;
}

namespace nt::server {

class AtomTable {
public:
    AtomTable();
    enum Mode { Find, Add, Pin, Message, Property };
    NTSTATUS resolve(const std::u16string& name, u16& id, Mode mode);
    void retain_property(u16 id);
    void release_property(u16 id);
    void request(u64 pid, proto::BufIn& in, proto::BufOut& out);
    void release_process(u64 pid);

private:
    struct Entry {
        std::u16string name;
        u32 refs = 0;
        u32 properties = 0;
        bool pinned = false;
    };
    std::map<std::u16string, u16> names_;
    std::map<u16, Entry> entries_;
    // Class references expire with the registering process, unlike global atoms.
    std::map<u64, std::map<u16, u32>> classes_;
    u32 next_ = 0xc000;
    NTSTATUS release(u16 id, bool property);
};

}  // namespace nt::server
