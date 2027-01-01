#include "font_cache.h"
#include "protocol.hpp"
#include "vm.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nt {
namespace {
// Only the embedded PE's dispatch thread enters here. The kernel server
// hands off one socket; it never sees the shared buffers or render traffic.
struct Peer {
    int fd;
    u64 address = 0;
};

std::vector<Peer*> peers;
int cache_fd = -1;
FontCache* cache;
unsigned used = alignof(CachedGlyph);

bool create_cache() {
    cache_fd = memfd_create("ntemu-glyphs", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (cache_fd < 0 || ftruncate(cache_fd, sizeof(FontCache))) return false;
    auto view = mmap(nullptr, sizeof(FontCache), PROT_READ | PROT_WRITE, MAP_SHARED, cache_fd, 0);
    if (view == MAP_FAILED) return false;
    cache = static_cast<FontCache*>(view);
    // Keep the sole existing writable mapping. Clients cannot map writable pages.
    return !fcntl(cache_fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL);
}

bool recycle() {
    // Pairs with FontRead: either the writer observes the pin, or the
    // reader observes recycling and bypasses the cache. Never wait for a peer.
    std::atomic_ref busy(cache->recycling);
    busy.store(1);
    bool idle = std::none_of(peers.begin(), peers.end(), [](Peer* peer) {
        return std::atomic_ref(reinterpret_cast<FontMessage*>(peer->address)->reading).load();
    });
    if (idle) {
        std::memset(cache->heads, 0, sizeof(cache->heads));
        used = alignof(CachedGlyph);
    }
    busy.store(0);
    return idle;
}

void publish(const FontMessage& m) {
    if (m.op != FontBitmap && m.op != FontGlyphs) return;
    for (unsigned i = 0; i < m.count; ++i) {
        bool bitmap = m.op == FontBitmap;
        auto key = bitmap ? GlyphKey::bitmap(m, m.glyphs[i]) : GlyphKey::metric(m, m.codes[i]);
        if (cache->find(key)) continue; // another client filled the same miss
        auto& mask = m.masks[i];
        unsigned bytes = bitmap ? ((mask.width + 3) & ~3u) * mask.rows : 0;
        unsigned size = sizeof(CachedGlyph) + bytes;
        if (used + size > sizeof(cache->arena) && !recycle()) return;
        std::atomic_ref head(cache->heads[key.bucket()]);
        auto entry = new (cache->arena + used) CachedGlyph;
        entry->key = key;
        entry->next = head.load(std::memory_order_relaxed);
        if (bitmap) {
            entry->mask = mask;
            entry->mask.offset = used + sizeof(CachedGlyph);
            std::memcpy(cache->arena + entry->mask.offset, m.data + mask.offset, bytes);
        } else entry->metric = m.glyphs[i];
        head.store(used, std::memory_order_release);
        used += size;
    }
}

void drop(Peer* peer) {
    std::erase(peers, peer);
    close(peer->fd); // removes the last reference from epoll
    if (peer->address) AddressSpace::get().unmap_view(peer->address);
    delete peer;
}

bool watch(int queue, int fd, Peer* peer) {
    epoll_event event{};
    event.events = EPOLLIN;
    event.data.ptr = peer;
    return !epoll_ctl(queue, EPOLL_CTL_ADD, fd, &event);
}

bool admit(int queue) {
    int fd;
    proto::Op op;
    std::span<const u8> body;
    if (!proto::recv_message(STDOUT_FILENO, op, body, fd, {}) || op != proto::Op::ConnectFont || fd < 0) {
        if (fd >= 0) close(fd);
        return false;
    }
    auto peer = new Peer{fd};
    int mem = memfd_create("ntemu-font-mailbox", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mem < 0 || ftruncate(mem, sizeof(FontMessage)) || fcntl(mem, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) ||
        !ok(AddressSpace::get().map_view(peer->address, sizeof(FontMessage), MEM_MAPPED, PAGE_READWRITE,
                                        mem, 0, true, nullptr)) || !watch(queue, fd, peer) ||
        !proto::send_message(fd, op, {}, mem) || !proto::send_message(fd, op, {}, cache_fd)) drop(peer);
    else peers.push_back(peer);
    if (mem >= 0) close(mem);
    return true;
}
} // namespace

// A single synchronous IOCTL replies to the previous request and borrows
// the next mailbox until the following call. epoll rotates ready clients;
// neither an idle peer nor one that stops reading can block the others.
FontMessage* next_font_request(u8 result) {
    static int queue = -1;
    static Peer* current;
    if (queue < 0) {
        queue = epoll_create1(EPOLL_CLOEXEC);
        if (queue < 0 || !watch(queue, STDOUT_FILENO, nullptr) || !create_cache()) return nullptr;
    }
    if (current) {
        if (result) publish(*reinterpret_cast<FontMessage*>(current->address));
        if (send(current->fd, &result, 1, MSG_NOSIGNAL) != 1) drop(current);
        current = nullptr;
    }
    for (;;) {
        epoll_event event;
        int n = epoll_wait(queue, &event, 1, -1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1) return nullptr;
        auto peer = static_cast<Peer*>(event.data.ptr);
        if (!peer) {
            if (!admit(queue)) return nullptr;
            continue;
        }
        u8 byte;
        if ((event.events & (EPOLLHUP | EPOLLERR)) || recv(peer->fd, &byte, 1, 0) != 1) {
            drop(peer);
            continue;
        }
        current = peer;
        return reinterpret_cast<FontMessage*>(peer->address);
    }
}
} // namespace nt
