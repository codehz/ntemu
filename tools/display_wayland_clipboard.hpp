#pragma once
#include "display.hpp"
#include "display_text.hpp"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <poll.h>
#include <unistd.h>
#include <wayland-client.h>

namespace nt {
struct WaylandClipboard {
    using Clock = std::chrono::steady_clock;
    static constexpr auto lifetime = std::chrono::seconds(3);
    static constexpr size_t slots = 5; // One import, up to four concurrent readers.
    static constexpr const char* types[] = {"text/plain;charset=utf-8", "text/plain;charset=UTF-8",
                                            "UTF8_STRING", "text/plain"};
    struct Transfer {
        int fd = -1;
        size_t offset{};
        Clock::time_point deadline{};

        void stop() {
            if (fd >= 0) close(fd);
            fd = -1;
        }
    } reader, writers[slots - 1];

    wl_data_device_manager* manager{};
    wl_data_device* device{};
    wl_data_source* source{};
    wl_data_offer *announced{}, *selection{};
    const char *preferred{}, *mime{};
    u32 global{};
    u64 revision{};
    bool changed{}, pending{}, connected{};
    std::u16string assembling, buffer;
    std::string incoming, published;

    static WaylandClipboard& self(void* data) { return *static_cast<WaylandClipboard*>(data); }

    static bool nonblocking(int fd) {
        int flags = fcntl(fd, F_GETFL);
        return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    void send(const char* type, int fd) {
        if (!published.empty() && std::any_of(std::begin(types), std::end(types),
                [type](const char* t) { return !strcmp(type, t); })) {
            for (auto& w : writers) {
                if (w.fd >= 0) continue;
                if (!nonblocking(fd)) break;
                w = {fd, 0, Clock::now() + lifetime};
                return;
            }
        }
        close(fd);
    }

    void release() {
        for (auto& w : writers) w.stop();
        if (source) wl_data_source_destroy(source);
        source = nullptr;
        published.clear();
    }

    static inline const wl_data_source_listener source_events{
        .target = [](void*, wl_data_source*, const char*) {},
        .send = [](void* data, wl_data_source*, const char* type, int fd) { self(data).send(type, fd); },
        .cancelled = [](void* data, wl_data_source*) { self(data).release(); },
        .dnd_drop_performed = [](void*, wl_data_source*) {},
        .dnd_finished = [](void*, wl_data_source*) {},
        .action = [](void*, wl_data_source*, u32) {},
    };

    void cancel() {
        reader.stop();
        incoming.clear();
        if (selection) wl_data_offer_destroy(selection);
        selection = nullptr;
        changed = false;
    }

    static inline const wl_data_offer_listener offer_events{
        .offer = [](void* data, wl_data_offer*, const char* type) {
            auto& best = self(data).preferred;
            for (auto t : types) {
                if (best == t) break;
                if (!strcmp(type, t)) {
                    best = t;
                    break;
                }
            }
        },
        .source_actions = [](void*, wl_data_offer*, u32) {},
        .action = [](void*, wl_data_offer*, u32) {},
    };

    // data_offer and its MIME events immediately precede either enter (DND)
    // or selection. Never treat a drag as a clipboard change.
    static inline const wl_data_device_listener device_events{
        .data_offer = [](void* data, wl_data_device*, wl_data_offer* offer) {
            auto& c = self(data);
            c.announced = offer;
            c.preferred = nullptr;
            wl_data_offer_add_listener(offer, &offer_events, data);
        },
        .enter = [](void* data, wl_data_device*, u32, wl_surface*, wl_fixed_t, wl_fixed_t, wl_data_offer* offer) {
            if (offer) wl_data_offer_destroy(offer);
            self(data).announced = nullptr;
        },
        .leave = [](void*, wl_data_device*) {},
        .motion = [](void*, wl_data_device*, u32, wl_fixed_t, wl_fixed_t) {},
        .drop = [](void*, wl_data_device*) {},
        .selection = [](void* data, wl_data_device*, wl_data_offer* offer) {
            auto& c = self(data);
            c.cancel();
            c.selection = offer;
            c.mime = offer ? c.preferred : nullptr;
            c.announced = nullptr;
            c.changed = true;
        },
    };

    void bind(wl_registry* registry, u32 id, u32 version, wl_seat* seat) {
        if (manager || version < 3 || !clipboard_enabled(true)) return;
        global = id;
        manager = static_cast<wl_data_device_manager*>(
            wl_registry_bind(registry, id, &wl_data_device_manager_interface, 3));
        attach(seat);
    }

    void attach(wl_seat* seat) {
        if (!manager || !seat || device) return;
        device = wl_data_device_manager_get_data_device(manager, seat);
        wl_data_device_add_listener(device, &device_events, this);
        if (connected) return;
        connected = true;
        std::signal(SIGPIPE, SIG_IGN);
        DisplayPacket ready{};
        ready.kind = DisplayPacket::Clipboard;
        ready.flags = 1;
        ready.message = 1;
        ready.owner = 1; // No owner query before focus; don't overwrite a host selection on reconnect.
        display_send(ready);
    }

    void detach() {
        cancel();
        release();
        pending = false;
        if (announced) wl_data_offer_destroy(announced);
        announced = nullptr;
        if (device) wl_data_device_release(device);
        device = nullptr;
    }

    void shutdown() {
        detach();
        if (manager) wl_data_device_manager_destroy(manager);
        manager = nullptr;
    }

    void remove(u32 id, wl_seat* seat) {
        if (manager && id == global) shutdown();
        else if (device && !seat) detach();
    }

    void receive(const DisplayPacket& p) {
        if (!connected || !clipboard_receive(p, assembling)) return;
        buffer.swap(assembling);
        assembling.clear();
        cancel();
        revision = p.revision;
        pending = device != nullptr;
    }

    void publish(u32 serial) {
        pending = false;
        bool owned = source != nullptr;
        release();
        if (buffer.empty() || buffer.find(u'\0') != buffer.size() - 1 ||
            !convert_text("UTF-8", "UTF-16LE", buffer.data(), (buffer.size() - 1) * 2, published)) {
            if (owned) wl_data_device_set_selection(device, nullptr, serial);
            return;
        }
        source = wl_data_device_manager_create_data_source(manager);
        wl_data_source_add_listener(source, &source_events, this);
        for (auto type : types) wl_data_source_offer(source, type);
        wl_data_device_set_selection(device, source, serial);
    }

    void finish(bool valid) {
        if (!incoming.empty() && !incoming.back()) incoming.pop_back();
        std::u16string text;
        if (valid && incoming.find('\0') == std::string::npos &&
            convert_text("UTF-16LE", "UTF-8", incoming.data(), incoming.size(), text) &&
            text.size() < clipboard_limit) text.push_back(0);
        else text.clear();
        clipboard_send(text, revision, display_send);
        cancel();
    }

    void update(std::optional<u32> serial) {
        if (!device) return;
        // Process after dispatch: selection can precede keyboard.enter, and
        // losing focus invalidates an offer without clearing the clipboard.
        if (!serial) return cancel();
        if (pending) {
            cancel();
            return publish(*serial);
        }
        if (!changed) return;
        changed = false;
        if (source) return cancel(); // Our own offer, until source.cancelled.
        if (!mime) return finish(false);
        int pipefd[2];
        if (pipe2(pipefd, O_CLOEXEC) < 0) return finish(false);
        reader = {pipefd[0], 0, Clock::now() + lifetime};
        // Only our end is nonblocking: external writers may expect blocking I/O.
        bool ok = nonblocking(reader.fd);
        if (ok) wl_data_offer_receive(selection, mime, pipefd[1]);
        close(pipefd[1]);
        if (!ok) finish(false);
    }

    size_t prepare(pollfd* fds, int& timeout) const {
        size_t count = 0;
        auto add = [&](const Transfer& t, short events) {
            if (t.fd < 0) return;
            fds[count++] = {t.fd, events, 0};
            auto left = std::chrono::ceil<std::chrono::milliseconds>(t.deadline - Clock::now());
            int ms = std::max(0, int(left.count()));
            if (timeout < 0 || ms < timeout) timeout = ms;
        };
        add(reader, POLLIN);
        for (auto& w : writers) add(w, POLLOUT);
        return count;
    }

    void dispatch(const pollfd* fds, size_t count, bool focused) {
        if (!focused) cancel();
        if (!count) return;
        auto ready = [&](int fd) {
            for (size_t i = 0; i < count; ++i) if (fds[i].fd == fd) return fds[i].revents != 0;
            return false;
        };
        auto now = Clock::now();
        for (auto& w : writers) {
            if (w.fd < 0) continue;
            if (now >= w.deadline) w.stop();
            else if (ready(w.fd)) {
                auto n = write(w.fd, published.data() + w.offset, published.size() - w.offset);
                if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
                if (n <= 0 || (w.offset += n) == published.size()) w.stop();
            }
        }
        if (reader.fd < 0) return;
        if (now >= reader.deadline) return finish(false);
        if (!ready(reader.fd)) return;
        char bytes[8192];
        auto n = read(reader.fd, bytes, sizeof(bytes));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
        if (n <= 0) return finish(n == 0);
        if (incoming.size() + n > clipboard_limit * 3) return finish(false);
        incoming.append(bytes, n);
    }
};
} // namespace nt
