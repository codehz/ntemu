#include <sys/random.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <unistd.h>
#include <poll.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

#include "afd.hpp"
#include "file_completion.hpp"
#include "file_handle.hpp"
#include "file_pending.hpp"
#include "ksec_device.hpp"
#include "pipe_message.hpp"
#include "nsi.hpp"
#include "tls.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "gdi/font_wire.h"

namespace nt {

NTSYS(NtDeviceIoControlFile) {
    // (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
    //  InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 iosb = c.arg(4), event = c.arg(1);
    u32 code = c.arg32(5);
    u64 inbuf = c.arg(6);
    u32 inlen = c.arg32(7);
    u64 outbuf = c.arg(8);
    u32 outlen = c.arg32(9);
    if (is_font_host && f->fd == STDOUT_FILENO && code == FontNextRequest) {
        auto& vm = AddressSpace::get();
        if (inlen != 1 || outlen != sizeof(FontMessage*)) return st::INVALID_PARAMETER;
        if (!vm.writable(iosb, sizeof(IoStatusBlock)) || !vm.readable(inbuf, 1) || !vm.writable(outbuf, outlen))
            return st::ACCESS_VIOLATION;
        auto m = next_font_request(*gp<u8>(inbuf));
        if (!m) return st::UNSUCCESSFUL;
        *gp<FontMessage*>(outbuf) = m;
        put_iosb(iosb, st::SUCCESS, outlen);
        return st::SUCCESS;
    }
    if (f->dev == File::Dev::Tls) {
        if (!AddressSpace::get().writable(iosb, sizeof(IoStatusBlock))) return st::ACCESS_VIOLATION;
        u64 bytes = 0;
        s = tls_ioctl(*f, code, inbuf, inlen, outbuf, outlen, bytes);
        if (ok(s)) complete_io(f, event, c.arg(2), c.arg(3), iosb, s, bytes, !file_is_sync(*f));
        else put_iosb(iosb, s, 0);
        return s;
    }
    if (f->dev == File::Dev::Nsi) {
        s = nsi_ioctl(code, inbuf, inlen);
        if (ok(s)) complete_io(f, event, c.arg(2), c.arg(3), iosb, s, 0, !file_is_sync(*f));
        else put_iosb(iosb, s, 0);
        return s;
    }
    // CMApi opens independently of device enumeration. No PnP driver services
    // these requests yet; reject before queuing or signaling a completion.
    if (f->dev == File::Dev::CmApi) return st::INVALID_DEVICE_REQUEST;
    if (f->dev == File::Dev::MountMgr) {
        // IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH / PATHS: counted target name
        // in, MOUNTMGR_VOLUME_PATHS containing a UTF-16 MULTI_SZ out.
        if (code != 0x6d0030 && code != 0x6d0034) return st::INVALID_DEVICE_REQUEST;
        if (inlen < 2 || outlen < 4) return st::BUFFER_TOO_SMALL;
        auto& as = AddressSpace::get();
        if (!as.readable(inbuf, inlen) || !as.writable(outbuf, outlen)) return st::ACCESS_VIOLATION;
        u32 bytes = *gp<u16>(inbuf);
        if (bytes % 2 || bytes > inlen - 2) return st::INVALID_PARAMETER;
        auto volume = upcase(std::u16string(gp<char16_t>(inbuf + 2), bytes / 2));
        char16_t paths[] = u"C:\0";
        if (volume == u"\\DEVICE\\HARDDISKVOLUME4") paths[0] = u'Z';
        else if (volume != u"\\DEVICE\\HARDDISKVOLUME3") return st::OBJECT_NAME_NOT_FOUND;
        *gp<u32>(outbuf) = sizeof(paths);
        if (outlen < 4 + sizeof(paths)) {
            put_iosb(iosb, st::BUFFER_OVERFLOW, 4);
            return st::BUFFER_OVERFLOW;
        }
        std::memcpy(gp<void>(outbuf + 4), paths, sizeof(paths));
        complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, 4 + sizeof(paths), !file_is_sync(*f));
        return st::SUCCESS;
    }
    if (f->dev == File::Dev::Ksec) {
        // CryptProtectMemory / CryptUnprotectMemory, same process only. The
        // caller owns a fixed-size in-place buffer and may move it before use.
        if (code == 0x39000e || code == 0x390012) {
            // SystemFunction040/041 also accept legacy 8-byte blocks (WinINet).
            if (inbuf != outbuf || inlen != outlen || !inlen || inlen % 8 || inlen > INT_MAX)
                return st::INVALID_PARAMETER;
            auto& vm = AddressSpace::get();
            if (!vm.readable(inbuf, inlen) || !vm.writable(outbuf, outlen)) return st::ACCESS_VIOLATION;
            struct ProcessKey {
                u8 key[32], legacy[24], iv[16];
                bool ready = RAND_priv_bytes(key, sizeof(key)) == 1 && RAND_priv_bytes(legacy, sizeof(legacy)) == 1 &&
                             RAND_bytes(iv, sizeof(iv)) == 1;
                ~ProcessKey() {
                    OPENSSL_cleanse(key, sizeof(key));
                    OPENSSL_cleanse(legacy, sizeof(legacy));
                }
            };
            static const ProcessKey secret{};
            std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
            auto* data = gp<u8>(inbuf);
            int written, tail;
            bool legacy = inlen % 16;
            if (!secret.ready || !ctx || !EVP_CipherInit_ex(ctx.get(), legacy ? EVP_des_ede3_cbc() : EVP_aes_256_cbc(),
                    nullptr, legacy ? secret.legacy : secret.key, secret.iv, code == 0x39000e) ||
                !EVP_CIPHER_CTX_set_padding(ctx.get(), 0) ||
                !EVP_CipherUpdate(ctx.get(), data, &written, data, inlen) || written != (int)inlen ||
                !EVP_CipherFinal_ex(ctx.get(), data + written, &tail) || tail) return st::UNSUCCESSFUL;
            complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, outlen, !file_is_sync(*f));
            return st::SUCCESS;
        }
        if (code == 0x390400) {
            if (inlen < 8 || !AddressSpace::get().readable(inbuf, inlen)) return st::INVALID_PARAMETER;
            u32 header[2];
            std::memcpy(header, gp<void>(inbuf), sizeof(header));
            if (header[0] != 0x1a2b3c4d) return st::INVALID_PARAMETER;
            if (!AddressSpace::get().writable(iosb, sizeof(IoStatusBlock))) return st::ACCESS_VIOLATION;
            LOG_TRACE("[ksec] configuration request %x", header[1]);
            if ((header[1] == 0x10500 || header[1] == 0x10501) && inlen == 104) {
                u64 handle;
                std::memcpy(&handle, gp<void>(inbuf + 96), sizeof(handle));
                auto notify = ref_as<Event>(handle, ObjType::Event, s);
                if (!notify) return s;
                {
                    std::lock_guard lk(f->mu);
                    auto& list = static_cast<KsecDevice&>(*f).notifications;
                    if (header[1] == 0x10500) list.push_back(std::move(notify));
                    else {
                        auto it = std::ranges::find(list, notify);
                        if (it == list.end()) return st::NOT_FOUND;
                        list.erase(it);
                    }
                }
                complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, 0, !file_is_sync(*f));
                return st::SUCCESS;
            }
            if (header[1] == 2 || header[1] == 0x20000 || header[1] == 0x10202 || header[1] == 0x10302) {
                u64 bytes = 0;
                s = query_cng_config(header[1], inbuf, inlen, outbuf, outlen, bytes);
                if (ok(s)) complete_io(f, event, c.arg(2), c.arg(3), iosb, s, bytes, !file_is_sync(*f));
                else if (s == st::BUFFER_OVERFLOW) put_iosb(iosb, s, bytes);
                return s;
            }
            return st::NOT_SUPPORTED;
        }
        return st::INVALID_DEVICE_REQUEST;
    }
    if (f->dev == File::Dev::Cng) {
        if (code == 0x390008) {
            if (outlen && !AddressSpace::get().writable(outbuf, outlen)) return st::ACCESS_VIOLATION;
            for (u32 done = 0; done < outlen;) {
                auto n = ::getrandom(gp<void>(outbuf + done), outlen - done, 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) return st::UNSUCCESSFUL;
                done += n;
            }
            complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, outlen, !file_is_sync(*f));
            return st::SUCCESS;
        }
        return st::INVALID_DEVICE_REQUEST;
    }
    if (f->dev == File::Dev::Afd) {
        u64 bytes = 0;
        std::unique_ptr<SocketMessage> packet;
        s = afd_ioctl(*f, code, inbuf, inlen, outbuf, outlen, bytes, packet);
        if (s == st::PENDING)
            return submit_socket(f, event, c.arg(2), c.arg(3), iosb, bytes, std::move(packet));
        // A truncated datagram was consumed. Keep the existing IOSB-only
        // notification policy for inline warnings, not for a pending completion.
        auto outcome = ok(s) || s == st::BUFFER_OVERFLOW ? IoDisposition::CompletedInline : IoDisposition::Rejected;
        publish_io(*f, {event, c.arg(2), c.arg(3), iosb}, outcome, s, bytes, !file_is_sync(*f));
        return s;
    }
    if (f->dev != File::Dev::Console) {
        LOG_TRACE("[ioctl] %x on non-console device", code);
        if (iosb) put_iosb(iosb, st::INVALID_DEVICE_REQUEST, 0);
        event_signal(event);
        return st::INVALID_DEVICE_REQUEST;
    }
    u64 info = 0;
    NTSTATUS r = console_ioctl(*f, code, inbuf, inlen, outbuf, outlen, info);
    if (iosb) put_iosb(iosb, r, info);
    event_signal(event);
    return r;
}

NTSYS(NtFsControlFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 iosb = c.arg(4), event = c.arg(1);
    if (f->dev == File::Dev::Console) {
        u64 info = 0;
        NTSTATUS r = console_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (iosb) put_iosb(iosb, r, info);
        event_signal(event);
        return r;
    }
    if (f->dev == File::Dev::Pipe) {
        u32 code = c.arg32(5);
        NTSTATUS r = st::INVALID_DEVICE_REQUEST;
        if (code == 0x00110018 && f->directory) {  // FSCTL_PIPE_WAIT
            u64 buf = c.arg(6);
            u32 len = c.arg32(7);
            if (len < 14) return st::INVALID_PARAMETER;
            if (!AddressSpace::get().readable(buf, len)) return st::ACCESS_VIOLATION;
            u32 bytes = *gp<u32>(buf + 8);
            if (!bytes || bytes % 2 || bytes > len - 14) return st::INVALID_PARAMETER;
            std::u16string name = u"\\Device\\NamedPipe\\";
            name.append(gp<char16_t>(buf + 14), bytes / 2);
            i64 fallback = 0;
            u64 deadline = 0;
            for (;;) {
                int fd = -1;
                r = client().wait_pipe(name, fd, fallback);
                if (r != st::PENDING) break;
                if (!deadline) {
                    i64 ticks = *gp<u8>(buf + 12) ? *gp<i64>(buf) : fallback;
                    u64 now = system_time_100ns();
                    deadline = ticks <= 0 ? now - u64(ticks) : u64(ticks);
                }
                pollfd pfd{fd, POLLIN, 0};
                for (;;) {
                    u64 now = system_time_100ns();
                    if (now >= deadline) {
                        r = st::IO_TIMEOUT;
                        break;
                    }
                    int ms = std::min<u64>((deadline - now + 9999) / 10000, INT32_MAX);
                    int n = ::poll(&pfd, 1, ms);
                    if (n > 0) break;
                    if (n < 0 && errno != EINTR) {
                        r = errno_status(errno);
                        break;
                    }
                }
                ::close(fd);
                if (r != st::PENDING) break;
            }
            complete_plain(event, iosb, r, 0);
            return r;
        }
        if (code == 0x0011400c) {  // FSCTL_PIPE_PEEK
            u64 buf = c.arg(8);
            u32 len = c.arg32(9), copied = 0;
            if (len < sizeof(PipePeek)) return st::BUFFER_TOO_SMALL;
            if (!AddressSpace::get().writable(buf, len)) return st::ACCESS_VIOLATION;
            r = pipe_peek(*f, *gp<PipePeek>(buf), len - sizeof(PipePeek), copied);
            complete_plain(event, iosb, r, ok(r) || r == st::BUFFER_OVERFLOW ? sizeof(PipePeek) + copied : 0);
            return r;
        }
        if (code == 0x00110008 && f->pipe_server_end) {  // FSCTL_PIPE_LISTEN
            // The client can win the race with ConnectNamedPipe. In that case
            // no overlapped request was queued, so do not signal completion.
            int fd = -1;
            r = client().listen_pipe(f->server_obj, fd);
            if (!ok(r)) return r;
            if (!file_is_sync(*f)) {
                auto listen = std::make_unique<SocketMessage>();
                listen->poll_fd = fd;
                listen->collect = [] { return 0u; };
                return submit_socket(f, event, c.arg(2), c.arg(3), iosb, 0, std::move(listen));
            }
            pollfd pfd{fd, POLLIN, 0};
            int n;
            do n = ::poll(&pfd, 1, -1); while (n < 0 && errno == EINTR && !thread_terminating());
            if (n < 0) r = errno_status(errno);
            ::close(fd);
        } else if (code == 0x00110004) r = st::SUCCESS;  // PIPE_DISCONNECT
        LOG_TRACE("[pipe] fsctl %x -> 0x%x", code, r);
        if (iosb) put_iosb(iosb, r, 0);
        event_signal(event);
        return r;
    }
    if (iosb) put_iosb(iosb, st::INVALID_DEVICE_REQUEST, 0);
    event_signal(event);
    return st::INVALID_DEVICE_REQUEST;
}

}  // namespace nt
