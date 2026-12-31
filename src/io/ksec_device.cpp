#include "ksec_device.hpp"

#include <algorithm>
#include <cstring>
#include <map>

#include "cm_rpc.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "vm.hpp"

namespace nt {
namespace {
using Text = std::u16string;
using Names = std::vector<Text>;
constexpr char16_t root[] = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Cryptography\\";
constexpr u32 all_functions = 1, all_providers = 2;
constexpr size_t max_name = 255, max_entries = 1024;

// bcrypt.dll sends self-relative offsets, not pointers. Capture the strings
// before making any blocking CM calls (input and output may also overlap).
struct ResolveRequest {
    u32 magic, op;
    u64 context;
    u32 interface, reserved;
    u64 function, provider;
    u32 mode, flags;
};
static_assert(sizeof(ResolveRequest) == 48);

bool capture(u64 base, u32 size, u64 offset, Text& out) {
    if (offset == UINT64_MAX) return true;
    if (offset < sizeof(ResolveRequest) || offset >= size || offset % 2) return false;
    auto count = std::min<size_t>((size - offset) / 2, max_name + 1);
    out.resize(count);
    std::memcpy(out.data(), gp<void>(base + offset), count * 2);
    auto end = out.find(u'\0');
    if (end == Text::npos) return false;
    out.resize(end);
    return out.find(u'\\') == Text::npos;
}

struct Key {
    u64 object = 0;
    explicit Key(const Text& path, u32 access = 1) {
        cm::Request req;
        req.name = root + path;
        req.access = access;
        cm::Reply reply;
        if (ok(cm::call(req, reply))) object = reply.object;
    }
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() { if (object) client().release_object(object); }

    RegValue query(const char16_t* name) const {
        if (!object) return {};
        cm::Request req;
        req.op = cm::Command::QueryValue;
        req.key = object;
        req.name = name;
        cm::Reply reply;
        if (!ok(cm::call(req, reply)) || reply.values.size() != 1) return {};
        return std::move(reply.values.front());
    }

    Names strings(const char16_t* name, u32 type = 7) const {
        auto value = query(name);
        if (value.type != type || value.data.empty() || value.data.size() % 2 || value.data.size() > 65536) return {};
        Text data(value.data.size() / 2, 0);
        std::memcpy(data.data(), value.data.data(), value.data.size());
        Names result;
        for (size_t pos = 0; pos < data.size() && data[pos];) {
            auto end = data.find(u'\0', pos);
            if (end == Text::npos || end - pos > max_name || result.size() == max_entries) return {};
            result.emplace_back(data, pos, end - pos);
            pos = end + 1;
        }
        return result;
    }
};

Text interface_name(u32 id) {
    Text name(8, u'0');
    for (int i = 7; i >= 0; --i, id >>= 4) name[i] = u"0123456789ABCDEF"[id & 15];
    return name;
}

NTSTATUS interfaces(const Text& context, std::vector<u32>& ids) {
    Key key(context, 8); // KEY_ENUMERATE_SUB_KEYS
    if (!key.object) return st::NOT_FOUND;
    cm::Request req;
    req.op = cm::Command::EnumKey;
    req.key = key.object;
    req.options = cm::kEnumWithoutStats;
    for (; req.index < max_entries; ++req.index) {
        cm::Reply reply;
        auto status = cm::call(req, reply);
        if (status == st::NO_MORE_ENTRIES) return st::SUCCESS;
        if (!ok(status)) return status;
        if (reply.key.name.size() != 8) continue;
        u32 id = 0;
        for (auto ch : upcase(std::move(reply.key.name))) {
            auto digit = std::u16string_view(u"0123456789ABCDEF").find(ch);
            if (digit == Text::npos) { id = 0; break; }
            id = id * 16 + digit;
        }
        if (id) ids.push_back(id);
    }
    return st::INSUFFICIENT_RESOURCES;
}

struct Image {
    Text file;
    u32 flags = 0;
    Names functions;
};
struct Match {
    u32 interface;
    Text function, provider;
    const Image *user, *kernel;
};

// Cache registrations only within this request. Configuration determines
// preference, but each image must actually register the requested function.
struct Resolution {
    std::map<Text, Image> images;
    std::vector<Match> matches;

    const Image* image(const Text& path, const Text& id, const Text& function) {
        auto [it, fresh] = images.try_emplace(path + id);
        auto& image = it->second;
        if (fresh) {
            Key key(path + u"\\" + id);
            image.functions = key.strings(u"Functions");
            if (image.functions.empty()) return nullptr;
            auto flags = key.query(u"Flags");
            if (flags.type == 4 && flags.data.size() == 4) std::memcpy(&image.flags, flags.data.data(), 4);
            auto names = Key(path).strings(u"Image", 1);
            if (names.size() == 1) image.file = std::move(names.front());
        }
        if (image.file.empty() || std::ranges::find(image.functions, function) == image.functions.end()) return nullptr;
        return &image;
    }

    NTSTATUS select(const ResolveRequest& request, const Text& context, const Text& function, const Text& provider) {
        const Text local = u"Configuration\\Local\\";
        auto config = local + (context.empty() ? u"Default" : context);
        std::vector<u32> ids;
        if (request.interface) ids.push_back(request.interface);
        else if (auto s = interfaces(config, ids); !ok(s)) return s;
        for (auto interface : ids) {
            auto id = interface_name(interface);
            auto path = config + u"\\" + id;
            for (auto& name : Key(path).strings(u"Functions")) {
                if (!function.empty() && upcase(name) != function) continue;
                if (name.find(u'\\') != Text::npos) continue;
                auto providers = Key(path + u"\\" + name).strings(u"Providers");
                // Named contexts such as SSL can specify only a function order.
                if (providers.empty() && !context.empty() && context != u"DEFAULT")
                    providers = Key(local + u"Default\\" + id + u"\\" + name).strings(u"Providers");
                for (auto& candidate : providers) {
                    if (!provider.empty() && upcase(candidate) != provider) continue;
                    if (candidate.find(u'\\') != Text::npos) continue;
                    auto base = u"Providers\\" + candidate;
                    auto* user = request.mode & 1 ? image(base + u"\\UM", id, name) : nullptr;
                    auto* kernel = request.mode & 2 ? image(base + u"\\KM", id, name) : nullptr;
                    if (!user && !kernel) continue;
                    if (matches.size() == max_entries) return st::INSUFFICIENT_RESOURCES;
                    matches.push_back({interface, name, candidate, user, kernel});
                    if (!(request.flags & all_providers)) break;
                }
                if (!matches.empty() && !(request.flags & all_functions)) return st::SUCCESS;
            }
        }
        return matches.empty() ? st::NOT_FOUND : st::SUCCESS;
    }
};

// CRYPT_PROVIDER_REFS, its pointer array, then the individual x64 records.
// bcrypt.dll rebases every non-null offset relative to the start of the reply.
std::vector<u64> encode(const std::vector<Match>& matches) {
    std::vector<u64> words(2 + matches.size());
    words[0] = matches.size();
    words[1] = 16;
    auto string = [&](const Text& text) {
        size_t index = words.size();
        words.resize(index + text.size() / 4 + 1);
        std::memcpy(words.data() + index, text.data(), text.size() * 2);
        return index * 8;
    };
    auto image = [&](const Image* ref) -> u64 {
        if (!ref) return UINT64_MAX;
        auto name = string(ref->file);
        auto offset = words.size() * 8;
        words.insert(words.end(), {name, ref->flags});
        return offset;
    };
    for (size_t i = 0; i < matches.size(); ++i) {
        auto& match = matches[i];
        auto function = string(match.function), provider = string(match.provider);
        auto user = image(match.user), kernel = image(match.kernel);
        words[2 + i] = words.size() * 8;
        words.insert(words.end(), {match.interface, function, provider, 0, UINT64_MAX, user, kernel});
    }
    return words;
}
}  // namespace

NTSTATUS resolve_providers(u64 input, u32 inlen, u64 output, u32 outlen, u64& written) {
    ResolveRequest request;
    if (inlen < sizeof(request)) return st::INVALID_PARAMETER;
    std::memcpy(&request, gp<void>(input), sizeof(request));
    Text context, function, provider;
    if (!request.mode || request.mode > 3 || (request.flags & ~(all_functions | all_providers)) ||
        !capture(input, inlen, request.context, context) || !capture(input, inlen, request.function, function) ||
        !capture(input, inlen, request.provider, provider) || (!request.interface && function.empty()))
        return st::INVALID_PARAMETER;
    Resolution resolution;
    auto status = resolution.select(request, upcase(context), upcase(function), upcase(provider));
    LOG_TRACE("[ksec] resolve %s/%x/%s/%s mode %x flags %x -> %x (%zu)", narrow(context).c_str(),
              request.interface, narrow(function).c_str(), narrow(provider).c_str(), request.mode,
              request.flags, status, resolution.matches.size());
    if (!ok(status)) return status;
    auto reply = encode(resolution.matches);
    u32 size = reply.size() * sizeof(u64);
    if (outlen < 8) return st::BUFFER_TOO_SMALL;
    written = outlen < size ? 8 : size;
    if (!AddressSpace::get().writable(output, written)) return st::ACCESS_VIOLATION;
    if (outlen < size) {
        const u32 needed[] = {st::BUFFER_TOO_SMALL, size};
        std::memcpy(gp<void>(output), needed, sizeof(needed));
        return st::BUFFER_OVERFLOW;
    }
    std::memcpy(gp<void>(output), reply.data(), size);
    return st::SUCCESS;
}
}  // namespace nt
