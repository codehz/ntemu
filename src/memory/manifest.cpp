#include "image.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "vm.hpp"

#include <expat.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <strings.h>

namespace nt {
namespace {
// Process-default assembly binding, fixed before LdrInitializeThunk runs.
std::u16string controls;

std::string_view process_manifest(u64 base, const ImageInfo& img) {
    const u32 size = img.resource_size;
    if (!size || u64(img.resource_rva) + size > img.size_of_image ||
        !AddressSpace::get().readable(base + img.resource_rva, size)) return {};
    auto root = gp<u8>(base + img.resource_rva);
    auto get = [&](u32 offset) {
        u32 value;
        std::memcpy(&value, root + offset, sizeof(value));
        return value;
    };
    u32 offset = 0;
    // RT_MANIFEST, CREATEPROCESS_MANIFEST_RESOURCE_ID, first language.
    for (u32 id : {24u, 1u, 0u}) {
        if (u64(offset) + 16 > size) return {};
        auto counts = get(offset + 12);
        u32 count = (counts >> 16) + (counts & 0xffff);
        offset += 16;
        if (count > (size - offset) / 8) return {};
        while (count && id && get(offset) != id) {
            --count;
            offset += 8;
        }
        if (!count) return {};
        u32 entry = get(offset + 4);
        if (bool(entry >> 31) != bool(id)) return {};
        offset = entry & 0x7fffffff;
    }
    if (u64(offset) + 16 > size) return {};
    u32 rva = get(offset), bytes = get(offset + 4);
    if (!bytes || bytes > 1024 * 1024 || u64(rva) + bytes > img.size_of_image ||
        !AddressSpace::get().readable(base + rva, bytes)) return {};
    return {gp<char>(base + rva), bytes};
}

struct Dependency {
    XML_Parser parser = nullptr;
    int depth = 0, assembly = 0;
    std::string token;
};

void start(void* data, const char* tag, const char** attrs) {
    auto& dep = *static_cast<Dependency*>(data);
    ++dep.depth;
    if (auto colon = std::strrchr(tag, ':')) tag = colon + 1;
    if (!std::strcmp(tag, "dependentAssembly")) dep.assembly = dep.depth;
    if (!dep.assembly || dep.depth != dep.assembly + 1 || std::strcmp(tag, "assemblyIdentity")) return;
    auto attr = [&](const char* key) {
        for (auto a = attrs; *a; a += 2) if (!std::strcmp(*a, key)) return a[1];
        return "";
    };
    auto arch = attr("processorArchitecture");
    if (strcasecmp(attr("name"), "Microsoft.Windows.Common-Controls") ||
        std::strcmp(attr("version"), "6.0.0.0") || strcasecmp(attr("type"), "win32") ||
        (std::strcmp(arch, "*") && strcasecmp(arch, "amd64"))) return;
    std::string token = attr("publicKeyToken");
    if (token.size() != 16 || token.find_first_not_of("0123456789abcdefABCDEF") != token.npos) return;
    for (auto& c : token) if (c >= 'A' && c <= 'F') c += 'a' - 'A';
    dep.token = std::move(token);
}

void end(void* data, const char*) {
    auto& dep = *static_cast<Dependency*>(data);
    if (dep.depth-- == dep.assembly) dep.assembly = 0;
}
}  // namespace

void activate_manifest(u64 base, const ImageInfo& img) {
    auto xml = process_manifest(base, img);
    if (xml.empty()) return;
    auto parser = XML_ParserCreate(nullptr);
    if (!parser) return;
    Dependency dep;
    dep.parser = parser;
    XML_SetUserData(parser, &dep);
    XML_SetElementHandler(parser, start, end);
    XML_SetStartDoctypeDeclHandler(parser, [](void* p, const char*, const char*, const char*, int) {
        XML_StopParser(static_cast<Dependency*>(p)->parser, XML_FALSE);
    });
    bool parsed = XML_Parse(parser, xml.data(), xml.size(), XML_TRUE) == XML_STATUS_OK;
    XML_ParserFree(parser);
    if (!parsed || dep.token.empty()) return;
    namespace fs = std::filesystem;
    fs::path store = fs::path(fs_root()) / "Windows/WinSxS";
    std::string prefix = "amd64_microsoft.windows.common-controls_" + dep.token + "_6.0.";
    std::pair<u32, u32> best{};
    std::error_code ec;
    for (fs::directory_iterator it(store, ec), last; !ec && it != last; it.increment(ec)) {
        auto name = it->path().filename().string();
        if (!name.starts_with(prefix)) continue;
        auto limit = name.data() + name.size();
        std::pair<u32, u32> version;
        auto build = std::from_chars(name.data() + prefix.size(), limit, version.first);
        if (build.ec != std::errc{} || build.ptr == limit || *build.ptr != '.') continue;
        auto revision = std::from_chars(build.ptr + 1, limit, version.second);
        if (revision.ec != std::errc{} || !std::string_view(revision.ptr, limit).starts_with("_none_") ||
            version <= best || !fs::is_regular_file(it->path() / "comctl32.dll", ec) ||
            !fs::is_regular_file(store / "Manifests" / (name + ".manifest"), ec)) continue;
        best = version;
        controls = u"\\??\\C:\\Windows\\WinSxS\\" + widen(name) + u"\\comctl32.dll";
    }
    LOG_TRACE("[sxs] Common Controls 6: %s", controls.empty() ? "not installed" : narrow(controls).c_str());
}

const std::u16string& common_controls_path() { return controls; }
}  // namespace nt
