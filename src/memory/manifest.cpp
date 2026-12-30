#include "image.hpp"
#include "manifest.hpp"
#include "dpi.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "vm.hpp"

#include <expat.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <cctype>
#include <strings.h>
#include <locale.h>
#include <wctype.h>

namespace nt {
namespace {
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

struct Identity {
    std::string name, version, arch, token, type;
};

struct File {
    std::string name;
    struct Class { std::string name; bool versioned; };
    std::vector<Class> classes;
};

struct Assembly {
    Identity id;
    std::vector<Identity> dependencies;
    std::vector<File> files;
    std::u16string source, directory;
    std::string aware, awareness;
};

struct Parser {
    XML_Parser parser;
    Assembly& result;
    int depth = 0, assembly = 0, file = 0, settings = 0, capture = 0;
    bool root = false;
    std::string* text = nullptr;
};

void start(void* data, const char* tag, const char** attrs) {
    auto& dep = *static_cast<Parser*>(data);
    ++dep.depth;
    if (auto colon = std::strrchr(tag, ':')) tag = colon + 1;
    if (dep.depth == 1) dep.root = !std::strcmp(tag, "assembly");
    if (!std::strcmp(tag, "dependentAssembly")) dep.assembly = dep.depth;
    if (!std::strcmp(tag, "windowsSettings")) dep.settings = dep.depth;
    if (dep.settings && dep.depth == dep.settings + 1 &&
        (!std::strcmp(tag, "dpiAware") || !std::strcmp(tag, "dpiAwareness"))) {
        dep.capture = dep.depth;
        dep.text = !std::strcmp(tag, "dpiAware") ? &dep.result.aware : &dep.result.awareness;
        dep.text->clear();
    }
    auto attr = [&](const char* key) {
        for (auto a = attrs; *a; a += 2) if (!std::strcmp(*a, key)) return a[1];
        return "";
    };
    if (!std::strcmp(tag, "assemblyIdentity")) {
        Identity id{attr("name"), attr("version"), attr("processorArchitecture"),
                    attr("publicKeyToken"), attr("type")};
        if (dep.assembly && dep.depth == dep.assembly + 1) dep.result.dependencies.push_back(std::move(id));
        else if (dep.depth == 2) dep.result.id = std::move(id);
    } else if (dep.depth == 2 && !std::strcmp(tag, "file")) {
        dep.file = dep.depth;
        dep.result.files.push_back({attr("name"), {}});
    } else if (dep.file && dep.depth == dep.file + 1 && !std::strcmp(tag, "windowClass")) {
        auto& classes = dep.result.files.back().classes;
        classes.push_back({{}, strcasecmp(attr("versioned"), "no") != 0});
        dep.capture = dep.depth;
        dep.text = &classes.back().name;
    }
}

void end(void* data, const char*) {
    auto& dep = *static_cast<Parser*>(data);
    if (dep.depth == dep.file) dep.file = 0;
    if (dep.depth == dep.capture) dep.text = nullptr;
    if (dep.depth == dep.settings) dep.settings = 0;
    if (dep.depth-- == dep.assembly) dep.assembly = 0;
}

u32 manifest_context(const Assembly& dep) {
    auto trim = [](std::string_view s) {
        constexpr auto spaces = " \r\n\t";
        s.remove_prefix(std::min(s.size(), s.find_first_not_of(spaces)));
        return s.substr(0, s.find_last_not_of(spaces) + 1);
    };
    auto equal = [](std::string_view s, std::string_view name) {
        return s.size() == name.size() && !strncasecmp(s.data(), name.data(), s.size());
    };
    // Newer manifests specify ordered fallbacks, independent of XML tag order.
    std::string_view list = dep.awareness;
    while (!list.empty()) {
        auto comma = list.find(',');
        auto value = trim(list.substr(0, comma));
        if (equal(value, "PerMonitorV2")) return dpi_monitor_v2;
        if (equal(value, "PerMonitor")) return dpi_monitor;
        if (equal(value, "System")) return dpi_system;
        if (equal(value, "Unaware")) return dpi_unaware;
        if (comma == list.npos) break;
        list.remove_prefix(comma + 1);
    }
    auto value = trim(dep.aware);
    if (equal(value, "true/pm") || equal(value, "pm")) return dpi_monitor;
    if (equal(value, "true")) return dpi_system;
    return equal(value, "false") ? dpi_unaware : 0;
}

bool parse(std::string_view xml, Assembly& result) {
    if (xml.empty() || xml.size() > 8 * 1024 * 1024) return false;
    auto parser = XML_ParserCreate(nullptr);
    if (!parser) return false;
    Parser dep{parser, result};
    XML_SetUserData(parser, &dep);
    XML_SetElementHandler(parser, start, end);
    XML_SetCharacterDataHandler(parser, [](void* data, const char* text, int size) {
        auto& dep = *static_cast<Parser*>(data);
        if (dep.text && dep.depth == dep.capture) dep.text->append(text, size);
    });
    XML_SetStartDoctypeDeclHandler(parser, [](void* p, const char*, const char*, const char*, int) {
        XML_StopParser(static_cast<Parser*>(p)->parser, XML_FALSE);
    });
    bool parsed = XML_Parse(parser, xml.data(), xml.size(), XML_TRUE) == XML_STATUS_OK;
    XML_ParserFree(parser);
    if (!parsed || !dep.root || result.dependencies.size() > 128 || result.files.size() > 4096 ||
        result.id.version.size() > 23) return false;
    size_t classes = 0;
    for (const auto& f : result.files) {
        classes += f.classes.size();
        if (f.name.empty() || f.name.size() > 1024 || classes > 4096) return false;
        for (const auto& c : f.classes) if (c.name.empty() || c.name.size() > 1024) return false;
    }
    return true;
}

// Match the installed native assembly in the requested major/minor line.
// Select by numeric build/revision, not directory enumeration order.
bool bind(const Identity& id, Assembly& result) {
    if (strcasecmp(id.type.c_str(), "win32") || (id.arch != "*" && strcasecmp(id.arch.c_str(), "amd64")) ||
        id.token.size() != 16 || id.token.find_first_not_of("0123456789abcdefABCDEF") != id.token.npos ||
        id.name.empty() || id.name.size() > 128 || id.name.find_first_of("/\\:") != id.name.npos) return false;
    auto first = id.version.find('.');
    if (first == id.version.npos || id.version.size() > 23) return false;
    auto dot = id.version.find('.', first + 1);
    if (dot == id.version.npos) return false;
    namespace fs = std::filesystem;
    fs::path store = fs::path(fs_root()) / "Windows/WinSxS";
    std::string prefix = "amd64_" + id.name + "_" + id.token + "_" + id.version.substr(0, dot + 1);
    std::transform(prefix.begin(), prefix.end(), prefix.begin(), [](unsigned char c) { return std::tolower(c); });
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
            (!result.directory.empty() && version <= best)) continue;
        auto path = store / "Manifests" / (name + ".manifest");
        std::error_code error;
        auto bytes = fs::file_size(path, error);
        if (error || bytes > 1024 * 1024) continue;
        std::string xml(bytes, 0);
        Assembly candidate;
        if (!std::ifstream(path, std::ios::binary).read(xml.data(), bytes) || !parse(xml, candidate)) continue;
        auto& actual = candidate.id;
        auto installed = id.version.substr(0, dot + 1) + name.substr(prefix.size(), revision.ptr - name.data() - prefix.size());
        if (strcasecmp(actual.name.c_str(), id.name.c_str()) || strcasecmp(actual.token.c_str(), id.token.c_str()) ||
            strcasecmp(actual.arch.c_str(), "amd64") || strcasecmp(actual.type.c_str(), "win32") ||
            actual.version != installed)
            continue;
        if (std::any_of(candidate.files.begin(), candidate.files.end(), [&](auto& file) {
                return file.name.find_first_of("/\\:") != file.name.npos || file.name == ".." ||
                       !fs::is_regular_file(it->path() / file.name, error);
            })) continue;
        best = version;
        candidate.directory = widen(name);
        candidate.source = u"C:\\Windows\\WinSxS\\Manifests\\" + candidate.directory + u".manifest";
        result = std::move(candidate);
    }
    return !result.directory.empty();
}

// ACTIVATION_CONTEXT_DATA v1. All stored offsets are byte offsets. Roster
// entries use the view base; string indices use their section base. Only
// the redirected class name is relative to its individual record.
struct Blob {
    std::vector<u32> words;
    u32 size() const { return words.size() * 4; }
    u32 reserve(u32 bytes) {
        u32 offset = size();
        words.resize(words.size() + (bytes + 3) / 4);
        return offset;
    }
    void put(u32 at, std::initializer_list<u32> values) {
        std::copy(values.begin(), values.end(), words.begin() + at / 4);
    }
    u32 string(std::u16string_view s) {
        auto at = reserve((s.size() + 1) * 2);
        std::memcpy(words.data() + at / 4, s.data(), s.size() * 2);
        return at;
    }
};

u32 bytes(std::u16string_view s) { return s.size() * 2; }

// Expat supplies UTF-8 even for manifests embedded as UTF-16 resources.
std::u16string utf16(const std::string& text) {
    return std::filesystem::path(text).u16string();
}

struct Index {
    u32 hash, key, length, data, size, roster;
};
static_assert(sizeof(Index) == 24);

struct Section {
    Blob& blob;
    u32 base, cursor;
    std::vector<Index> index;

    Section(Blob& b, u32 count) : blob(b), base(b.reserve(44)), cursor(b.reserve(count * sizeof(Index))) {}

    void add(u32 roster, const std::u16string& name) {
        u32 hash = 0;
        static locale_t unicode = newlocale(LC_CTYPE_MASK, "C.UTF-8", nullptr);
        for (char16_t c : name) {
            if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
            else if (c >= 128 && unicode) c = towupper_l(c, unicode);
            hash = hash * 65599 + c;
        }
        auto key = blob.string(name);
        index.push_back({hash, key - base, bytes(name), blob.size() - base, 0, roster});
    }

    void finish(u32 toc, u32 id, u32 user_size = 0) {
        // Small sorted string tables need no separate hash buckets.
        std::sort(index.begin(), index.end(), [](auto& a, auto& b) { return a.hash < b.hash; });
        blob.put(base, {0x64487353, 44, 1, 1, 3, u32(index.size()), cursor - base, 1, 0,
                        user_size ? u32(cursor - base + index.size() * sizeof(Index)) : 0, user_size});
        for (auto& i : index) {
            blob.put(cursor, {i.hash, i.key, i.length, i.data, i.size, i.roster});
            cursor += sizeof(Index);
        }
        blob.put(toc, {id, base, blob.size() - base, 1});
    }
};

std::u16string identity(const Identity& id) {
    std::string result = id.name;
    auto attribute = [&](const char* key, const std::string& value) {
        if (!value.empty()) result += std::string(",") + key + "=\"" + value + '"';
    };
    attribute("processorArchitecture", id.arch);
    attribute("publicKeyToken", id.token);
    attribute("type", id.type);
    attribute("version", id.version);
    return utf16(result);
}

void assembly_section(Blob& b, u32 toc, u32 roster, const std::vector<Assembly>& assemblies,
                      const std::u16string& directory) {
    Section section(b, assemblies.size());
    b.put(roster, {20, 1, u32(assemblies.size() + 1), roster + 20, section.base});
    b.put(roster + 20, {1}); // invalid roster index zero
    auto global = b.reserve(56);
    b.put(global + 40, {2, bytes(directory), b.string(directory) - global, 1});
    u32 global_size = b.size() - global;
    b.put(global, {global_size});
    for (u32 i = 0; i < assemblies.size(); ++i) {
        const auto& a = assemblies[i];
        section.add(i + 1, i ? utf16(a.id.name) : u"");
        auto& key = section.index.back();
        auto info = b.reserve(108);
        auto encoded = identity(a.id);
        b.put(info, {108, i ? 0u : 0x11u, bytes(encoded), b.string(encoded) - section.base,
                     2, bytes(a.source), b.string(a.source) - section.base});
        b.put(info + 36, {1});
        b.put(info + 64, {1});
        if (i) b.put(info + 80, {bytes(a.directory), b.string(a.directory) - section.base});
        key.size = b.size() - info;
        b.put(roster + 20 + (i + 1) * 24, {i ? 0u : 2u, key.hash, i ? section.base + key.key : 0,
                                             key.length, info, key.size});
    }
    section.finish(toc, 1, global_size);
}

u64 encode(const std::vector<Assembly>& assemblies, const std::u16string& directory) {
    u32 files = 0, classes = 0;
    for (const auto& a : assemblies) {
        files += a.files.size();
        for (const auto& f : a.files) classes += f.classes.size();
        if (files > 8192 || classes > 8192) return 0;
    }
    Blob b;
    b.reserve(32);
    auto roster = b.reserve(20 + 24 * (assemblies.size() + 1));
    auto toc = b.reserve(16 + 3 * 16);
    b.put(toc, {16, 3, toc + 16, 2});
    assembly_section(b, toc + 16, roster, assemblies, directory);
    Section dll(b, files);
    for (u32 i = 0; i < assemblies.size(); ++i) {
        for (const auto& f : assemblies[i].files) {
            dll.add(i + 1, utf16(f.name));
            // NTDLL appends the basename to the directory from the roster.
            b.put(b.reserve(20), {20, 2});
            dll.index.back().size = 20;
        }
    }
    dll.finish(toc + 32, 2);
    Section window(b, classes);
    for (u32 i = 0; i < assemblies.size(); ++i) {
        const auto& a = assemblies[i];
        for (const auto& f : a.files) for (const auto& c : f.classes) {
            auto name = utf16(c.name), module = utf16(f.name);
            auto resolved = c.versioned ? widen(a.id.version) + u"!" + name : name;
            window.add(i + 1, name);
            auto record = b.reserve(24);
            auto target = b.string(resolved);
            b.put(record, {24, 0, bytes(resolved), target - record, bytes(module), b.string(module) - window.base});
            window.index.back().size = b.size() - record;
        }
    }
    window.finish(toc + 48, 3);
    b.put(0, {0x78746341, 32, 1, b.size(), toc, 0, roster, 0});
    auto& vm = AddressSpace::get();
    u64 address = 0, size = b.size();
    if (!ok(vm.map_view(address, size, MEM_MAPPED, PAGE_READWRITE, -1, 0, false, {}))) return 0;
    std::memcpy(gp<void>(address), b.words.data(), size);
    u32 old;
    if (!ok(vm.protect(address, size, PAGE_READONLY, old))) {
        vm.unmap_view(address);
        return 0;
    }
    return address;
}

u64 build(std::string_view xml, std::u16string_view source, std::u16string_view directory, bool process) {
    std::vector<Assembly> assemblies(1);
    if (!parse(xml, assemblies.front())) return 0;
    if (process) {
        if (auto dpi = manifest_context(assemblies.front())) set_manifest_dpi(dpi);
    }
    if (source.starts_with(u"\\??\\")) source.remove_prefix(4);
    if (directory.starts_with(u"\\??\\")) directory.remove_prefix(4);
    if (directory.empty()) directory = source.substr(0, source.find_last_of(u'\\') + 1);
    std::u16string root(directory);
    if (!root.empty() && root.back() != u'\\') root += u'\\';
    assemblies.front().source = source;
    for (size_t i = 0; i < assemblies.size(); ++i) {
        auto dependencies = std::move(assemblies[i].dependencies);
        for (const auto& id : dependencies) {
            Assembly next;
            if (!bind(id, next)) continue;
            if (std::any_of(assemblies.begin(), assemblies.end(), [&](auto& a) { return a.directory == next.directory; }))
                continue;
            LOG_TRACE("[sxs] binding %s", narrow(next.directory).c_str());
            if (assemblies.size() >= 128) return 0;
            assemblies.push_back(std::move(next));
        }
    }
    return encode(assemblies, root);
}
}  // namespace

u64 process_activation_context(u64 base, const ImageInfo& img, std::u16string_view source) {
    return build(process_manifest(base, img), source, {}, true);
}

u64 build_activation_context(std::string_view xml, std::u16string_view source, std::u16string_view directory) {
    return build(xml, source, directory, false);
}
}  // namespace nt
