// Standalone Linux x86-64 probe. Executes trusted Windows code, not sandboxed.
#include "image.hpp"
#include "gdi/rop.hpp"
#include "gdi/raster_color.hpp"
#include "gdi/raster_clip.hpp"
#include "gdi/inverse_palette.hpp"
#include "gdi/stretch.hpp"
#include "gdi/raster_line.hpp"
#include "gdi/raster_effects.hpp"
#include <cairo/cairo.h>
#include <cmath>
#include <array>
#include <atomic>
#include <thread>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace nt {
namespace {
struct Point { int x, y; };
struct Rect { int left, top, right, bottom; };
struct SurfObj {
    u64 dhsurf, hsurf, dhpdev, hdev;
    Point size;
    u32 bytes;
    void *bits, *scan0;
    int delta;
    u32 unique, format;
    u16 type, flags;
};
struct Surface {
    u64 header[3];
    SurfObj obj;
    // The 32bpp blend path reads the palette from SURFACE+0x80.
    u8 reserved[0x80-0x18-sizeof(SurfObj)];
    void* palette;
    u8 private_state[0x278-0x88];
    void* alternate_target; // Null selects direct bitmap writes in EngBitBlt.
};
static_assert(offsetof(Surface,obj) == 0x18 && offsetof(SurfObj,format) == 0x48);
static_assert(offsetof(Surface,alternate_target) == 0x278);
using Copy = int (__attribute__((ms_abi)) *)(SurfObj*, SurfObj*, void*, void*, Rect*, Point*);
struct Brush { u32 color; void* realized; };
using Blt = int (__attribute__((ms_abi)) *)(SurfObj*, SurfObj*, SurfObj*, void*, void*, Rect*,
                                          Point*, Point*, Brush*, Point*, u32);
struct Vertex { int x, y; u16 red, green, blue, alpha; };
struct Blend { u8 op, flags, opacity, format; void* reserved[2]; void* translation; };
using Transparent = int (__attribute__((ms_abi)) *)(SurfObj*, SurfObj*, void*, void*, Rect*, Rect*, u32, u32);
using Alpha = int (__attribute__((ms_abi)) *)(SurfObj*, SurfObj*, void*, void*, Rect*, Rect*, Blend*);
using Gradient = int (__attribute__((ms_abi)) *)(SurfObj*, void*, void*, Vertex*, u32, u32*, u32, Rect*, Point*, u32);
using Stretch = int (__attribute__((ms_abi)) *)(SurfObj*, SurfObj*, SurfObj*, void*, void*, void*, Point*, Rect*, Rect*, Point*, u32);
struct Xlate;
struct Clip;
using GetPalette = u32 (__attribute__((ms_abi)) *)(Xlate*,u32,u32,u32*);
using EnumStart = u32 (__attribute__((ms_abi)) *)(Clip*,int,u32,u32,u32);
using EnumNext = int (__attribute__((ms_abi)) *)(Clip*,u32,void*);
using BuildInverse = void (__attribute__((ms_abi)) *)(void*,u32,const u32*,u32,u32*,u8*);
struct Engine {
    Copy copy; Blt blt; Transparent transparent; Alpha alpha; Gradient gradient; Stretch stretch;
    GetPalette palette; EnumStart start; EnumNext next;
    BuildInverse build_inverse;
    u64 base;
};
int __attribute__((ms_abi)) enum_path(void*,void*);

struct Palette {
    u64 header[3];
    u32 flags, entries;
    u32 generation{}, inverse_generation{};
    u8 reserved[0x68-0x28]{};
    u8* inverse{};
    u32* channels;
    Palette* owner{};
    Palette(u32 format, u32 count, u32* data) : header{}, flags(format), entries(count), channels(data) {}
};
static_assert(offsetof(Palette,inverse) == 0x68 && offsetof(Palette,channels) == 0x70 && offsetof(Palette,owner) == 0x78);
struct Xlate {
    u32 unique;
    u16 flags = 1, src_type, dst_type;
    u32 entries;
    void* table;
    u64 reserved[2];
    void* source_palette;
    void* target_palette;
    void* extra_palette;
    void* transform;
    u32 transform_state, extended_flags;
};
static_assert(offsetof(Xlate,source_palette) == 0x28 && offsetof(Xlate,target_palette) == 0x30);
static_assert(offsetof(Xlate,extended_flags) == 0x4c);
struct Session {
    u8 prefix[0x11c8];
    Xlate xlate;
};
static_assert(offsetof(Session,xlate) == 0x11c8);
static thread_local Session session{};
static std::atomic<unsigned> syncs, globals, thread_queries;
void* __attribute__((ms_abi)) base_rust_globals() { return nullptr; } // C++ scan storage
void* __attribute__((ms_abi)) current_win32_thread() {
    ++thread_queries;
    return nullptr; // No GUI thread attached to this host process.
}
struct DibInfo { u32 format; Point size; };
static thread_local Surface* active_dib;
int __attribute__((ms_abi)) create_dib(Surface**, const DibInfo*, void*, void*, u32, void*, u64, int, int, int, int);
void __attribute__((ms_abi)) destroy_surface(Surface** temporary) {
    if (!*temporary) return;
    if (*temporary != active_dib) std::abort();
    *temporary = active_dib = nullptr;
}
NTSTATUS __attribute__((ms_abi)) query_feature(u32, u32, u64*, void*) {
    return st::NOT_FOUND; // Use the image's default feature configuration.
}
// Each worker owns one scratch region at a time.
static thread_local void** guarded_region;
void __attribute__((ms_abi)) init_region(void** obj, u32 bytes) {
    *obj = std::calloc(1,bytes);
    if (!*obj) std::abort();
}
void __attribute__((ms_abi)) push_region(void** obj) {
    if (guarded_region) std::abort();
    guarded_region = obj;
}
void __attribute__((ms_abi)) pop_region(void** obj) {
    if (guarded_region != obj) std::abort();
    guarded_region = nullptr;
}
void __attribute__((ms_abi)) delete_region(void** obj) {
    if (guarded_region == obj) std::abort();
    std::free(*obj);
    *obj = nullptr;
}
void* __attribute__((ms_abi)) alloc_tmp(size_t bytes) { return std::malloc(bytes); }
void __attribute__((ms_abi)) free_tmp(void* buffer) { std::free(buffer); }
void* __attribute__((ms_abi)) session_state() {
    // EngStretchBlt reads the two mode flags at +0x1284 and +0x1288.
    static u32 modes[0x128c/4]{};
    static struct { u8 prefix[0x60]; u32* modes; } state{{},modes};
    return &state;
}
Session* __attribute__((ms_abi)) get_session() {
    ++globals;
    return &session;
}
void __attribute__((ms_abi)) sync_bitmap(void*, SurfObj* obj, Rect*, u32) {
    // CPU-owned memory has no pending device operations.
    if (obj->type || obj->dhpdev) std::abort();
    ++syncs;
}
[[noreturn]] void fail(const char* why) {
    std::fprintf(stderr,"win32k probe: %s\n",why);
    std::exit(1);
}

Engine load(const char* file) {
    int fd = open(file,O_RDONLY);
    if (fd < 0) fail("cannot open image");
    ImageInfo img;
    if (!ok(read_image_info(fd,img)) || img.machine != IMAGE_FILE_MACHINE_AMD64 || img.checksum != 0x438a9e)
        fail("expected win32kfull.sys 10.0.26100.9444 x64");
    auto base = reinterpret_cast<u8*>(img.image_base);
    if (mmap(base,img.size_of_image,PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,-1,0) != base) fail("preferred base unavailable");
    for (auto& s : img.sections) {
        if (u64(s.va)+s.raw_size > img.size_of_image ||
            pread(fd,base+s.va,s.raw_size,s.raw_off) != s.raw_size) fail("bad section");
    }
    if (pread(fd,base,img.size_of_headers,0) != img.size_of_headers) fail("bad header");
    close(fd);
    // No DriverEntry or guest VM. Only bind imports used by memory bitmaps.
    auto word = [&](u32 rva) { u32 v; std::memcpy(&v,base+rva,4); return v; };
    u32 imports = word(word(0x3c)+24+0x70+8);
    for (u32 d = imports; word(d); d += 20) {
        auto names = reinterpret_cast<const u64*>(base+word(d));
        auto slots = reinterpret_cast<u64*>(base+word(d+16));
        for (; *names; ++names, ++slots) {
            *slots = 0;
            if (*names >> 63) continue;
            auto name = reinterpret_cast<const char*>(base+*names+2);
            if (!std::strcmp(name,"?vSync@PDEVOBJ@@QEAAXPEAU_SURFOBJ@@PEAU_RECTL@@K@Z"))
                *slots = reinterpret_cast<u64>(sync_bitmap);
            if (!std::strcmp(name,"?bEnum@EPATHOBJ@@QEAAHPEAU_PATHDATA@@@Z"))
                *slots = reinterpret_cast<u64>(enum_path);
            if (!std::strcmp(name,"?Globals@Base@Gre@@YAAEAUSESSION_GLOBALS@12@XZ"))
                *slots = reinterpret_cast<u64>(get_session);
            if (!std::strcmp(name,"PsGetCurrentThreadWin32Thread"))
                *slots = reinterpret_cast<u64>(current_win32_thread);
            if (!std::strcmp(name,"RtlQueryFeatureConfiguration"))
                *slots = reinterpret_cast<u64>(query_feature);
            if (!std::strcmp(name,"??1SURFMEM@@QEAA@XZ"))
                *slots = reinterpret_cast<u64>(destroy_surface);
            if (!std::strcmp(name,"?bCreateDIB@SURFMEM@@QEAAHPEAU_DEVBITMAPINFO@@PEAX1K1_KHHHH@Z"))
                *slots = reinterpret_cast<u64>(create_dib);
            if (!std::strcmp(name,"AllocFreeTmpBuffer")) *slots = reinterpret_cast<u64>(alloc_tmp);
            if (!std::strcmp(name,"FreeTmpBuffer")) *slots = reinterpret_cast<u64>(free_tmp);
            if (!std::strcmp(name,"W32GetSessionState")) *slots = reinterpret_cast<u64>(session_state);
            if (!std::strcmp(name,"?vInitialize@RGNMEMOBJ@@QEAAXK@Z")) *slots = reinterpret_cast<u64>(init_region);
            if (!std::strcmp(name,"?vPushThreadGuardedObject@RGNMEMOBJ@@QEAAXXZ")) *slots = reinterpret_cast<u64>(push_region);
            if (!std::strcmp(name,"?vPopThreadGuardedObject@RGNMEMOBJ@@QEAAXXZ")) *slots = reinterpret_cast<u64>(pop_region);
            if (!std::strcmp(name,"?vDeleteRGNOBJ@RGNOBJ@@QEAAXXZ")) *slots = reinterpret_cast<u64>(delete_region);
            if (!std::strcmp(name,"?GetBaseRustGlobals@@YAPEBUBaseRustGlobals@@XZ"))
                *slots = reinterpret_cast<u64>(base_rust_globals);
        }
    }
    for (auto& s : img.sections) {
        int prot = PROT_READ | ((s.chars & (1u << 29)) ? PROT_EXEC : (s.chars >> 31) ? PROT_WRITE : 0);
        if (mprotect(base+s.va,s.vsize,prot)) fail("section protection failed");
    }
    auto copy = reinterpret_cast<Copy>(pe_export(img.image_base,"EngCopyBits"));
    auto blt = reinterpret_cast<Blt>(pe_export(img.image_base,"EngBitBlt"));
    auto transparent = reinterpret_cast<Transparent>(pe_export(img.image_base,"EngTransparentBlt"));
    auto alpha = reinterpret_cast<Alpha>(pe_export(img.image_base,"EngAlphaBlend"));
    auto gradient = reinterpret_cast<Gradient>(pe_export(img.image_base,"EngGradientFill"));
    auto stretch = reinterpret_cast<Stretch>(pe_export(img.image_base,"EngStretchBlt"));
    auto palette = reinterpret_cast<GetPalette>(pe_export(img.image_base,"XLATEOBJ_cGetPalette"));
    auto start = reinterpret_cast<EnumStart>(pe_export(img.image_base,"CLIPOBJ_cEnumStart"));
    auto next = reinterpret_cast<EnumNext>(pe_export(img.image_base,"CLIPOBJ_bEnum"));
    if (!copy || !blt || !transparent || !alpha || !gradient || !stretch || !palette || !start || !next)
        fail("export not found");
    // Private 26100.9444 routine called by the palette cache builder. Supply its
    // work buffers directly, without entering the session's palette lock manager.
    auto build_inverse = reinterpret_cast<BuildInverse>(base+0x175718);
    return {copy,blt,transparent,alpha,gradient,stretch,palette,start,next,build_inverse,img.image_base};
}

void check_palettes(GetPalette palette) {
    std::array<u32,3> rgb565{0xf800,0x07e0,0x001f}, rgb888{0xff0000,0xff00,0xff}, masks{};
    Palette src{2,0,rgb565.data()}, dst{8,0,rgb888.data()};
    Xlate xlate{};
    xlate.flags = 0;
    xlate.source_palette = &src;
    xlate.target_palette = &dst;
    // XO_SRCBITFIELDS and XO_DESTBITFIELDS must not alias or swap palettes.
    if (palette(&xlate,4,3,masks.data()) != 3 || masks != rgb565) fail("source bitfields");
    if (palette(&xlate,5,3,masks.data()) != 3 || masks != rgb888) fail("destination bitfields");
    std::puts("PASS XLATEOBJ distinct RGB565 / RGB888 masks");
}

constexpr int width = 37, height = 19, pitch = 40;
using Pixels = std::array<u32,pitch*height>;
Surface bitmap(Pixels& data) {
    Surface s{};
    static u32 masks[] = {0xff0000,0xff00,0xff};
    static Palette bgr{8,0,masks}; // PAL_BGR: 0x00RRGGBB
    s.palette = &bgr;
    s.obj.hsurf = reinterpret_cast<u64>(data.data()); // Distinguish disjoint storage from self-blits.
    s.obj.size = {width,height};
    s.obj.bytes = sizeof(data);
    s.obj.bits = s.obj.scan0 = data.data();
    s.obj.delta = pitch*4;
    s.obj.format = 6; // BMF_32BPP
    s.obj.flags = 1; // BMF_TOPDOWN
    return s;
}

// Mirroring copies the source into a private DIB before reversing pixels.
int __attribute__((ms_abi)) create_dib(Surface** result, const DibInfo* info, void* bits, void*, u32,
                                     void*, u64, int, int, int, int) {
    static thread_local Pixels pixels;
    if (bits || active_dib || info->format != 6 || info->size.x <= 0 || info->size.y <= 0 ||
        u64(info->size.x)*info->size.y > pixels.size()) return 0;
    static thread_local Surface staging;
    staging = bitmap(pixels);
    staging.obj.size = info->size;
    staging.obj.delta = info->size.x*4;
    staging.obj.bytes = staging.obj.delta*info->size.y;
    *result = active_dib = &staging;
    return 1;
}

void check(Copy copy, const char* name, Rect dst, Point src, bool overlap) {
    Pixels input, output;
    for (unsigned i=0; i<input.size(); ++i) input[i] = 0x9e3779b9u*(i+1);
    output.fill(0xdeadbeef);
    if (overlap) output = input;
    auto before = input, expected = output;
    for (int y=dst.top; y<dst.bottom; ++y)
        for (int x=dst.left; x<dst.right; ++x)
            expected[y*pitch+x] = input[(src.y+y-dst.top)*pitch+src.x+x-dst.left];
    auto in = bitmap(input), out = bitmap(output);
    if (!copy(&out.obj,overlap ? &out.obj : &in.obj,nullptr,nullptr,&dst,&src)) fail(name);
    if (input != before || output != expected) fail(name);
    std::printf("PASS %s\n",name);
}

// Pack all eight P:S:D inputs into one byte, independent of the native ABI.
void check_truth_tables() {
    for (unsigned code = 0; code <= 0xffff; ++code) {
        gdi_detail::RasterOp op{u8(code),u8(code >> 8)};
        op.brush.solid = 0xf0f0f0f0;
        for (bool set : {false,true}) {
            auto value = op.apply(0,0,0xcccccccc,0xaaaaaaaa,set);
            if (value != ((code >> (set ? 0 : 8)) & 255)*0x01010101u) fail("ROP4 truth table");
        }
    }
    std::puts("PASS 65536 ROP4 truth tables");
}

void check_blt(Blt blt, u32 rop4, bool tiled) {
    Pixels input, output;
    for (unsigned i = 0; i < input.size(); ++i) {
        input[i] = 0x9e3779b9u*(i+1);
        output[i] = 0x85ebca6bu*(i+13);
    }
    auto in = bitmap(input), out = bitmap(output);
    constexpr int mask_pitch = ((width+31)/32)*4;
    alignas(4) std::array<u8,mask_pitch*height> bits;
    for (unsigned i = 0; i < bits.size(); ++i) bits[i] = 0x53+i*37;
    Surface mask{};
    mask.obj.size = {width,height};
    mask.obj.bytes = bits.size();
    mask.obj.bits = mask.obj.scan0 = bits.data();
    mask.obj.delta = mask_pitch;
    mask.obj.format = 1; // BMF_1BPP, MSB first
    mask.obj.flags = 1;
    Rect dst{3,4,32,16};
    Point src{7,1}, origin{6,7}, offset{5,2};
    std::array<u32,64> tile;
    for (unsigned i = 0; i < tile.size(); ++i) tile[i] = 0x10203u*(i+1);
    auto original_tile = tile;
    struct Pattern {
        u32 header[4];
        int width, period, height, stride;
        u32* pixels;
    } pattern{{},8,8,8,32,tile.data()};
    struct EngineBrush {
        Brush public_part;
        u64 reserved[2];
        Pattern* pattern;
    } brush{{tiled ? 0xffffffffu : 0x005ac396u,nullptr},{},&pattern};
    static_assert(offsetof(EngineBrush,pattern) == 0x20);
    gdi_detail::RasterOp op{u8(rop4),u8(rop4 >> 8)};
    op.brush = {brush.public_part.color,tiled ? tile.data() : nullptr,8,8};
    bool masked = (rop4 >> 8) != (rop4 & 255);
    auto before = input, expected = output;
    auto original_mask = bits;
    for (int y = dst.top; y < dst.bottom; ++y) {
        for (int x = dst.left; x < dst.right; ++x) {
            int mx = offset.x+x-dst.left, my = offset.y+y-dst.top;
            bool fg = bits[my*mask_pitch+mx/8] & (0x80 >> (mx%8));
            u32 pixel = input[(src.y+y-dst.top)*pitch+src.x+x-dst.left];
            auto& d = expected[y*pitch+x];
            d = op.apply(x-origin.x,y-origin.y,pixel,d,fg);
        }
    }
    if (!blt(&out.obj,&in.obj,masked ? &mask.obj : nullptr,nullptr,nullptr,&dst,&src,
             masked ? &offset : nullptr,&brush.public_part,&origin,rop4)) {
        std::fprintf(stderr,"EngBitBlt %04x tiled=%d returned FALSE\n",rop4,tiled);
        std::exit(1);
    }
    if (input != before || bits != original_mask || tile != original_tile) fail("EngBitBlt changed input");
    for (unsigned i = 0; i < output.size(); ++i) {
        if (output[i] == expected[i]) continue;
        std::fprintf(stderr,"EngBitBlt %04x tiled=%d (%u,%u): native %08x local %08x\n",
                     rop4,tiled,i%pitch,i/pitch,output[i],expected[i]);
        std::exit(1);
    }
}

struct Transfer {
    Pixels input{}, output{};
    Surface in = bitmap(input), out = bitmap(output);
    Rect src{2,1,18,9}, dst{5,3,21,11};
    Point origin{};

    template<class Draw, class Expected>
    void verify(const char* name, Draw draw, Expected pixel) {
        auto before = input, expected = output;
        for (int y = dst.top; y < dst.bottom; ++y)
            for (int x = dst.left; x < dst.right; ++x)
                expected[y*pitch+x] = pixel(x-dst.left,y-dst.top);
        if (!draw()) fail(name);
        if (input != before) fail("source changed");
        for (unsigned i = 0; i < output.size(); ++i) {
            if (output[i] == expected[i]) continue;
            std::fprintf(stderr,"%s (%u,%u): got %08x expected %08x\n",name,i%pitch,i/pitch,output[i],expected[i]);
            std::exit(1);
        }
        std::printf("PASS %s\n",name);
    }
    u32 source(int x, int y) const { return input[(src.top+y)*pitch+src.left+x]; }
};

constexpr u32 bitmap_format(int bits) {
    return bits == 1 ? 1 : bits == 4 ? 2 : bits == 8 ? 3 : bits == 16 ? 4 : bits == 24 ? 5 : 6;
}

// DIB scanlines pack the most significant bit or nibble first.
template<int Bits>
void store_pixel(Pixels& pixels, int stride, int x, int y, u32 value) {
    auto p = reinterpret_cast<u8*>(pixels.data()) + y*stride + x*Bits/8;
    if constexpr (Bits < 8) {
        unsigned shift = 8-Bits-(x*Bits)%8;
        unsigned mask = ((1u << Bits)-1) << shift;
        *p = (*p & ~mask) | ((value << shift) & mask);
    } else {
        std::memcpy(p,&value,Bits/8);
    }
}

// Use different strides, odd x offsets and an odd width to exercise packed tails.
template<int Src, int Dst, class Convert = std::nullptr_t>
void check_depth(Copy copy, const char* name, Xlate& xlate, Convert convert = nullptr) {
    Transfer t;
    t.in.obj.format = bitmap_format(Src);
    t.out.obj.format = bitmap_format(Dst);
    t.in.palette = xlate.source_palette;
    t.out.palette = xlate.target_palette;
    t.in.obj.delta = ((pitch*Src+31)/32)*4;
    t.out.obj.delta = ((pitch*Dst+31)/32)*4;
    t.in.obj.bytes = height*t.in.obj.delta;
    t.out.obj.bytes = height*t.out.obj.delta;
    t.input.fill(0xcccccccc);
    t.output.fill(0xdeadbeef);
    auto expected = t.output;
    Point src{1,2};
    Rect dst{3,1,34,16};
    gdi_detail::PixelFormat input{Src,false,static_cast<const u8*>(xlate.table),xlate.entries}, output{Dst};
    if constexpr (Src == 16) input.rgb565 = static_cast<Palette*>(xlate.source_palette)->channels[1] == 0x7e0;
    if constexpr (Dst == 16) output.rgb565 = static_cast<Palette*>(xlate.target_palette)->channels[1] == 0x7e0;
    unsigned i = 0;
    for (int y = dst.top; y < dst.bottom; ++y) {
        for (int x = dst.left; x < dst.right; ++x, ++i) {
            u32 value = (i == 1 ? ~0u : i*0x9e3779b9u) & (~0u >> (32-Src));
            int sx = src.x+x-dst.left, sy = src.y+y-dst.top;
            store_pixel<Src>(t.input,t.in.obj.delta,sx,sy,value);
            auto color = input.read(reinterpret_cast<const u8*>(t.input.data())+sy*t.in.obj.delta,sx);
            if constexpr (Dst == 8) store_pixel<8>(expected,t.out.obj.delta,x,y,convert(color));
            else output.write(reinterpret_cast<u8*>(expected.data())+y*t.out.obj.delta,x,color);
        }
    }
    auto before = t.input;
    if (!copy(&t.out.obj,&t.in.obj,nullptr,&xlate,&dst,&src)) fail(name);
    if (before != t.input) fail("conversion changed source");
    for (unsigned k = 0; k < expected.size(); ++k) {
        if (t.output[k] == expected[k]) continue;
        std::fprintf(stderr,"%s word %u: got %08x expected %08x\n",name,k,t.output[k],expected[k]);
        std::exit(1);
    }
    std::printf("PASS %s\n",name);
}

void check_quantization(Copy copy, BuildInverse build_inverse, Palette& bgr) {
    // Eight RGB cube corners in PALETTEENTRY order (red in the low byte).
    // Each channel independently selects the nearer endpoint, without ties.
    u32 colors[] = {0,0xff,0xff00,0xffff,0xff0000,0xff00ff,0xffff00,0xffffff};
    // The builder initializes the cube dimensions but inherits the inclusive
    // green and blue scan limits from its session workspace on subsequent rows.
    alignas(16) u32 state[0x100/4]{};
    state[0x80/4] = state[0xb0/4] = 31;
    std::array<u32,32768> distances;
    std::array<u8,32768> inverse;
    inverse.fill(0xff);
    build_inverse(state,std::size(colors),colors,0,distances.data(),inverse.data());
    for (unsigned i = 0; i < inverse.size(); ++i) {
        unsigned expected = ((i >> 14) & 1) | ((i >> 8) & 2) | ((i >> 2) & 4);
        if (inverse[i] != expected) fail("native inverse palette cube");
    }
    Palette indexed{1,std::size(colors),colors};
    indexed.owner = &indexed;
    indexed.inverse = inverse.data();
    Xlate quantize{};
    quantize.flags = 0;
    quantize.source_palette = &bgr;
    quantize.target_palette = &indexed;
    check_depth<32,8>(copy,"XRGB8888 -> indexed 8 (native inverse palette)",quantize,[](u32 v) {
        return ((v >> 23) & 1) | ((v >> 14) & 2) | ((v >> 5) & 4);
    });
}

void check_conversions(Copy copy, BuildInverse build_inverse) {
    u32 masks[] = {0xff0000,0xff00,0xff};
    Palette bgr{8,0,masks};
    for (bool rgb565 : {true,false}) {
        unsigned green = rgb565 ? 6 : 5;
        u32 fields[] = {31u << (green+5),((1u << green)-1)<<5,31};
        // 26100 uses bits 22/21 to select its 565/555 packing routines.
        Palette packed{2u | (1u << (rgb565 ? 22 : 21)),0,fields};
        Xlate xlate{};
        xlate.flags = 0;
        xlate.source_palette = &packed;
        xlate.target_palette = &bgr;
        check_depth<16,32>(copy,rgb565 ? "RGB565 -> XRGB8888" : "RGB555 -> XRGB8888",xlate);
        xlate.source_palette = &bgr;
        xlate.target_palette = &packed;
        check_depth<32,16>(copy,rgb565 ? "XRGB8888 -> RGB565" : "XRGB8888 -> RGB555",xlate);
    }
    std::array<u32,256> colors;
    for (unsigned i = 0; i < colors.size(); ++i) colors[i] = (i*0x13579u) & 0xffffff;
    Palette indexed{1,256,colors.data()};
    Xlate lookup{};
    lookup.flags = 2; // XO_TABLE
    lookup.table = colors.data();
    lookup.source_palette = &indexed;
    lookup.target_palette = &bgr;
    lookup.entries = indexed.entries = 2;
    check_depth<1,32>(copy,"mono 1 -> XRGB8888",lookup);
    lookup.entries = indexed.entries = 16;
    check_depth<4,32>(copy,"indexed 4 -> XRGB8888",lookup);
    lookup.entries = indexed.entries = 256;
    check_depth<8,32>(copy,"indexed 8 -> XRGB8888",lookup);
    Xlate rgb{};
    rgb.source_palette = rgb.target_palette = &bgr;
    check_depth<24,32>(copy,"BGR24 -> XRGB8888",rgb);
    check_depth<32,24>(copy,"XRGB8888 -> BGR24",rgb);
    check_quantization(copy,build_inverse,bgr);
}

// Native scan records: wall count, top, bottom, paired x walls, repeated count.
// Empty boundary scans let the enumerator step in either direction.
struct Region {
    u64 header[3]{};
    int* first;
    u64 reserved{};
    u64 scan_bytes; // Reverse enumeration starts at first + byte length, not an end pointer.
    u32 count;
};
struct Clip {
    u32 unique{};
    Rect bounds{6,4,20,10};
    u8 complexity = 1, fill = 1, mode = 0, options = 0;
    u8 reserved[0x38-0x18]{};
    Region* region{};
    u8 cursor[0x50]{};
};
static_assert(offsetof(Clip,region) == 0x38 && offsetof(Region,first) == 0x18);
static_assert(offsetof(Region,scan_bytes) == 0x28 && offsetof(Region,count) == 0x30);

void check_directions(Clip& clip, EnumStart start, EnumNext next, Copy copy) {
    const std::vector<WindowRect> bands{{6,4,10,6},{15,4,20,6},{8,8,18,10}};
    gdi_detail::ScanClip local{&bands};
    constexpr int order[][3] = {{0,1,2},{1,0,2},{2,0,1},{2,1,0}};
    for (unsigned dir = 0; dir < 4; ++dir) {
        start(&clip,0,0,dir,0);
        unsigned seen = 0;
        int more;
        do {
            struct { u32 count; Rect rects[2]; } batch{};
            more = next(&clip,sizeof(batch),&batch);
            if (batch.count > 2 || (!batch.count && more)) fail("invalid clip enumeration batch");
            for (unsigned i = 0; i < batch.count; ++i) {
                if (seen >= 3 || std::memcmp(&batch.rects[i],&bands[order[dir][seen]],sizeof(Rect)))
                    fail("clip enumeration order");
                ++seen;
            }
        } while (more);
        if (seen != 3) fail("missing clip rectangles");

        // Compare actual in-place traversal, not a snapshot of the source.
        for (bool horizontal : {false,true}) {
            Transfer t;
            for (unsigned i = 0; i < t.output.size(); ++i) t.output[i] = i*701;
            auto expected = t.output;
            int dx = dir & 1 ? -1 : 1, dy = dir & 2 ? -1 : 1;
            if (horizontal) {
                dx *= 6; // Each source span can overlap a different destination span.
                dy = 0;
                t.dst.left = 6;
            }
            Point src{t.dst.left+dx,t.dst.top+dy};
            local.copy(expected.data()+t.dst.top*pitch+t.dst.left,pitch,
                       expected.data()+src.y*pitch+src.x,pitch,t.dst.left,t.dst.top,t.dst.right,t.dst.bottom,
                       dx < 0,dy < 0);
            if (!copy(&t.out.obj,&t.out.obj,&clip,nullptr,&t.dst,&src) || t.output != expected)
                fail("clipped overlapping copy");
        }
    }
    std::puts("PASS CLIPOBJ four enumeration orders and overlapping copies");
}

void check_clip(Copy copy, Blt blt, EnumStart start, EnumNext next) {
    Transfer t;
    for (unsigned i = 0; i < t.input.size(); ++i) t.input[i] = i*701;
    int scans[] = {0,0,4,0, 4,4,6,6,10,15,20,4, 0,6,8,0, 2,8,10,8,18,2, 0,10,height,0};
    Region region{{},scans,0,sizeof(scans),5};
    for (bool complex : {false,true}) {
        Clip clip;
        if (complex) {
            clip.complexity = 3;
            clip.fill = 3;
            clip.region = &region;
            check_directions(clip,start,next,copy);
        }
        Point src{t.src.left,t.src.top};
        for (bool invert : {false,true}) {
            constexpr u32 bg = 0x12345678;
            t.output.fill(bg);
            t.verify(invert ? "EngBitBlt clipped XOR" : "EngCopyBits clipped",[&] {
                if (!invert) return copy(&t.out.obj,&t.in.obj,&clip,nullptr,&t.dst,&src);
                return blt(&t.out.obj,&t.in.obj,nullptr,&clip,nullptr,&t.dst,&src,nullptr,nullptr,&t.origin,0x6666);
            },[&](int x, int y) {
                int X = x+t.dst.left, Y = y+t.dst.top;
                bool visible = X >= 6 && X < 20 && Y >= 4 && Y < 10;
                if (complex) visible &= (Y < 6 && (X < 10 || X >= 15)) || (Y >= 8 && X >= 8 && X < 18);
                return visible ? t.source(x,y) ^ (invert ? bg : 0) : bg;
            });
        }
    }
}

void check_packed(Copy copy) {
    Transfer t;
    t.in.obj.format = t.out.obj.format = 5; // BMF_24BPP, padded scanlines
    for (unsigned i = 0; i < t.input.size(); ++i) t.input[i] = i*0x9e3779b9u;
    t.output.fill(0x12345678);
    auto expected = t.output, before = t.input;
    Point src{2,1};
    for (int row = 0; row < 8; ++row)
        std::memcpy(reinterpret_cast<u8*>(&expected[(row+3)*pitch])+15,
                    reinterpret_cast<u8*>(&t.input[(row+1)*pitch])+6,16*3);
    if (!copy(&t.out.obj,&t.in.obj,nullptr,nullptr,&t.dst,&src) || expected != t.output || before != t.input)
        fail("24bpp copy");
    std::puts("PASS 24bpp packed copy");
}

void check_effects(Transparent transparent, Alpha alpha, Gradient gradient, Stretch stretch) {
    Transfer t;
    constexpr u32 key = 0x325476, background = 0x00112233;
    t.output.fill(background);
    for (unsigned i = 0; i < t.input.size(); ++i) t.input[i] = i%3 ? i*701 : key;
    t.verify("EngTransparentBlt",[&] {
        return transparent(&t.out.obj,&t.in.obj,nullptr,nullptr,&t.dst,&t.src,key,0);
    },[&](int x, int y) { auto p = t.source(x,y); return p == key ? background : p; });

    auto& xlate = session.xlate;
    xlate.source_palette = t.in.palette;
    xlate.target_palette = t.out.palette;
    Blend blend{0,0,255,1,{},&xlate}; // AC_SRC_OVER, AC_SRC_ALPHA
    t.output.fill(0xff00ff00);
    for (unsigned i = 0; i < t.input.size(); ++i) t.input[i] = (i%4)*85*0x01010000u;
    t.verify("EngAlphaBlend",[&] {
        return alpha(&t.out.obj,&t.in.obj,nullptr,&xlate,&t.dst,&t.src,&blend);
    },[&](int x, int y) {
        u32 a = t.source(x,y) >> 24;
        return 0xff000000 | (a << 16) | ((255-a) << 8);
    });

    Vertex vertices[] = {{5,3,0,0,0,0},{21,11,0xc000,0x8000,0x4000,0}};
    u32 mesh[] = {0,1};
    t.output.fill(background);
    t.verify("EngGradientFill",[&] {
        return gradient(&t.out.obj,nullptr,&xlate,vertices,2,mesh,1,&t.dst,&t.origin,0);
    },[](int x, int) { return x*0x0c0804u; });
    t.output.fill(background);
    t.verify("EngGradientFill vertical",[&] {
        return gradient(&t.out.obj,nullptr,&xlate,vertices,2,mesh,1,&t.dst,&t.origin,1);
    },[](int, int y) { return y*0x181008u; });

    t.output.fill(background);
    for (unsigned i = 0; i < t.input.size(); ++i) t.input[i] = i*701;
    t.src = {2,1,10,5};
    t.verify("EngStretchBlt 2x",[&] {
        return stretch(&t.out.obj,&t.in.obj,nullptr,nullptr,&xlate,nullptr,&t.origin,&t.dst,&t.src,nullptr,3);
    },[&](int x, int y) { return t.source(x/2,y/2); });
    Rect mirror{t.dst.right,t.dst.top,t.dst.left,t.dst.bottom};
    t.output.fill(background);
    t.verify("horizontal mirror 2x",[&] {
        return stretch(&t.out.obj,&t.in.obj,nullptr,nullptr,&xlate,nullptr,&t.origin,&mirror,&t.src,nullptr,3);
    },[&](int x, int y) { return t.source(7-x/2,y/2); });
    for (int n : {7,25}) {
        t.src = {2,1,2+n,9};
        t.output.fill(background);
        t.verify(n == 7 ? "fractional stretch" : "fractional shrink",[&] {
            return stretch(&t.out.obj,&t.in.obj,nullptr,nullptr,&xlate,nullptr,&t.origin,&t.dst,&t.src,nullptr,3);
        },[&](int x, int y) { return t.source((2*x+1)*n/32,y); });
    }
    if (guarded_region) fail("unreleased stretch region");
    if (active_dib) fail("unreleased stretch DIB");
}

#include "eng_stretch.inc"
#include "eng_palette.inc"
#include "eng_paths.inc"
#include "eng_effects.inc"

}  // namespace
}  // namespace nt

int main(int argc, char** argv) {
    using namespace nt;
    check_truth_tables();
    if (argc == 2 && !std::strcmp(argv[1],"--local")) return 0;
    if (argc != 2) fail("usage: build/engcopybits <trusted win32kfull.sys | --local>");
    auto [copy,blt,transparent,alpha,gradient,stretch,palette,start,next,build_inverse,base] = load(argv[1]);
    check_palettes(palette);
    check(copy,"full",{0,0,width,height},{0,0},false);
    check(copy,"offset",{3,4,27,16},{7,1},false);
    check(copy,"overlap down",{3,4,27,16},{1,1},true);
    check(copy,"overlap right",{5,1,31,17},{1,1},true);
    for (bool tiled : {false,true}) {
        for (unsigned code = 0; code <= 0xffff; ++code) check_blt(blt,code,tiled);
        std::printf("PASS EngBitBlt 256 ROP3 + 65280 masked ROP4 (%s)\n",tiled ? "shifted tile" : "solid");
    }
    check_effects(transparent,alpha,gradient,stretch);
    check_clip(copy,blt,start,next);
    check_packed(copy);
    check_conversions(copy,build_inverse);
    check_sampling(stretch);
    check_inverse_palettes(build_inverse,copy);
    check_paths(base);
    check_native_effects(alpha,transparent,gradient);
    auto worker = [&] { check_effects(transparent,alpha,gradient,stretch); };
    std::thread other(worker);
    worker();
    other.join();
    std::printf("vSync=%u Globals=%u thread_queries=%u\n",syncs.load(),globals.load(),thread_queries.load());
}
