// 26100.9444 EPATHOBJ: the engine resets the enumeration cursor itself.
// Provide one complete 28.4 figure; rasterization stays in win32kfull.
struct PathData { u32 flags, count; Point* points; };
struct PathState {
    u64 header[4]{};
    PathData* first;
    void* last{};
    Rect bounds;
    u64 reserved[2]{};
    PathData* cursor{};
};
struct EnginePath { u32 flags, curves; PathState* state; };
static_assert(offsetof(PathState,first) == 0x20 && offsetof(PathState,bounds) == 0x30 &&
              offsetof(PathState,cursor) == 0x50);
int __attribute__((ms_abi)) enum_path(void* object, void* output) {
    auto& state = *static_cast<EnginePath*>(object)->state;
    if (state.cursor != state.first) fail("EPATHOBJ cursor");
    std::memcpy(output,state.first,sizeof(PathData));
    state.cursor = nullptr;
    return 0; // Last record, not an empty enumeration.
}

void check_paths(u64 base) {
    struct LineAttrs { u32 flags, join, cap, width, miter, count; void* style; u32 phase; };
    using Line = int (__attribute__((ms_abi)) *)(SurfObj*,Clip*,Brush*,int,int,int,int,Rect*,u32);
    using Stroke = int (__attribute__((ms_abi)) *)(SurfObj*,EnginePath*,Clip*,void*,Brush*,Point*,LineAttrs*,u32);
    using Fill = int (__attribute__((ms_abi)) *)(SurfObj*,EnginePath*,Clip*,Brush*,Point*,u32,u32);
    auto line = reinterpret_cast<Line>(pe_export(base,"EngLineTo"));
    auto stroke = reinterpret_cast<Stroke>(pe_export(base,"EngStrokePath"));
    auto fill = reinterpret_cast<Fill>(pe_export(base,"EngFillPath"));
    if (!line || !stroke || !fill) fail("path exports");
    Brush brush{0xffffff,nullptr};
    Point origin{};
    constexpr u32 mix = 0xd0d; // R2_COPYPEN
    Pixels direct{}, path{}, cairo{};
    auto a = bitmap(direct), b = bitmap(path);
    auto image = cairo_image_surface_create_for_data(reinterpret_cast<u8*>(cairo.data()),
        CAIRO_FORMAT_RGB24,width,height,pitch*4);
    auto cr = cairo_create(image);
    cairo_set_source_rgb(cr,1,1,1);
    cairo_set_antialias(cr,CAIRO_ANTIALIAS_NONE);
    cairo_set_line_width(cr,1);
    auto compare = [&] {
        cairo_surface_flush(image);
        if (cairo_status(cr) || cairo_surface_status(image)) fail("path Cairo");
        int diff = 0;
        for (unsigned i = 0; i < path.size(); ++i) {
            if (path[i] && (i%pitch >= width || path[i] != brush.color)) fail("path padding/color");
            diff += path[i] != (cairo[i] & 0xffffff);
        }
        cairo.fill(0);
        cairo_surface_mark_dirty(image);
        return diff;
    };
    int differing = 0, pixels = 0, total = 0;
    for (int dy = -8; dy <= 8; ++dy) for (int dx = -16; dx <= 16; ++dx) {
        if (!dx && !dy) continue;
        direct.fill(0);
        path.fill(0);
        int x = 18+dx, y = 9+dy;
        Rect bounds{std::min(18,x),std::min(9,y),std::max(18,x)+1,std::max(9,y)+1};
        if (!line(&a.obj,nullptr,&brush,18,9,x,y,&bounds,mix)) fail("EngLineTo");
        Point points[] = {{18*16,9*16},{x*16,y*16}};
        PathData data{3,2,points}; // PD_BEGINSUBPATH | PD_ENDSUBPATH
        PathState state{{},&data,&data,{bounds.left*16,bounds.top*16,(bounds.right-1)*16,(bounds.bottom-1)*16}};
        EnginePath figure{0,1,&state};
        LineAttrs attrs{0,0,0,1,0,0,nullptr,0};
        if (!stroke(&b.obj,&figure,nullptr,nullptr,&brush,&origin,&attrs,mix) || direct != path ||
            !path[9*pitch+18] || path[y*pitch+x]) fail("EngStrokePath vs EngLineTo");
        int covered = 0;
        for (auto pixel : path) covered += pixel != 0;
        if (covered != std::max(std::abs(dx),std::abs(dy))) fail("line coverage");
        Pixels local{};
        gdi_detail::cosmetic_line(18,9,x,y,0,0,width,height,[&](i64 i, i64 j) {
            local[j*pitch+i] = brush.color;
        });
        if (local != direct) {
            std::fprintf(stderr,"cosmetic line delta (%d,%d)\n",dx,dy);
            fail("integer line coverage");
        }
        double length = std::hypot(dx,dy);
        double ox = .5-dx*.5/length, oy = .5-dy*.5/length;
        cairo_move_to(cr,18+ox,9+oy);
        cairo_line_to(cr,x+ox,y+oy);
        cairo_stroke(cr);
        int diff = compare();
        differing += diff != 0;
        pixels += diff;
        ++total;
    }
    std::printf("PASS EngLineTo == EngStrokePath; Cairo differs on %d/%d lines (%d pixels)\n",differing,total,pixels);
    Clip clip{};
    clip.bounds = {0,0,width,height};
    for (bool triangle : {false,true}) {
        path.fill(0);
        Point points[] = {{48,32},{496,32},{496,240},{48,240}};
        PathData data{0xb,triangle ? 3u : 4u,points}; // PD_CLOSEFIGURE
        PathState state{{},&data,&data,{48,32,496,240}};
        EnginePath figure{0,data.count-1,&state};
        if (!fill(&b.obj,&figure,&clip,&brush,&origin,mix,2)) fail("EngFillPath");
        cairo_move_to(cr,3,2);
        cairo_line_to(cr,31,2);
        cairo_line_to(cr,31,15);
        if (!triangle) cairo_line_to(cr,3,15);
        cairo_close_path(cr);
        cairo_fill(cr);
        int diff = compare();
        for (int y = 0; y < height; ++y) for (int x = 0; x < width; ++x) {
            bool inside = x >= 3 && x < 31 && y >= 2 && y < 15 &&
                          (!triangle || (x-3)*13 >= (y-2)*28);
            if (path[y*pitch+x] != (inside ? brush.color : 0)) fail("EngFillPath coverage");
        }
        std::printf("PASS EngFillPath %s; Cairo differs on %d pixels\n",triangle ? "triangle" : "rectangle",diff);
    }
    cairo_destroy(cr);
    cairo_surface_destroy(image);
}
