void check_inverse_palettes(BuildInverse build_inverse, Copy copy) {
    u32 masks[] = {0xff0000,0xff00,0xff};
    Palette bgr{8,0,masks};
    auto check_palette = [&](u32* colors, u32 count, const char* name) {
        gdi_detail::InversePalette model;
        if (!model.build(colors,count)) fail(name);
        alignas(16) u32 state[0x100/4]{};
        state[0x80/4] = state[0xb0/4] = 31; // inclusive green/blue limits
        std::array<u32,32768> distances;
        std::array<u8,32768> native;
        native.fill(0xff);
        build_inverse(state,count,colors,0,distances.data(),native.data());
        for (unsigned i = 0; i < native.size(); ++i) {
            if (native[i] == model.cells[i]) continue;
            std::fprintf(stderr,"%s (%u entries) cell %04x: native %u model %u\n",
                         name,count,i,native[i],model.cells[i]);
            fail(name);
        }
        Palette target{1,count,colors};
        target.owner = &target;
        target.inverse = native.data();
        Xlate xlate{};
        xlate.flags = 0;
        xlate.source_palette = &bgr;
        xlate.target_palette = &target;
        check_depth<32,8>(copy,name,xlate,[&](u32 pixel) { return model.lookup(pixel); });
    };
    u32 ties[] = {8,0,8,0x800,0x80000,0xffffff,0xffffff};
    check_palette(ties,1,"inverse singleton");
    check_palette(ties,2,"inverse red midpoint plane");
    check_palette(ties,std::size(ties),"inverse multiway ties and duplicates");
    u32 colors[256];
    for (u32 i = 0; i < 256; ++i) colors[i] = i*0x10101;
    check_palette(colors,256,"inverse grayscale");
    u32 seed = 0x95cb1287;
    for (unsigned count : {3,15,16,17,63,127,255,256}) {
        for (unsigned i = 0; i < count; ++i) {
            seed = seed*1664525 + 1013904223;
            colors[i] = seed >> 8;
        }
        char name[64];
        std::snprintf(name,sizeof(name),"inverse arbitrary %u colors",count);
        check_palette(colors,count,name);
    }
}
