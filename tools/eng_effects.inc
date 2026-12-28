void check_native_effects(Alpha alpha, Transparent transparent, Gradient gradient) {
    Transfer t;
    auto& xl = session.xlate;
    xl.source_palette = t.in.palette;
    xl.target_palette = t.out.palette;
    constexpr u32 key = 0x123456;
    for (unsigned i = 0; i < t.input.size(); ++i)
        t.input[i] = (i << 24) | (key + i%3);
    t.output.fill(0xdecafbad);
    t.verify("transparent XRGB key",[&] {
        return transparent(&t.out.obj,&t.in.obj,nullptr,nullptr,&t.dst,&t.src,key,0);
    },[&](int x, int y) {
        u32 p = t.source(x,y);
        return gdi_detail::transparent_key(p,key) ? 0xdecafbadu : (p & 0xffffff);
    });

    for (unsigned i = 0; i < t.input.size(); ++i) {
        unsigned a = i%5 ? (i*137)&255 : 255;
        t.input[i] = (a<<24) | ((i*73%(a+1))<<16) | ((i*41%(a+1))<<8) | (a/2);
    }
    for (u8 format : {0,1}) for (u8 opacity : {0,1,13,127,128,222,254,255}) {
        Blend blend{0,0,opacity,format,{},&xl};
        for (unsigned i = 0; i < t.output.size(); ++i) t.output[i] = i*0x65361247u;
        t.verify(format ? "premultiplied alpha" : "constant alpha",[&] {
            return alpha(&t.out.obj,&t.in.obj,nullptr,&xl,&t.dst,&t.src,&blend);
        },[&](int x, int y) {
            u32 d = t.output[(t.dst.top+y)*pitch+t.dst.left+x];
            return gdi_detail::source_over(t.source(x,y),d,(u32(format)<<24)|(u32(opacity)<<16));
        });
    }
    for (int vertical : {0,1}) {
        t.dst = {5,3,26,12};
        Vertex v[] = {{5,3,0xff,0xffff,0x1234,0x300},{26,12,0xffff,0,0xabcd,0}};
        u32 mesh[] = {0,1};
        gdi_detail::GradientRamp ramp(v[0],v[1],vertical ? 9 : 21);
        t.verify(vertical ? "vertical gradient" : "horizontal gradient",[&] {
            return gradient(&t.out.obj,nullptr,&xl,v,2,mesh,1,&t.dst,&t.origin,vertical);
        },[&](int x, int y) { return ramp.at(vertical ? y : x); });
    }
}
