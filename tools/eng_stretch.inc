void check_sampling(Stretch stretch) {
    Pixels input, output;
    for (unsigned i = 0; i < input.size(); ++i) input[i] = i+1;
    auto in = bitmap(input), out = bitmap(output);
    Xlate xlate{};
    Point origin{};
    for (bool vertical : {false,true}) {
        auto rect = [vertical](int a, int b) {
            return vertical ? Rect{0,a,1,b} : Rect{a,0,b,1};
        };
        for (auto obj : {&in.obj,&out.obj}) {
            obj->size = vertical ? Point{1,270} : Point{270,1};
            obj->delta = obj->size.x*4;
        }
        for (bool mirror : {false,true}) for (bool clipped : {false,true}) {
            for (int n = 1; n <= 256; ++n) for (int m = 1; m <= 256; ++m) {
                Rect src = rect(3,3+n), dst = mirror ? rect(5+m,5) : rect(5,5+m);
                if (clipped && m <= 3) continue;
                Clip clip{};
                clip.bounds = rect(7,5+m-1);
                output.fill(0);
                if (!stretch(&out.obj,&in.obj,nullptr,clipped ? &clip : nullptr,&xlate,nullptr,
                             &origin,&dst,&src,nullptr,3)) fail("EngStretchBlt sampling");
                for (int p = 0; p < int(output.size()); ++p) {
                    u32 expected = 0;
                    if (p >= (clipped ? 7 : 5) && p < 5+m-clipped)
                        expected = input[gdi_detail::sample_axis(p,mirror ? 4+m : 5,mirror ? 4 : 5+m,3,3+n)];
                    if (output[p] != expected) {
                        std::fprintf(stderr,"%d -> %d vertical=%d mirror=%d clipped=%d p=%d got=%u expected=%u\n",
                                     n,m,vertical,mirror,clipped,p,output[p],expected);
                        fail("EngStretchBlt sampling mismatch");
                    }
                }
            }
        }
    }
    std::puts("PASS EngStretchBlt mode 3 axes 1..256, mirrors and clips");
}
