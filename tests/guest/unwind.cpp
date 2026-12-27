extern "C" {
#include "win.h"
}

extern "C" int _fltused = 1;
// Only the type name is needed for int matching; emit the ABI descriptor's vtable
// via a concrete polymorphic class, without a CRT initializer or allocator.
class type_info {
public:
    virtual const char* raw_name() const { return name; }
    void* cache;
    char name[1];
};
[[clang::no_destroy]] type_info descriptor;

static volatile int order;
struct Cleanup {
    int id;
    ~Cleanup() { order = order * 10 + id; }
};

__declspec(noinline) static void inner() {
    Cleanup second{2};
    throw 37;
}

__declspec(noinline) static void outer() {
    Cleanup first{1};
    inner();
}

__declspec(noinline) static void divide(double a, double b) {
    __asm__ volatile("divsd %1, %0" : "+x"(a) : "x"(b));
}

static void check_fp(double a, double b, unsigned mask, DWORD code) {
    unsigned saved;
    __asm__ volatile("stmxcsr %0" : "=m"(saved));
    unsigned mode = 0x1f80 & ~mask;
    __try {
        __asm__ volatile("ldmxcsr %0" :: "m"(mode));
        divide(a, b);
        test_fail("missing FP trap\n", 1);
    } __except (_exception_code() == code) {
        __asm__ volatile("ldmxcsr %0" :: "m"(saved));
    }
}

extern "C" void mainCRTStartup() {
    check_fp(1, 0, 0x200, 0xc000008e);
    check_fp(0, 0, 0x80, 0xc0000090);
    check_fp(1e300, 1e-100, 0x400, 0xc0000091);
    check_fp(1e-300, 1e100, 0x800, 0xc0000093);
    check_fp(1, 3, 0x1000, 0xc000008f);
    check_fp(0x1p-1074, 1, 0x100, 0xc000008d);
    try {
        outer();
        test_fail("missing throw\n", 2);
    } catch (int value) {
        if (value != 37 || order != 21) test_fail("unwind order\n", 3);
    }
    test_out("unwind ok\n");
    ExitProcess(0);
}
