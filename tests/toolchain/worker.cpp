#include <stdexcept>

extern "C" __declspec(dllexport) void fail(int* cleaned) {
    struct Guard {
        int* count;
        ~Guard() { ++*count; }
    } guard{cleaned};
    throw std::runtime_error("worker");
}
