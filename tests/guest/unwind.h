#pragma once

// Supply the MSVC type descriptor vtable without a CRT initializer or allocator.
class type_info {
public:
    virtual const char* raw_name() const { return name; }
    void* cache;
    char name[1];
};
[[clang::no_destroy]] inline type_info descriptor;

struct Failure {
    int value;
};

struct RecordCleanup {
    volatile unsigned& order;
    unsigned id;
    ~RecordCleanup() { order = order * 10 + id; }
};
