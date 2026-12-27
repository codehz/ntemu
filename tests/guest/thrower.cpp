#include "unwind.h"

extern "C" __declspec(dllexport) void throw_from_dll(volatile unsigned* order) {
    RecordCleanup third{*order, 3};
    RecordCleanup fourth{*order, 4};
    throw Failure{731};
}
