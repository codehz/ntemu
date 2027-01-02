#pragma once
#include "object.hpp"
#include "wire/driver_io.hpp"

namespace nt {
struct Call;
struct DriverFile final : File {
    u64 device = 0, id = 0;
    std::mutex sync;
    DriverFile() { dev = Dev::Driver; }
};

struct DriverRequest {
    driver_io::Op op;
    u32 code;
    u64 input, output;
    u32 input_size, output_size;
    u64 id = 0;
    driver_io::Fd notify;
    u64 device = 0; // cancellation is scoped to this Runtime device

    NTSTATUS start(const File& file);
    NTSTATUS finish(u64& info);
    NTSTATUS wait(u64& info);
    void cancel();
};

NTSTATUS open_driver_file(u64 attrs, const std::u16string& device, u32& access, u32 options, u32 disposition,
                          u32 share, u64 ea, u32 ea_size, std::shared_ptr<File>& file, u64& info);
void close_driver_file(const File& f);
NTSTATUS driver_io_call(Call& c, const std::shared_ptr<File>& f, u32 granted, driver_io::Op op);
NTSTATUS submit_driver(Call& c, const std::shared_ptr<File>& f, DriverRequest request);
} // namespace nt
