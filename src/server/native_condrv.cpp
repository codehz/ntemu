#include "native_condrv.hpp"
#include "condrv_queue.hpp"
namespace nt::server {
bool NativeConDrv::registered() {
    target_ = resolve(u"\\Device\\ConDrv");
    return target_ != nullptr;
}

bool NativeConDrv::arm() {
    return DriverHost::arm(queue_.queued() || !cancellations_.empty());
}

bool NativeConDrv::send_one(int socket) {
    using driver_io::Op;
    using driver_io::Progress;
    driver_io::Work work{};
    if (!cancellations_.empty()) {
        work.id = cancellations_.front();
        work.op = Op::Cancel;
        auto p = driver_io::send_work(socket, work, {}, {}, -1);
        if (p != Progress::Done) return p == Progress::Retry;
        cancellations_.pop_front();
    } else if (queue_.queued()) {
        work = target_->work();
        const auto& d = queue_.head();
        work.id = d.id;
        work.process = d.process;
        work.file = d.object;
        work.input_size = d.input_size;
        work.output_size = d.output_size;
        using enum condrv::Function;
        switch (d.function) {
        case Connect: work.op = Op::Create; work.tid = d.object; work.file = 0; break;
        case Create: work.op = Op::Create; work.file = d.process; break;
        case Disconnect: case Close: work.op = Op::Close; break;
        case Read: work.op = Op::Read; break;
        case Write: work.op = Op::Write; break;
        case User: work.op = Op::Control; work.code = condrv::IssueUserIo; break;
        }
        auto p = queue_.send_head(socket, work);
        if (p != Progress::Done) return p == Progress::Retry;
        issued(work.id);
    }
    return arm();
}
} // namespace nt::server
