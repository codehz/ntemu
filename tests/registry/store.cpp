#include "store.hpp"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sys/wait.h>
#include <unistd.h>

using namespace nt;
using cm::Store;
namespace fs = std::filesystem;

int main() {
    char path[] = "/tmp/ntemu-store-XXXXXX";
    assert(mkdtemp(path));
    auto log = fs::path(path) / "registry.log";
    using Data = std::vector<u8>;
    using Replay = std::vector<std::pair<bool, Data>>;
    Data base{0, 1}, a{1, 0, 255}, b{2, 3}, snap{4, 0, 5};
    Replay seen;
    auto restore = [&](std::span<const u8> data, bool snapshot) {
        seen.emplace_back(snapshot, Data(data.begin(), data.end()));
        return st::SUCCESS;
    };
    {
        Store s;
        assert(s.open(path, base, restore) == st::SUCCESS && seen.empty());
        assert(s.append(a) == st::SUCCESS);
        assert(s.append(b) == st::SUCCESS);
    }
    fs::resize_file(log, fs::file_size(log) - 1);
    {
        Store s;
        assert(s.open(path, a, restore) == st::REGISTRY_CORRUPT && seen.empty());
        assert(s.open(path, base, restore) == st::SUCCESS);
        assert((seen == Replay{{false, a}}));
        assert(s.append(b) == st::SUCCESS);
    }
    seen.clear();
    std::ofstream(log, std::ios::app) << "short";
    {
        Store s, other;
        assert(s.open(path, base, restore) == st::SUCCESS);
        assert((seen == Replay{{false, a}, {false, b}}));
        assert(s.append(Data(4 * 1024 * 1024)) == st::SUCCESS && s.needs_checkpoint());
        assert(s.checkpoint(a) == st::SUCCESS && !s.needs_checkpoint());
        assert(s.checkpoint(snap) == st::SUCCESS);
        assert(other.open(path, base, restore) == st::SHARING_VIOLATION);
    }
    seen.clear();
    auto child = fork();
    assert(child >= 0);
    if (!child) {
        Store s;
        assert(s.open(path, base, restore) == st::SUCCESS);
        assert((seen == Replay{{true, snap}}));
        assert(s.append(a) == st::SUCCESS && s.flush() == st::SUCCESS);
        std::ofstream(log.string() + ".new") << "unfinished checkpoint";
        _exit(0);  // No Store destructor.
    }
    int status;
    assert(waitpid(child, &status, 0) == child && status == 0);
    auto middle = fs::file_size(log) - 1;
    {
        Store s;
        assert(s.open(path, base, restore) == st::SUCCESS);
        assert((seen == Replay{{true, snap}, {false, a}}));
        assert(s.append(b) == st::SUCCESS);
    }
    auto size = fs::file_size(log);
    auto corrupt = [&](size_t offset) {
        std::fstream(log, std::ios::in | std::ios::out).seekp(offset).put(0);
        Store s;
        assert(s.open(path, base, restore) == st::REGISTRY_CORRUPT);
        assert(fs::file_size(log) == size);
    };
    corrupt(size - 1);
    std::fstream(log, std::ios::in | std::ios::out).seekp(size - 1).put(b.back());
    corrupt(middle);
    fs::remove_all(path);
}
