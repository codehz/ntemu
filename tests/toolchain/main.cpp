#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

extern "C" __declspec(dllimport) void fail(int* cleaned);

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    int cleaned = 0;
    try {
        fail(&cleaned);
        return 2;
    } catch (const std::runtime_error& e) {
        if (cleaned != 1 || std::string(e.what()) != "worker") return 3;
    }
    std::vector<int> values;
    std::mutex mutex;
    auto add = [&](int value) {
        std::lock_guard lock(mutex);
        values.push_back(value);
    };
    std::thread first(add, 17);
    auto second = std::async(std::launch::async, add, 25);
    first.join();
    second.get();
    namespace fs = std::filesystem;
    fs::path dir(argv[1]);
    std::ofstream(dir / "result.tmp") << values.at(0) + values.at(1);
    fs::rename(dir / "result.tmp", dir / "result.txt");
    std::string result;
    std::ifstream(dir / "result.txt") >> result;
    std::cout << result << '\n';
}
