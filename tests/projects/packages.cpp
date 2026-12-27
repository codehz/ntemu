#include <catch2/catch_test_macros.hpp>
#include <fmt/format.h>
#include <pugixml.hpp>
#include <uv.h>

TEST_CASE("format") {
    REQUIRE(fmt::format("{:04x}: {:.2f}", 42, 3.5) == "002a: 3.50");
}

TEST_CASE("xml_roundtrip") {
    pugi::xml_document out, in;
    out.append_child("item").append_attribute("name") = "a&b";
    REQUIRE(out.save_file("item.xml"));
    REQUIRE(in.load_file("item.xml"));
    REQUIRE(std::string(in.child("item").attribute("name").value()) == "a&b");
}

TEST_CASE("async_uv") {
    uv_loop_t loop;
    uv_async_t event;
    int calls = 0;
    REQUIRE(uv_loop_init(&loop) == 0);
    REQUIRE(uv_async_init(&loop, &event, [](uv_async_t* handle) {
        ++*static_cast<int*>(handle->data);
        uv_close(reinterpret_cast<uv_handle_t*>(handle), nullptr);
    }) == 0);
    event.data = &calls;
    REQUIRE(uv_async_send(&event) == 0);
    REQUIRE(uv_run(&loop, UV_RUN_DEFAULT) == 0);
    REQUIRE(calls == 1);
    REQUIRE(uv_loop_close(&loop) == 0);
}
