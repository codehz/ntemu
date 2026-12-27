// One request per process: scripts share no JS state, process handles or timers.
#include <curl/curl.h>
#include <duktape.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/resource.h>
#include <unistd.h>
#include <cstring>
#include <memory>
#include <string>

namespace {
constexpr size_t script_limit = 1024 * 1024;
size_t collect(char* data, size_t size, size_t count, void* opaque) {
    auto& body = *static_cast<std::string*>(opaque);
    if (size * count > script_limit - body.size()) return 0;
    body.append(data, size * count);
    return size * count;
}

duk_ret_t resolve(duk_context* ctx) {
    addrinfo hints{}, *list = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(duk_require_string(ctx, 0), nullptr, &hints, &list)) {
        duk_push_null(ctx);
    } else {
        char text[INET_ADDRSTRLEN];
        auto* addr = reinterpret_cast<sockaddr_in*>(list->ai_addr);
        inet_ntop(AF_INET, &addr->sin_addr, text, sizeof(text));
        freeaddrinfo(list);
        duk_push_string(ctx, text);
    }
    return 1;
}

constexpr char helpers[] = R"JS(
function isPlainHostName(h) { return h.indexOf('.') === -1; }
function dnsDomainIs(h, d) { return h.slice(-d.length) === d; }
function dnsDomainLevels(h) { return h.split('.').length - 1; }
function localHostOrDomainIs(h, d) { return h === d || (isPlainHostName(h) && d.indexOf(h + '.') === 0); }
function isResolvable(h) { return dnsResolve(h) !== null; }
function shExpMatch(s, pattern) {
    return new RegExp('^' + pattern.replace(/[\\^$+.|(){}\[\]]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$').test(s);
}
function isInNet(host, pattern, mask) {
    var ip = dnsResolve(host);
    if (!ip) return false;
    var a = ip.split('.'), b = pattern.split('.'), m = mask.split('.');
    for (var i = 0; i < 4; ++i) if ((a[i] & m[i]) !== (b[i] & m[i])) return false;
    return true;
}
)JS";
}

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    alarm(10);
    rlimit memory{256u << 20, 256u << 20};
    if (setrlimit(RLIMIT_AS, &memory)) return 1;
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> url(curl_url(), curl_url_cleanup);
    char* host = nullptr;
    if (!curl || !url || curl_url_set(url.get(), CURLUPART_URL, argv[2], 0) ||
        curl_url_get(url.get(), CURLUPART_HOST, &host, 0)) return 1;
    std::unique_ptr<char, decltype(&curl_free)> holder(host, curl_free);
    std::string body;
    curl_easy_setopt(curl.get(), CURLOPT_URL, argv[1]);
    curl_easy_setopt(curl.get(), CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl.get(), CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_PROXY, "");
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, 6L);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &body);
    if (curl_easy_perform(curl.get()) != CURLE_OK) return 2;
    long status = 0;
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
    if (status != 200) return 2;
    rlimit cpu{2, 2};
    if (setrlimit(RLIMIT_CPU, &cpu)) return 1;
    duk_context* ctx = duk_create_heap_default();
    if (!ctx) return 1;
    duk_push_c_function(ctx, resolve, 1);
    duk_put_global_string(ctx, "dnsResolve");
    if (duk_peval_lstring(ctx, helpers, sizeof(helpers) - 1) || duk_peval_lstring(ctx, body.data(), body.size())) return 1;
    duk_get_global_string(ctx, "FindProxyForURL");
    duk_push_string(ctx, argv[2]);
    duk_push_string(ctx, host);
    if (duk_pcall(ctx, 2) || !duk_is_string(ctx, -1)) return 1;
    size_t size;
    const char* result = duk_get_lstring(ctx, -1, &size);
    if (!size || size > 4096 || memchr(result, 0, size)) return 1;
    return write(STDOUT_FILENO, result, size) == static_cast<ssize_t>(size) ? 0 : 1;
}
