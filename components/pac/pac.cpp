// One request per process: desktop settings share no state between lookups.
#ifdef HAVE_GIO
#include <gio/gio.h>
#endif
#include <sys/resource.h>
#include <unistd.h>
#include <cstring>
#include <string>

namespace {

int desktop(const char* url) {
#ifdef HAVE_GIO
    // The parent handles environment proxies independently of desktop settings.
    for (auto key : {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy", "socks_proxy",
                     "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY",
                     "G_MESSAGES_DEBUG"}) g_unsetenv(key);
    auto* resolver = g_proxy_resolver_get_default();
    if (!resolver || !g_proxy_resolver_is_supported(resolver) ||
        !strcmp(G_OBJECT_TYPE_NAME(resolver), "GDummyProxyResolver")) return 3;
    g_auto(GStrv) proxies = g_proxy_resolver_lookup(resolver, url, nullptr, nullptr);
    if (!proxies || !*proxies) return 1;
    std::string result;
    for (auto p = proxies; *p; ++p) {
        if (result.size() == 4096) return 1;
        if (!result.empty()) result += '\n';
        if (!**p || strpbrk(*p, "\r\n") || strlen(*p) > 4096 - result.size()) return 1;
        result += *p;
    }
    return write(STDOUT_FILENO, result.data(), result.size()) == static_cast<ssize_t>(result.size()) ? 0 : 1;
#else
    (void)url;
    return 3;
#endif
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 3 || strcmp(argv[1], "--desktop")) return 1;
    alarm(10);
    rlimit memory{256u << 20, 256u << 20};
    if (setrlimit(RLIMIT_AS, &memory)) return 1;
    rlimit cpu{2, 2};
    if (setrlimit(RLIMIT_CPU, &cpu)) return 1;
    return desktop(argv[2]);
}
