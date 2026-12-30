#include "user_window.h"

__declspec(dllimport) HANDLE LoadLibraryW(const WORD*);
__declspec(dllimport) BOOL FreeLibrary(HANDLE);
__declspec(dllimport) HANDLE LocalFree(HANDLE);
__declspec(dllimport) long __stdcall NtQuerySystemInformation(unsigned long, void*, unsigned long, unsigned long*);

typedef struct {
    unsigned long long input, output;
    unsigned long input_size, output_size, version;
} PolicyInfo;

static DWORD query_branding(void) {
    typedef struct { WORD length, maximum; const WORD* buffer; } Name;
    DWORD (*query)(const Name*, DWORD*, void*, DWORD, DWORD*) =
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryLicenseValue");
    CHECK(query);
    static const WORD field[] = L"Kernel-BrandingInfo";
    Name name = {sizeof(field) - 2, sizeof(field), field};
    DWORD type = 0, size = 0, id = 0;
    CHECK(query(&name, &type, 0, 0, &size) == 0xc0000023 && size == sizeof(id) && type == 4);
    CHECK(query(&name, 0, &id, sizeof(id) - 1, &size) == 0xc0000023 && !id && size == sizeof(id));
    CHECK(query(&name, 0, &id, sizeof(id), &size) == 0 && id && size == sizeof(id));
    CHECK(query(&name, 0, (void*)1, sizeof(id), &size) == 0xc0000005);
    name.length -= 2; // A prefix is not a request for display metadata.
    DWORD untouched = 0x12345678;
    CHECK(query(&name, 0, &untouched, sizeof(untouched), &size) == 0xc0000034 && untouched == 0x12345678);
    name.length++;
    CHECK(query(&name, 0, &untouched, sizeof(untouched), &size) == 0xc000000d);
    return id;
}

// The kernel accepts SystemPolicyInformation at exactly 0x20 bytes, then walks
// exactly three 4-byte-aligned length-prefixed records and requires the buffer
// to end there. Record sizes are not otherwise constrained: the policy name
// record carries a digest and changes length, while the cipher table and seed
// are fixed. A record that is not 4-byte aligned still reaches the policy
// service, which refuses it, so that case reports STATUS_UNSUCCESSFUL rather
// than a framing error.
static unsigned char request_buffer[0x400];
static unsigned char* make_request(unsigned long first, unsigned long second, unsigned long third,
                                   unsigned long* used) {
    const unsigned long sizes[3] = {first, second, third};
    unsigned long at = 0;
    for (int block = 0; block < 3; ++block) {
        for (int byte = 0; byte < 4; ++byte) request_buffer[at++] = (unsigned char)(sizes[block] >> (8 * byte));
        for (unsigned long i = 0; i < sizes[block]; ++i) request_buffer[at++] = (unsigned char)i;
    }
    *used = at;
    return request_buffer;
}

static void policy_status(void) {
    static unsigned char output[0x100];
    PolicyInfo pi;
    unsigned long need = 0xdead;
    // A null frame is probed before the length, and a null ReturnLength still
    // reports the required size. Both match the dispatching kernel; the failed
    // probe leaves ReturnLength untouched.
    CHECK(NtQuerySystemInformation(0x86, 0, sizeof(pi), &need) == 0xc0000005 && need == 0xdead);
    CHECK(NtQuerySystemInformation(0x86, 0, sizeof(pi) - 1, &need) == 0xc0000005 && need == 0xdead);
    test_zero(&pi, sizeof(pi));
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), 0) == 0xc0000023);
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi) - 1, 0) == 0xc0000004);
    need = 0xdead;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi) - 1, &need) == 0xc0000004 && need == 0x20);
    need = 0xdead;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi) + 1, &need) == 0xc0000004 && need == 0x20);

    test_zero(&pi, sizeof(pi));
    pi.output = (unsigned long long)output;
    pi.output_size = sizeof(output);
    // Record sizes are free, so the name record may carry a digest of any
    // length. A well-framed query is answered with the sealed policy blob: three
    // length-prefixed records whose first is 64 sealed bytes plus an eight-byte
    // checksum word and whose third is the eight-byte seed.
    unsigned long used = 0;
    unsigned char* request = make_request(0x110, 0xa0, 8, &used);
    pi.input = (unsigned long long)request;
    pi.input_size = used;
    // A null output buffer still sizes the response through OutputBufferLength.
    PolicyInfo sizing = pi;
    sizing.output = 0;
    sizing.output_size = 0;
    CHECK(NtQuerySystemInformation(0x86, &sizing, sizeof(sizing), &need) == 0 &&
          sizing.output_size == 0xfc);
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0 && need == 0x20);
    {
        // A larger output buffer receives the fixed 0xfc-byte answer and the
        // kernel writes the produced length back into the frame.
        CHECK(pi.output_size == 0xfc);
        unsigned long at = 0, starts[3] = {};
        for (int block = 0; block < 3; ++block) {
            starts[block] = at + 4;
            unsigned long n = 0;
            for (int byte = 0; byte < 4; ++byte) n |= (unsigned long)output[at + byte] << (8 * byte);
            CHECK(n != 0);
            at += 4 + n;
            if (block == 0) CHECK(n == 0x48);
            if (block == 1) CHECK(n == 0xa0);
            if (block == 2) CHECK(n == 8);
        }
        CHECK(at == 0xfc);
        CHECK(output[starts[1]] == 0x95 && output[starts[1] + 0x80] == 0x14);
    }
    // Version is not inspected by the dispatcher.
    pi.version = 1;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0);
    pi.version = 0;

    // Two records, four records, a trailing fragment, an empty record, and a
    // truncated last record are all framing errors.
    pi.input = (unsigned long long)make_request(0x40, 0xa0, 0, &used);
    pi.input_size = used;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0xc000003e);
    pi.input = (unsigned long long)make_request(0x40, 0xa0, 8, &used);
    pi.input_size = used - 8;  // The last record is truncated.
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0xc000003e);
    pi.input = (unsigned long long)make_request(0x40, 0, 8, &used);
    pi.input_size = used;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0xc000003e);

    // An unaligned record still reaches the service, which refuses it.
    pi.input = (unsigned long long)make_request(2, 0xa0, 8, &used);
    pi.input_size = used;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0xc0000001);

    // Empty input is reported as a too-small buffer.
    pi.input_size = 0;
    CHECK(NtQuerySystemInformation(0x86, &pi, sizeof(pi), &need) == 0xc0000023);
}

void mainCRTStartup(void) {
    DWORD edition = query_branding();
    policy_status();

    // The image's original DLL is used; ntemu does not substitute it. Its
    // explicit-edition exports need only the instance's branding id, so text is
    // localized by the original implementation.
    HANDLE lib = LoadLibraryW(L"winbrand.dll");
    CHECK(lib);
    WORD* (*format_edition)(const WORD*, DWORD, DWORD) = GetProcAddress(lib, "BrandingFormatStringForEdition");
    int (*load_string_edition)(const WORD*, unsigned, DWORD, WORD*, int, DWORD) =
        GetProcAddress(lib, "BrandingLoadStringForEdition");
    CHECK(format_edition && load_string_edition);

    WORD* product = format_edition(L"%WINDOWS_LONG%", edition, 0);
    WORD* copyright = format_edition(L"%WINDOWS_COPYRIGHT%", edition, 0);
    CHECK(product && *product && *product != '%');
    CHECK(copyright && *copyright && *copyright != '%');
    WORD buffer[128];
    CHECK(load_string_edition(L"Basebrd", 100, edition, buffer, 128, 0) == 0);
    // The implicit exports derive the edition from the protected policy
    // exchange, so the original DLL must produce the same localized text as
    // the explicit edition entry point.

    WORD* (*format)(const WORD*) = GetProcAddress(lib, "BrandingFormatString");
    CHECK(format);
    WORD* implicit_long = format(L"%WINDOWS_LONG%");
    WORD* implicit_copyright = format(L"%WINDOWS_COPYRIGHT%");
    CHECK(implicit_long && *implicit_long);
    CHECK(implicit_copyright && *implicit_copyright);
    CHECK(same_text(implicit_long, product));
    CHECK(same_text(implicit_copyright, copyright));
    LocalFree(implicit_long);
    LocalFree(implicit_copyright);
    LocalFree(product);
    LocalFree(copyright);

    CHECK(FreeLibrary(lib));
    test_out("user_branding ok\n");
    ExitProcess(0);
}
