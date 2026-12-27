#include <cstring>
#include <zlib.h>

int main() {
    const Bytef input[] = "Windows zlib binary\0data";
    Bytef encoded[128], decoded[sizeof(input)];
    uLongf size = sizeof(encoded), length = sizeof(decoded);
    if (compress(encoded, &size, input, sizeof(input)) != Z_OK) return 1;
    if (uncompress(decoded, &length, encoded, size) != Z_OK) return 2;
    return length != sizeof(input) || std::memcmp(decoded, input, sizeof(input));
}
