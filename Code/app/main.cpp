#include <iostream>
#include <cassert>
#include <openssl/rand.h>
#include "crypto/AES-256-GCM.hpp"

int main() {
    bytes_arr<1000> a{0x8A,0x1e,0xFF};
    a[555] = 0x42;
    std::cout << format_str(std::string(a)) << std::endl;
    return 0;
}