#include <iostream>
#include <cassert>
#include <openssl/rand.h>
#include "crypto/Argon2.hpp"

int main() {

        std::cout << crypto::argon2_hash(bytes_buf(""),bytes_arr<32>("0123456789abcdef0123456789abcdef")).value << "\n";
}