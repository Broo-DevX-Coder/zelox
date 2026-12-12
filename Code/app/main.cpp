#include <iostream>
#include <crypto/HexDigest.hpp>

int main () {
    std::string s = "48656c6c6f";
    auto s_result = crypto::hex2bytes(s);
    auto s_bytes = s_result? std::string(s_result.value.begin(),s_result.value.end()) : "Error: " + s_result.message;


    auto s_r = std::string(s_bytes.begin(),s_bytes.end());


    std::cout << s_r << std::endl;

    return 0;
}