#include <iostream>
#include <crypto/Base64.hpp>

int main () {
    std::string s = "=======================================================================================================";
    s[5] = 0xf7;
    bytes_buf s_bytes(s.begin(),s.end());

    auto encoded_s = crypto::B64_encode(s_bytes);
    if (!encoded_s){
        std::cerr << "[Encode] " << encoded_s.message << std::endl;
        return 1;
    }

    auto decoded_s = crypto::B64_decode(encoded_s.value);
    if (!decoded_s){
        std::cerr << "[Decode] " << decoded_s.message << std::endl;
        return 1;
    }

    std::string printable_decoded_s(decoded_s.value.begin(),decoded_s.value.end());

    std::cout << 
        "Value: " << s 
        << "\nEncoded: " << encoded_s.value 
        << "\nDecoded: " << printable_decoded_s
        << '\n' << std::endl ;

}