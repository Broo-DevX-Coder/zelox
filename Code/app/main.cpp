#include <iostream>
#include <crypto/SHA-256.hpp>

int main () {
    std::string s = "Hello";
    
    auto hash_ob = crypto::SHA_256();    
    
    hash_ob.update_via_str(s);
    hash_ob.update_via_str(" nigga!");
    hash_ob.finalyze();

    std::cout << 
        hash_ob.get_base64().value << '\n' <<
        hash_ob.get_hex().value << '\n';

    return 0;
}