// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/SHA-256.hpp"
#include "crypto/Base64.hpp"

// == lib ==
#include <sstream>
#include <iomanip>


// ==================================================================
// Helpers
// ==================================================================
namespace {
}



// ==================================================================
// SHA-256 functions
// ==================================================================

// Constructure
crypto::SHA_256::SHA_256() {
    ctx_ = EVP_MD_CTX_new();
    curent_pos = 1;
    EVP_DigestInit_ex(
        ctx_,
        EVP_sha256(),
        nullptr
    );
}

// Update data via bytesbuffer
int crypto::SHA_256::update_data(const std::vector<unsigned char>& data) {

    if (data.empty()) return 1;
    if (curent_pos != 1) return 2;

    int i = EVP_DigestUpdate(
        ctx_,
        data.data(),
        data.size()
    );

    return i;
}

// Update via str
int crypto::SHA_256::update_via_str(const std::string& data) {

    if (data.empty()) return 1;
    if (curent_pos != 1) return 2;

    int i = EVP_DigestUpdate(
        ctx_,
        data.data(),
        data.size()
    );

    return i;
}

// Finalyze 
int crypto::SHA_256::finalyze() {

    if (curent_pos != 1) return 1;

    int i = EVP_DigestFinal_ex(
        ctx_,
        hash.data(),
        &hash_len
    );

    curent_pos = 0;

    return i;
}

// Get bytes buffer
[[nodiscard]]
std::array<unsigned char,32> crypto::SHA_256::get_bytes() {
    return hash;
}

// Get hix degest
[[nodiscard]]
std::string crypto::SHA_256::get_hex() {
    std::stringstream ss;
    for (int i=0;i<hash_len;i++) {
        ss << std::hex
           << std::setw(2)
           << std::setfill('0')
           << static_cast<int>(hash[i]);
    }

    return ss.str();
}

// Get basic base64 format hash
[[nodiscard]]
std::string crypto::SHA_256::get_base64() {
    return crypto::B64_encode(
        std::vector<unsigned char>(hash.begin(),hash.end())
    ).value;
}