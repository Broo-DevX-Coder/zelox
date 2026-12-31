// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/HexDigest.hpp"

// == Libs ==
#include <iomanip>

// ==================================================================
// HexDigest encode
// ==================================================================

// Turn raw bytes to hexdigest string
ReturnResult<std::string, crypto::HexDigest_eType> 
crypto::hex_digest (
    const bytes_buf& input
) noexcept {

    std::stringstream ss;
    for (int i=0;i<input.size();i++) {
        ss << std::hex
           << std::setw(2)
           << std::setfill('0')
           << static_cast<int>(input[i]);
    }

    return {true,HexDigest_eType::NO_ERROR,"",ss.str()};
}
// ==================================================================
// HexDigest decode
// ==================================================================

// Turn hexdigets string to raw bytes
ReturnResult<bytes_buf, crypto::HexDigest_eType>
crypto::hex2bytes(
    const std::string& hex_str
) {
    bytes_buf result;

    if (hex_str.size() % 2 != 0)
        return {false, HexDigest_eType::INVALIDE_HEX_DIGEST_FORMAT, "invalid hexdigest format"};

    size_t hex_size = hex_str.size();
    int blocks = hex_size / 2;

    for (int i=0; i<blocks; i++) {
        if (!HEX_TO_DEC.contains(hex_str[i*2]) || !HEX_TO_DEC.contains(hex_str[i*2+1]))
            return {false,HexDigest_eType::INVALIDE_HEX_DIGEST_FORMAT,"invalide hexdigest format"};

        byte block = 
            (HEX_TO_DEC.at(hex_str[i*2]) << 4) | 
            (HEX_TO_DEC.at(hex_str[i*2+1]));
        result.push_back(block);
    }

    return {true,HexDigest_eType::NO_ERROR,"",result};
}

// ==================================================================
// Global HexDigest encode
// ==================================================================

std::string
global::bytes_to_hex(const byte* b_, size_t s_) {
    return crypto::hex_digest(bytes_buf(b_,b_+s_)).value;
}