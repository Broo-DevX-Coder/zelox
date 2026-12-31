// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/Hmac.hpp"

// == lib ==
#include <openssl/hmac.h>
#include <openssl/crypto.h>


// ==================================================================
// Helprs
// ==================================================================

namespace {

/// @brief HmacAlgorithm enum value to the real hashing algorithm's evp pointer
const EVP_MD* get_evp_md(
    crypto::HmacAlgorithm algorithm
) noexcept {
    using namespace crypto;

    switch (algorithm) {
        case HmacAlgorithm::SHA1:
            return EVP_sha1();
        case HmacAlgorithm::SHA224:
            return EVP_sha224();
        case HmacAlgorithm::SHA256:
            return EVP_sha256();
        case HmacAlgorithm::SHA384:
            return EVP_sha384();
        case HmacAlgorithm::SHA512:
            return EVP_sha512();
        case HmacAlgorithm::SHA512_224:
            return EVP_sha512_224();
        case HmacAlgorithm::SHA512_256:
            return EVP_sha512_256();
        case HmacAlgorithm::SHA3_224:
            return EVP_sha3_224();
        case HmacAlgorithm::SHA3_256:
            return EVP_sha3_256();
        case HmacAlgorithm::SHA3_384:
            return EVP_sha3_384();
        case HmacAlgorithm::SHA3_512:
            return EVP_sha3_512();
    }

    // Only reachable if an invalid integer is manually cast to HmacAlgorithm
    return nullptr;
}

/// @brief Make an error from just the HMAC_eType type
/// @tparam returnT the returned value type
/// @param error HMAC_eType error
/// @return The full return type for every function
template<typename returnT>
ReturnResult<returnT, crypto::HMAC_eType>
make_error(crypto::HMAC_eType error) {
    switch (error) {
    case crypto::HMAC_eType::INVALID_ALGORITHM:
        return {false, crypto::HMAC_eType::INVALID_ALGORITHM, "Invalid HMAC algorithm"};

    case crypto::HMAC_eType::INVALID_KEY:
        return {false, crypto::HMAC_eType::INVALID_KEY, "Key pointer is null while key size is greater than zero"};

    case crypto::HMAC_eType::KEY_TOO_LARGE:
        return {false, crypto::HMAC_eType::KEY_TOO_LARGE, "Key size exceeds INT_MAX"};

    case crypto::HMAC_eType::INVALID_INPUT:
        return {false, crypto::HMAC_eType::INVALID_INPUT, "Input pointer is null while input size is greater than zero"};

    case crypto::HMAC_eType::INVALID_OUTPUT_BUFFER:
        return {false, crypto::HMAC_eType::INVALID_OUTPUT_BUFFER, "Output buffer is null or smaller than required digest length"};

    case crypto::HMAC_eType::MEMORY_ERROR:
        return {false, crypto::HMAC_eType::MEMORY_ERROR, "Failed to reserve memory for output buffer"};

    case crypto::HMAC_eType::OPERATION_FAILED:
        return {false, crypto::HMAC_eType::OPERATION_FAILED, "OpenSSL HMAC operation failed"};

    case crypto::HMAC_eType::VERIFY_MISMATCH:
        return {false, crypto::HMAC_eType::VERIFY_MISMATCH, "HMAC verification failed"};

    case crypto::HMAC_eType::UNKNOWN:
        return {false, crypto::HMAC_eType::UNKNOWN, "Unknown error"};

    case crypto::HMAC_eType::NO_ERROR:
        return {true, crypto::HMAC_eType::NO_ERROR};

    default:
        return {false, crypto::HMAC_eType::UNKNOWN, "Unknown error"};
    }
}

}

// ==================================================================
// Costume Base64
// ==================================================================

ReturnResult<bytes_buf, crypto::HMAC_eType>
crypto::Hmac_global_hash(
    crypto::HmacAlgorithm Algoraithm, 
    const bytes_buf& key,
    const bytes_buf& input
) {

    // Verifi algorithm
    if (!get_evp_md(Algoraithm))
        return make_error<bytes_buf>(HMAC_eType::INVALID_ALGORITHM);

    // Verifi key and input
    if (!key.data() && key.size()>0)    
        return make_error<bytes_buf>(HMAC_eType::INVALID_KEY);
    if (!input.data() && input.size()>0)
        return make_error<bytes_buf>(HMAC_eType::INVALID_INPUT);
    if (key.size() >= INT_MAX)
        return make_error<bytes_buf>(HMAC_eType::KEY_TOO_LARGE);

    // Initialyze result buffer
    bytes_buf result_buf;
    try{result_buf.resize(EVP_MAX_MD_SIZE);} catch (std::bad_alloc) {
        return make_error<bytes_buf>(HMAC_eType::MEMORY_ERROR);
    }
    if (result_buf.size() < EVP_MAX_MD_SIZE)
        return make_error<bytes_buf>(HMAC_eType::INVALID_OUTPUT_BUFFER);

    // Initialyze result lenght
    unsigned int result_len = 0;

    // Avoid OpenSSL 3.0.2 bug when both key and input pointers are nullptr (len == 0)
    static constexpr byte k_empty_dummy = 0;
    const byte* key_ptr = key.empty() ? &k_empty_dummy : key.data();
    const byte* input_ptr = input.empty() ? &k_empty_dummy : input.data();

    // Get HMAC hash
    byte* r_ptr = HMAC(
        get_evp_md(Algoraithm),
        key_ptr,
        static_cast<int>(key.size()),
        input_ptr,
        input.size(),
        result_buf.data(),
        &result_len
    );
    result_buf.resize(result_len);

    // Verifi outputs
    if (result_buf.data() != r_ptr || !r_ptr || !result_buf.data()) 
        return make_error<bytes_buf>(HMAC_eType::OPERATION_FAILED);

    return {true, HMAC_eType::NO_ERROR, "", result_buf};
}

ReturnResult<bool, crypto::HMAC_eType>
crypto::Hmac_global_verifi(
    crypto::HmacAlgorithm Algorithm, 
    const bytes_buf& key,
    const bytes_buf& input,
    const bytes_buf& hash
) {
    // Get the data of hash
    auto inhash = Hmac_global_hash(Algorithm,key,input);
    if (!inhash) return make_error<bool>(inhash.error_type);

    // Verifi sizes
    if (inhash.value.size() != hash.size())
        return make_error<bool>(HMAC_eType::VERIFY_MISMATCH);

    // Verifi hases
    if (CRYPTO_memcmp(
        hash.data(),
        inhash.value.data(),
        hash.size()
    ) != 0)
        return make_error<bool>(HMAC_eType::VERIFY_MISMATCH);

    return {true, HMAC_eType::NO_ERROR, "", true};
}