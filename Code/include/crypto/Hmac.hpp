#pragma once
#include <global_api.hpp>

// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "global.hpp"

// ==================================================================
// Namespace
// ==================================================================
namespace crypto
{

    /// @brief All supported HMAC hash algorithms
    enum class HmacAlgorithm {
        SHA1,       ///< SHA-1, 160-bit (20 bytes) digest; legacy, avoid for new security designs
        SHA224,     ///< SHA-2 family (SHA-224), 224-bit (28 bytes) digest
        SHA256,     ///< SHA-2 family (SHA-256), 256-bit (32 bytes) digest; widely recommended standard
        SHA384,     ///< SHA-2 family (SHA-384), 384-bit (48 bytes) digest
        SHA512,     ///< SHA-2 family (SHA-512), 512-bit (64 bytes) digest
        SHA512_224, ///< SHA-2 family (SHA-512/224), 224-bit (28 bytes) digest; fast on 64-bit CPUs
        SHA512_256, ///< SHA-2 family (SHA-512/256), 256-bit (32 bytes) digest; fast on 64-bit CPUs
        SHA3_224,   ///< SHA-3 family (Keccak), 224-bit (28 bytes) digest
        SHA3_256,   ///< SHA-3 family (Keccak), 256-bit (32 bytes) digest
        SHA3_384,   ///< SHA-3 family (Keccak), 384-bit (48 bytes) digest
        SHA3_512    ///< SHA-3 family (Keccak), 512-bit (64 bytes) digest
    };
        
    /// @brief HMAC errors
    enum class HMAC_eType {
        NO_ERROR,              ///< Everything is normal
        INVALID_ALGORITHM,     ///< HmacAlgorithm value is invalid or resolved EVP_MD pointer is null
        INVALID_KEY,           ///< Key pointer is null while key size is greater than zero
        KEY_TOO_LARGE,         ///< Key size exceeds INT_MAX (prevents size_t to int overflow)
        INVALID_INPUT,         ///< Input pointer is null while input size is greater than zero
        INVALID_OUTPUT_BUFFER, ///< Output buffer is null or smaller than the algorithm digest length
        MEMORY_ERROR,          ///< Failed to reserve memory for the output buffer
        OPERATION_FAILED,      ///< OpenSSL HMAC() returned null or unexpected output length
        VERIFY_MISMATCH,       ///< Hmac verification failed
        UNKNOWN                ///< Unknown error
    };

    /*
        HMAC global algorithm hashing function
        Inputs: Algorithm: EVP_MD_hash pointer
                Key: vector of unsigned chars
                Messgage: vector of unsigned char
        Output: HMAC_resul
    */
    ZELOX_API ReturnResult<bytes_buf, HMAC_eType>
    Hmac_global_hash(
        HmacAlgorithm Algorithm, 
        const bytes_buf& key,
        const bytes_buf& input
    );
    
    /*
        HMAC global algorithm verifi function
        Inputs: Algorithm: EVP_MD_hash pointer
                Key: vector of unsigned chars
                Messgage: vector of unsigned char
        Output: HMAC_resul
    */
    ZELOX_API ReturnResult<bool, HMAC_eType>
    Hmac_global_verifi(
        HmacAlgorithm Algorithm,
        const bytes_buf& key,
        const bytes_buf& input,
        const bytes_buf& hash
    );
}
