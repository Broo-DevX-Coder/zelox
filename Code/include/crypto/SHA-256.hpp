#pragma once
#include <global_api.hpp>

// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include <crypto/EVP.hpp>

// ==================================================================
// Namespace
// ==================================================================
namespace crypto
{

    /**
     * @class SHA_256
     * @brief Wrapper class for the SHA-256 cryptographic hash algorithm using OpenSSL EVP.
     *
     * Computes a 32-byte (256-bit) digest from one or more input chunks and exposes
     * the finalized digest as raw bytes, hexadecimal, or Base64.
     *
     * @details Typical usage:
     * @code{.cpp}
     * crypto::SHA_256 sha;
     * sha.update_data(bytes_buf("hello "));
     * sha.update_data(bytes_buf("world"));
     * sha.finalyze();
     *
     * auto hex_res   = sha.get_hex();
     * auto b64_res   = sha.get_base64();
     * auto bytes_res = sha.get_bytes();
     * @endcode
     *
     * To hash another message with the same object, call refresh() (or new_context() followed by refresh()).
     *
     * @note This class is non-copyable to prevent sharing or double-freeing the OpenSSL EVP_MD context.
     */
    class ZELOX_API SHA_256 {
        private:
            EvpMD_Ptr ctx_;                                ///< OpenSSL EVP message digest context.
            bytes_buf hash;                                ///< Buffer storing the finalized 32-byte digest.
            EVP_statuses status = EVP_statuses::NOT_READY; ///< Current lifecycle status of the hasher object.
            EVP_eType error = EVP_eType::NO_ERROR;         ///< Last recorded error code.
            unsigned int hash_len = 0;                     ///< Final digest length in bytes (32 on success).
        
        public:
            /// @brief Constructs a SHA-256 hasher and initializes its OpenSSL EVP digest context.
            SHA_256();

            /// @brief Copy constructor is deleted (OpenSSL context ownership is unique).
            SHA_256(const crypto::SHA_256 &) = delete;

            /// @brief Destructor. Releases the underlying OpenSSL digest context automatically.
            ~SHA_256() = default;

            /// @brief Returns the current lifecycle status of the hasher object.
            /// @return Current `EVP_statuses` state.
            EVP_statuses get_status() const noexcept {return status;}

            /// @brief Returns the last error code recorded by the object.
            /// @return Current `EVP_eType` error code (`EVP_eType::NO_ERROR` if none).
            EVP_eType get_error() const noexcept {return error;}

            /// @brief Checks whether the object is currently in an error-free state.
            /// @return `true` if `get_error() == EVP_eType::NO_ERROR`, `false` otherwise.
            explicit operator bool() const noexcept {return error == EVP_eType::NO_ERROR;}

            /// @brief Resets the existing digest context so the object can hash a new message.
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> refresh();

            /// @brief Allocates a new OpenSSL EVP digest context and discards the previous one.
            /// @note Call refresh() after this method before calling update_data() or finalyze().
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> new_context();

            /// @brief Feeds a chunk of bytes into the active SHA-256 hash computation.
            /// @param data Input buffer of bytes to hash.
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> update_data(const bytes_buf& data); 

            /// @brief Finalizes the SHA-256 computation and stores the resulting 32-byte digest internally.
            /// @note Must be called before retrieving output via get_bytes(), get_hex(), or get_base64().
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> finalyze(); 

            /// @brief Returns the finalized SHA-256 digest encoded as a lowercase hexadecimal string.
            /// @return Result containing the 64-character hex string, or an `EVP_eType` error code if not finalized.
            ReturnResult<std::string, EVP_eType> get_hex();

            /// @brief Returns the finalized SHA-256 digest encoded in Base64 format.
            /// @return Result containing the Base64 string, or an `EVP_eType` error code if not finalized.
            ReturnResult<std::string, EVP_eType> get_base64();

            /// @brief Returns the finalized SHA-256 digest as raw bytes.
            /// @return Result containing the 32-byte `bytes_buf`, or an `EVP_eType` error code if not finalized.
            ReturnResult<bytes_buf, EVP_eType> get_bytes();
    };
    
}