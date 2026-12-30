#pragma once
#include <global_api.hpp>

// ==================================================================
// Include nessary headers
// ==================================================================

// == Locals ==
#include <crypto/EVP.hpp>

// ==================================================================
// Namespace
// ==================================================================

/// @brief All crypto, encoding and hashing functions
namespace crypto
{
    /// @brief The curent operation of AES-256-GCM operation
    enum class AES_256_GCM_operations {
        ENCRIPTION, ///< Encrypting normal data
        DECRIPTION, ///< Decriting encripted data
    };
    
    /// @struct AES_256_GCM_Encryption
    /// @brief All AES-256-GCM encription results
    struct ZELOX_API AES_256_GCM_Encryption_out {
        bytes_arr<16> tag; ///< The tag of encrypted data (needed for verification)
        bytes_arr<12> iv; ///< The temp salt that added to algorithm during operation (needed to decrypt)
        bytes_buf data; ///< Encription result
        std::string B64_tag; ///< The tag of encrypted data (needed for verification) by Base64 format
        std::string B64_iv; ///< The temp salt that added to algorithm during operation (needed to decrypt) by Base64 format
        std::string B64_data; ///< Encription result by Base64 format
        std::string Hex_tag; ///< The tag of encrypted data (needed for verification) by HexDigest format
        std::string Hex_iv; ///< The temp salt that added to algorithm during operation (needed to decrypt) by HexDigest format
        std::string Hex_data; ///< Encription result by HexDigest format
        size_t output_len; ///< Encription result lenght
    };

    /// @struct AES_256_GCM_Decryption
    /// @brief All AES-256-GCM decription results 
    struct ZELOX_API AES_256_GCM_Decryption_out {
        bytes_buf data; ///< Decryption result
        bytes_arr<16> tag; ///< The tag of encrypted data (needed for verification)
        std::string B64_data; ///< Decryption result by Base64 format
        std::string B64_tag; ///< The tag of encrypted data (needed for verification) by Base64 format
        std::string Hex_data; ///< Decryption result by HexDigest format
        std::string Hex_tag; ///< The tag of encrypted data (needed for verification) by HexDigest format
        size_t output_len; ///< Decryption result leght
    };

/**
     * @class AES_256_GCM
     * @brief Wrapper class for the AES-256-GCM authenticated encryption algorithm using OpenSSL EVP.
     *
     * Supports streaming (chunked) encryption and decryption with 256-bit keys (32 bytes),
     * 96-bit IVs/nonces (12 bytes), and 128-bit authentication tags (16 bytes).
     *
     * @details Typical encryption workflow:
     * @code{.cpp}
     * crypto::AES_256_GCM cipher(key, crypto::AES_256_GCM_operations::ENCRIPTION);
     * cipher.initialyze_iv();              // Generates a random IV (or pass a custom 12-byte IV)
     * cipher.update_data(plaintext_chunk); // Can be called multiple times
     * auto enc_res = cipher.encrypt();     // Returns ciphertext, IV, and authentication tag
     * @endcode
     *
     * Typical decryption workflow:
     * @code{.cpp}
     * crypto::AES_256_GCM cipher(key, crypto::AES_256_GCM_operations::DECRIPTION);
     * cipher.initialyze_iv(iv, true);
     * cipher.initialyze_tag(tag);
     * cipher.update_data(ciphertext_chunk);
     * auto dec_res = cipher.decrypt();     // Verifies tag and returns plaintext
     * @endcode
     *
     * To reuse the same object for another operation, call refresh() (or new_context() followed by refresh()).
     *
     * @note This class is non-copyable to prevent double-freeing or sharing the OpenSSL cipher context.
     */
    class ZELOX_API AES_256_GCM {
        private:
            Evp_Cipher_Ptr ctx_; ///< OpenSSL EVP cipher context.

            bytes_arr<32> key_; ///< 256-bit (32-byte) encryption/decryption key.
            bytes_arr<12> iv_;  ///< 96-bit (12-byte) initialization vector (nonce).
            bytes_arr<16> tag_; ///< 128-bit (16-byte) GCM authentication tag.

            bool has_key_ = false; ///< Indicates whether a valid key has been initialized.
            bool has_iv_ = false;  ///< Indicates whether an IV/nonce has been initialized.
            bool has_tag_ = false; ///< Indicates whether an authentication tag has been initialized.

            bytes_buf output;      ///< Buffer holding the processed output bytes.
            size_t output_len = 0; ///< Current length of processed output data in bytes.
            size_t input_len = 0;  ///< Total length of input data processed so far in bytes.

            AES_256_GCM_operations curent_operation;        ///< Active operation mode (encryption or decryption).
            EVP_statuses status = EVP_statuses::NOT_READY;  ///< Current lifecycle status of the cipher object.
            EVP_eType error = EVP_eType::NO_ERROR;          ///< Last recorded error code.

            /// @brief Checks whether required cipher parameters (key, IV, and tag for decryption) are still missing.
            /// @return `true` if more configuration data is needed before processing, `false` otherwise.
            bool need_more_data() noexcept {
                bool ready = has_key_ && has_iv_ && (has_tag_ || curent_operation == AES_256_GCM_operations::ENCRIPTION);
                if (!ready && (status != EVP_statuses::NOT_READY && status != EVP_statuses::FINALYZED && status != EVP_statuses::ERROR))
                    status = EVP_statuses::NEED_MORE_DATA;
                return !ready;
            }
            
            /// @brief Identifies the first missing configuration parameter required for the active operation.
            /// @return Error code indicating the missing parameter, or `EVP_eType::NO_ERROR` if all parameters are set.
            EVP_eType needed_setting() const noexcept {
                if (!has_key_) return EVP_eType::KEY_NOT_READY;
                else if (!has_iv_) return EVP_eType::IV_NOT_READY;
                else if (!has_tag_ && curent_operation == AES_256_GCM_operations::DECRIPTION) return EVP_eType::TAG_NOT_READY;
                else return EVP_eType::NO_ERROR;
            }

        public:
            /// @brief Constructs an AES-256-GCM cipher object and initializes its context with the given key and mode.
            /// @param key 32-byte (256-bit) secret key.
            /// @param operation Target cipher operation (encryption or decryption).
            AES_256_GCM(const bytes_arr<32>& key, AES_256_GCM_operations operation);
            
            /// @brief Copy constructor is deleted (OpenSSL context ownership is unique).
            AES_256_GCM(AES_256_GCM&) = delete;

            /// @brief Destructor. Releases the underlying OpenSSL cipher context automatically.
            ~AES_256_GCM() = default;

            /// @brief Copy assignment operator is deleted (OpenSSL context ownership is unique).
            AES_256_GCM& operator=(const AES_256_GCM&) = delete;

            /// @brief Resets and reinitializes the existing cipher context for a new operation without reallocating it.
            /// @param operation New target operation (encryption or decryption).
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> refresh(AES_256_GCM_operations operation);

            /// @brief Allocates a fresh OpenSSL EVP cipher context, replacing the current one.
            /// @note Call refresh() after this method before setting parameters or processing data.
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> new_context();

            /// @brief Returns the current lifecycle status of the cipher object.
            /// @return Current `EVP_statuses` state.
            EVP_statuses get_status() const noexcept {return status;}

            /// @brief Returns the last error code recorded by the object.
            /// @return Current `EVP_eType` error code (`EVP_eType::NO_ERROR` if none).
            EVP_eType get_error() const noexcept {return error;}

            /// @brief Checks whether the object is currently in an error-free state.
            /// @return `true` if `get_error() == EVP_eType::NO_ERROR`, `false` otherwise.
            explicit operator bool() const noexcept {return error == EVP_eType::NO_ERROR;}

            /// @brief Sets or updates the 256-bit cipher key.
            /// @param key 32-byte secret key.
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> initialyze_key(const bytes_arr<32>& key);

            /// @brief Initializes the 96-bit IV (nonce) for the current operation.
            /// @param iv Optional 12-byte IV. Defaults to an all-zero array (triggers random generation unless forced).
            /// @param force_manual_iv If `true`, forces using the supplied @p iv even if manual override is required.
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> initialyze_iv(const bytes_arr<12>& iv={}, bool force_manual_iv=false);

            /// @brief Sets the 128-bit GCM authentication tag for decryption verification.
            /// @param tag 16-byte authentication tag.
            /// @note Ignored when the current operation mode is encryption.
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> initialyze_tag(const bytes_arr<16>& tag);
            
            /// @brief Feeds a chunk of input bytes into the active encryption or decryption operation.
            /// @param data Input byte buffer (plaintext for encryption, ciphertext for decryption).
            /// @return Result indicating success or an `EVP_eType` error code.
            ReturnResult<bool, EVP_eType> update_data(const bytes_buf& data);
            
            /// @brief Finalizes the encryption operation and produces the ciphertext and authentication tag.
            /// @return Result containing `AES_256_GCM_Encryption_out` on success, or an `EVP_eType` error code on failure.
            ReturnResult<AES_256_GCM_Encryption_out, EVP_eType> encrypt();

            /// @brief Finalizes the decryption operation and verifies the GCM authentication tag.
            /// @return Result containing `AES_256_GCM_Decryption_out` on success, or an `EVP_eType` error code if verification fails.
            ReturnResult<AES_256_GCM_Decryption_out, EVP_eType> decrypt();
    };
}