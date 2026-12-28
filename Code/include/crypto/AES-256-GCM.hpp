#pragma once

// ==================================================================
// Marcos
// ==================================================================
#ifdef BUILDING_COMPILER_DLL
    #if defined(_WIN32)
        #define API __declspec(dllexport)
    #else
        #define API __attribute__((visibility("default")))
    #endif
#else
    #if defined(_WIN32)
        #define API __declspec(dllimport)
    #else
        #define API 
    #endif
#endif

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
    struct API AES_256_GCM_Encryption_out {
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
    struct API AES_256_GCM_Decryption_out {
        bytes_buf data; ///< Decryption result
        bytes_arr<16> tag; ///< The tag of encrypted data (needed for verification)
        std::string B64_data; ///< Decryption result by Base64 format
        std::string B64_tag; ///< The tag of encrypted data (needed for verification) by Base64 format
        std::string Hex_data; ///< Decryption result by HexDigest format
        std::string Hex_tag; ///< The tag of encrypted data (needed for verification) by HexDigest format
        size_t output_len; ///< Decryption result leght
    };

    /*  
        The class of AES-256-GCM algorithm, 
        1- create a norlmal object by ites constructure like `cipher = AES_256_GCM(key,operation)`
        2- Use the function `initialize(nonce || nullptr)` to initialize the class to encrypt or decrypt
        3- Use `update` to add data like chunkkes to algorithm
        4- Use `ecrypt_finalyze` to get ciphered data and tag and to free the memory
        6- If you want decrypt, just use all of these steps but don't use `encrypt_finalyze`, use `decrypt_finalyze(data_encripted,tag)` to get real data or null data if there is an error
        7- Use `get_register` to get all of the register of encription
    */
    class API AES_256_GCM {
        private:
            Evp_Cipher_Ptr ctx_; // Cipher context

            bytes_arr<32> key_; // Key of cipher
            bytes_arr<12> iv_; // iv or nonce
            bytes_arr<16> tag_; // tag of cipher

            bool has_key_ = false;
            bool has_iv_ = false;
            bool has_tag_ = false;

            bytes_buf output; // output of operaion
            size_t output_len = 0; // output len
            size_t input_len = 0; // The data inputt lenth

            AES_256_GCM_operations curent_operation; // The curent operation
            EVP_statuses status = EVP_statuses::NOT_READY; // The Curent operation
            EVP_eType error = EVP_eType::NO_ERROR; // The curent error code

            /// @brief Is the object need more data to start work
            bool need_more_data() noexcept {
                bool ready = has_key_ && has_iv_ && (has_tag_ || curent_operation == AES_256_GCM_operations::ENCRIPTION);
                if (!ready && (status != EVP_statuses::NOT_READY && status != EVP_statuses::FINALYZED && status != EVP_statuses::ERROR))
                    status = EVP_statuses::NEED_MORE_DATA;
                return !ready;
            }
            
            /// @brief get the needed data
            EVP_eType needed_setting() const noexcept {
                if (!has_key_) return EVP_eType::KEY_NOT_READY;
                else if (!has_iv_) return EVP_eType::IV_NOT_READY;
                else if (!has_tag_ && curent_operation == AES_256_GCM_operations::DECRIPTION) return EVP_eType::TAG_NOT_READY;
                else return EVP_eType::NO_ERROR;
            }

        public:
            /// @brief Constructure of class, used to initialize context with key
            /// @param key The key Size = 32 byte
            /// @param operation The operation
            AES_256_GCM(const bytes_arr<32>& key,AES_256_GCM_operations operation);
            
            AES_256_GCM(AES_256_GCM&) = delete;
            ~AES_256_GCM() = default; // Free the memory and delete object
            AES_256_GCM& operator=(const AES_256_GCM&) = delete; // The user of this object can't copy the object

            /// @brief Reinitialyze the cipher context without recreation
            /// @param operation The needed operation
            /// @return refresh result (success/error)
            ReturnResult<bool, EVP_eType> refresh(AES_256_GCM_operations operation);

            /// @brief Create a new OpenSSL context
            /// @return The result of the creation
            ReturnResult<bool, EVP_eType> new_context();

            /// @brief Get the status of the object
            EVP_statuses get_status() const noexcept {return status;}

            /// @brief Get the error code
            EVP_eType get_error() const noexcept {return error;}
            explicit operator bool() const noexcept {return error == EVP_eType::NO_ERROR;}

            /// @brief initialyze cipher key
            /// @param key cipher key (32 byte)
            /// @return initialyze result (success/error)
            ReturnResult<bool, EVP_eType> initialyze_key(const bytes_arr<32>& key);

            /// @brief initialyze cipher iv
            /// @param iv cipher iv (12 byte)
            /// @param force_manual_iv Force enter manual iv
            /// @return initialyze result (success/error)
            ReturnResult<bool, EVP_eType> initialyze_iv(const bytes_arr<12>& iv={}, bool force_manual_iv=false);

            /// @brief initialyze cipher tag (ignored when curent_operation is encryption)
            /// @param tag cipher tag (16 byte)
            /// @return initialyze result (success/error)
            ReturnResult<bool, EVP_eType> initialyze_tag(const bytes_arr<16>& tag);
            
            /// @brief Add data to algorithm (encryption/decryption)
            /// @param data The raw data (buffer of bytes)
            /// @return The adding result (normal/error in addinf data)
            ReturnResult<bool, EVP_eType> update_data(const bytes_buf& data);
            
            /// @brief Get the encription result
            /// @return Result of operation (data/error)
            ReturnResult<AES_256_GCM_Encryption_out, EVP_eType> encrypt();

            /// @brief Get the result of decription
            /// @return Result of operation (data/error)
            ReturnResult<AES_256_GCM_Decryption_out, EVP_eType> decrypt();
    };
}