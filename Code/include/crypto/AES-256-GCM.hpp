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
        DECRIPTION ///< Decriting encripted data
    };
    
    /// @struct AES_256_GCM_Encryption
    /// @brief All AES-256-GCM encription results
    struct API AES_256_GCM_Encryption {
        bytes_arr<16> tag; ///< The tag of encrypted data (needed for verification)
        bytes_arr<12> iv; ///< The temp salt that added to algorithm during operation (needed to decrypt)
        bytes_buf data; ///< Encription result
        std::string B64_tag; ///< The tag of encrypted data (needed for verification) by Base64 format
        std::string B64_iv; ///< The temp salt that added to algorithm during operation (needed to decrypt) by Base64 format
        std::string B64_data; ///< Encription result by Base64 format
        int output_len; ///< Encription result lenght
    };

    /// @struct AES_256_GCM_Decryption
    /// @brief All AES-256-GCM decription results 
    struct API AES_256_GCM_Decryption {
        bytes_buf data; ///< Decryption result
        std::string B64_data; ///< Decryption result by Base64 format
        int output_len; ///< Decryption result leght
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
            EvpPtr ctx_; // Cipher context

            bytes_arr<32> key_; // Key of cipher
            bytes_arr<12> iv_; // iv or nonce
            bytes_arr<16> tag_; // tag of cipher

            bytes_buf output; // output of operaion
            int output_len = 0; // output len

            AES_256_GCM_operations curent_operation; // The curent operation
            int input_len = 0; // The data inputt lenth

            EVP_statuses status = EVP_statuses::NOT_READY; // The Curent operation
            EVP_eType error = EVP_eType::NO_ERROR;

        public:
            
            AES_256_GCM(const bytes_arr<32>& key,int operation); // Constructure of class, used to initialize context with key, use rand_iv = false for decription
            
            ~AES_256_GCM() = default; // Free the memory and delete object
            AES_256_GCM& operator=(const AES_256_GCM&) = delete; // The user of this object can't copy the object
            
            void initialize_decrypt(const bytes_arr<12>&  iv, const bytes_arr<16>& tag); // Intialize the iv and tag for decription
            void update_data(const bytes_buf& data); // Update the buffer of data
            void update_data_via_str(const std::string& data); // Update the buffer of data
            
            AES_256_GCM_Encryption encrypt(); // Get the encription result
            AES_256_GCM_Decryption decrypt(); // Get the result of decription
            
    };
}