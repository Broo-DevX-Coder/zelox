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

// == Local ==
#include <global.hpp>

// == Libs ==
#include <array>

// == openssl ==
#include <openssl/evp.h>

// ==================================================================
// Namespace
// ==================================================================
namespace crypto
{
    // The costume deleter of sha256 mvp pointer
    struct SHA256_MVP_stume_Deleter {
        void operator()(EVP_MD_CTX* p) const noexcept {
            EVP_MD_CTX_free(p);
        }
    };

    // Type of sha256 mvp context
    using Sha256_MvpPtr = std::unique_ptr<EVP_MD_CTX, SHA256_MVP_stume_Deleter>;

    /// @brief The enum of all256 errors
    enum class SHA256_eType {
        NO_ERROR, // Every thing is normal
        MEMORY_ERROR, // There is a error when reserving memory or write/read in/from memory
        NO_DATA_TO_WORK, // Input is null
        FINALIZED_OBJECT, ///< The object is aleready finalized
        NOT_READY_OBJECT, ///< The object is not ready yet
        UNREADY_DATA, ///< Data are not ready, finalyze object first
        B64_ERROR, ///< Error from base64 function
        UNKNOWN // Unkown error
    };

    enum class SHA256_status {
        NOT_READY, ///< The object doesn't created yet
        READY_TO_DATA, ///< Ready to add data by update_data() or update_via_str()
        FINALYZED, ///< Aleready finalized, no more data
        ERROR ///< There is an error
    };

    /*
        The SHA-256 wrapper class, used like this:
        1- Create the object by `SHA_256 sha();`
        2- Add data to the class by `update_data(vector<unsigned char>)`, and aloso by str like `update_via_str(string)`
        3- Finalyze the operation by `sha.finalyze()`, this function returns a buffer of data 32 byte (256 bit)
        4- you can get a data after finalyze by: sha.hex() | sha.base64() | sha.bytes() | sha.c_base64() 
        the last one for costume base64
    */
    

    class API SHA_256 {
        private:
            Sha256_MvpPtr ctx_; // The EVP context of OpenSSL
            bytes_buf hash; // The final hash
            SHA256_status status = SHA256_status::NOT_READY; // The curent status of object
            SHA256_eType error = SHA256_eType::NO_ERROR; // The error code if there is an error
            unsigned int hash_len = 0; // hash lenth, is already 32 byte if there is not any error
        
        public:
            /// @brief The constructure of mudule, prepare context of openssl
            SHA_256();
            SHA_256(const crypto::SHA_256 &) = delete;
            ~SHA_256() = default;

            /// @brief Get the status of the object
            SHA256_status get_status() const noexcept {return status;}

            /// @brief Get the error code
            SHA256_eType get_error() const noexcept {return error;}
            explicit operator bool() const noexcept {return error == SHA256_eType::NO_ERROR;}

            /// @brief Initialyze OpenSSL context and hash array to calculate new hash
            /// @return operation result (failed or success)
            ReturnResult<bool, SHA256_eType> initialyze();

            /// @brief Update data by bytes buffer
            /// @param data data as a buffer of bytes 
            /// @return result that hows status of operation
            ReturnResult<bool, SHA256_eType> update_data(const std::vector<byte>& data); 
            
            /// @brief Update data by normal string
            /// @param data data as a normal string
            /// @return result that hows status of operation
            ReturnResult<bool, SHA256_eType> update_via_str(const std::string& data);

            /// @brief Get the final result of hashing
            /// @return The result of operation
            ReturnResult<bool, SHA256_eType> finalyze(); 

            ReturnResult<std::string, SHA256_eType> get_hex(); // Get the final result of hashing by hex degest
            ReturnResult<std::string, SHA256_eType> get_base64(); // Get the final result of hashing by base64 format
            ReturnResult<bytes_buf, SHA256_eType> get_bytes(); // Get the hash by bytes
    };
    
}