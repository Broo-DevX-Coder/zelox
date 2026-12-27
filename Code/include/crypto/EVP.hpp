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
#include <global.hpp>

// == OpenSSl ==
#include <openssl/evp.h>

// ==================================================================
// Namespace
// ==================================================================

/// @brief All crypto, encoding and hashing functions
namespace crypto {
    // The costume deleter of evp_md pointer
    struct API EVPMD_costume_Deleter {
        void operator()(EVP_MD_CTX* p) const noexcept {
            EVP_MD_CTX_free(p);
        }
    };

    // The costume deleter of evp_md pointer
    struct API EVP_Cipher_costume_Deleter {
        void operator()(EVP_CIPHER_CTX* p) const noexcept {
            EVP_CIPHER_CTX_free(p);
        }
    };

    // Type of evp md context unique pointer
    using EvpMD_Ptr = std::unique_ptr<EVP_MD_CTX, EVPMD_costume_Deleter>;

    // Type of evp_cipher context unique pointer
    using Evp_Cipher_Ptr = std::unique_ptr<EVP_CIPHER_CTX, EVP_Cipher_costume_Deleter>;

    /// @brief The enum of all evp errors
    enum class EVP_eType {
        NO_ERROR, // Every thing is normal
        MEMORY_ERROR, // There is a error when reserving memory or write/read in/from memory
        NO_DATA_TO_WORK, // Input is null
        FINALIZED_OBJECT, ///< The object is aleready finalized
        NOT_READY_OBJECT, ///< The object is not ready yet
        UNREADY_DATA, ///< Data are not ready, finalyze object first
        UNALLOWED_OPERATION, ///< This operation is unallowed for the moment
        UNKNOWN, // Unkown error
        
        B64_ERROR, ///< Error from base64 function

        KEY_NOT_READY, ///< When key is not ready to encrypt/decrypt
        IV_NOT_READY, ///< When iv is not ready to decrypt 
        TAG_NOT_READY, ///< When tag is not ready to decrypt 
        ENCRIPTION_ERROR, ///< When encryption failed (data correpted or any other error)
        DECRYPTION_ERROR ///< When decryption failed (data correpted or any other error or uncorrect data)
    };

    /// @brief All evp classes statuses
    enum class EVP_statuses {
        NOT_READY, ///< The object doesn't created yet
        NEED_MORE_DATA, ///< The object need more settings befor adding data
        READY_TO_DATA, ///< Ready to add data by update_data() or update_via_str()
        FINALYZED, ///< Aleready finalized, no more data
        ERROR ///< There is an error
    };

    /// @brief A function to create error of crypto functions
    /// @tparam returnT The return type of function
    /// @param error The error code from enum of errors
    /// @param comment A comment to explain error more
    /// @return A full error struct ready to return directelly
    template<typename returnT>
    ReturnResult<returnT,crypto::EVP_eType> 
    make_evp_error(crypto::EVP_eType error, std::string comment="") {
        switch (error) {
            
            case crypto::EVP_eType::MEMORY_ERROR:
                return {false,crypto::EVP_eType::MEMORY_ERROR,"Unknown memory error\n" + comment};
            
            case crypto::EVP_eType::NO_DATA_TO_WORK:
                return {false,crypto::EVP_eType::NO_DATA_TO_WORK,"Data entred are null\n" + comment};
            
            case crypto::EVP_eType::FINALIZED_OBJECT:
                return {false,crypto::EVP_eType::FINALIZED_OBJECT,"The object is aleready finalized\n" + comment};
            
            case crypto::EVP_eType::UNREADY_DATA:
                return {false,crypto::EVP_eType::UNREADY_DATA,"Hash data are not ready yet, finalyze object first\n" + comment};
            
            case crypto::EVP_eType::NOT_READY_OBJECT:
                return {false,crypto::EVP_eType::NOT_READY_OBJECT,"The object is not ready yet\n" + comment};

            case crypto::EVP_eType::UNALLOWED_OPERATION:
                return {false,crypto::EVP_eType::UNALLOWED_OPERATION,"Operation rejected for the moment\n" + comment};
            
            case crypto::EVP_eType::B64_ERROR:
                return {false,crypto::EVP_eType::B64_ERROR,"Error from base64\n" + comment};

            case crypto::EVP_eType::KEY_NOT_READY:
                return {false,crypto::EVP_eType::KEY_NOT_READY,"Key is not ready, no key founded\n" + comment};

            case crypto::EVP_eType::IV_NOT_READY:
                return {false,crypto::EVP_eType::IV_NOT_READY,"IV is not ready, no iv founded\n" + comment};

            case crypto::EVP_eType::TAG_NOT_READY:
                return {false,crypto::EVP_eType::TAG_NOT_READY,"Tag is not ready, no tag founded\n" + comment};

            case crypto::EVP_eType::ENCRIPTION_ERROR:
                return {false,crypto::EVP_eType::ENCRIPTION_ERROR,"Encryption failed\n" + comment};

            case crypto::EVP_eType::DECRYPTION_ERROR:
                return {false,crypto::EVP_eType::DECRYPTION_ERROR,"Decryption failed\n" + comment};
            
            case crypto::EVP_eType::UNKNOWN:
                return {false,crypto::EVP_eType::UNKNOWN,"Unknown error\n" + comment};

            case crypto::EVP_eType::NO_ERROR:
                return {true,crypto::EVP_eType::NO_ERROR};
        
            default: return {true,crypto::EVP_eType::NO_ERROR};
        }
    }
}
