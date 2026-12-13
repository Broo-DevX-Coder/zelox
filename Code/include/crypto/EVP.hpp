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
    // The costume deleter of evp pointer
    struct EVP_costume_Deleter {
        void operator()(EVP_MD_CTX* p) const noexcept {
            EVP_MD_CTX_free(p);
        }
    };

    // Type of evp context unique pointer
    using EvpPtr = std::unique_ptr<EVP_MD_CTX, EVP_costume_Deleter>;

    /// @brief The enum of all evp errors
    enum class EVP_eType {
        NO_ERROR, // Every thing is normal
        MEMORY_ERROR, // There is a error when reserving memory or write/read in/from memory
        NO_DATA_TO_WORK, // Input is null
        FINALIZED_OBJECT, ///< The object is aleready finalized
        NOT_READY_OBJECT, ///< The object is not ready yet
        UNREADY_DATA, ///< Data are not ready, finalyze object first
        B64_ERROR, ///< Error from base64 function
        UNKNOWN // Unkown error
    };

    /// @brief All evp classes statuses
    enum class EVP_statuses {
        NOT_READY, ///< The object doesn't created yet
        READY_TO_DATA, ///< Ready to add data by update_data() or update_via_str()
        FINALYZED, ///< Aleready finalized, no more data
        ERROR ///< There is an error
    };

    /// @brief A function to create error for SHA256 functions
    /// @tparam returnT The return type of function
    /// @param error The error code from enum of errors
    /// @return A full error struct ready to return directelly
    template<typename returnT>
    ReturnResult<returnT,crypto::EVP_eType> 
    make_error(crypto::EVP_eType error) {
        switch (error) {
        
        case crypto::EVP_eType::MEMORY_ERROR:
            return {false,crypto::EVP_eType::MEMORY_ERROR,"Unknown memory error"};
    
        case crypto::EVP_eType::NO_DATA_TO_WORK:
            return {false,crypto::EVP_eType::NO_DATA_TO_WORK,"Data entred are null"};
    
        case crypto::EVP_eType::FINALIZED_OBJECT:
            return {false,crypto::EVP_eType::FINALIZED_OBJECT,"The object of SHA256 is aleready finalized"};
        
        case crypto::EVP_eType::UNREADY_DATA:
            return {false,crypto::EVP_eType::UNREADY_DATA,"Hash data are not ready yet, finalyze object first"};
    
        case crypto::EVP_eType::NOT_READY_OBJECT:
            return {false,crypto::EVP_eType::NOT_READY_OBJECT,"The object of SHA256 is not ready yet"};
    
        case crypto::EVP_eType::B64_ERROR:
            return {false,crypto::EVP_eType::B64_ERROR,"Error from base64"};
    
        case crypto::EVP_eType::UNKNOWN:
            return {false,crypto::EVP_eType::UNKNOWN,"Unknown error"};
            
        case crypto::EVP_eType::NO_ERROR:
            return {true,crypto::EVP_eType::NO_ERROR};
        
        default: return {true,crypto::EVP_eType::NO_ERROR};
        }
    }
}
