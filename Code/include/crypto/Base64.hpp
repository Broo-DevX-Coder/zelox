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

// ==================================================================
// Base64 functions definition
// ==================================================================

/// @brief All crypto, encoding and hashing functions
namespace crypto {

    /// @brief Base64 errors
    enum class API B64_eType {
        NO_ERROR, ///< Every thing is normal
        MEMORY_ERROR, ///< There is a error when reserving memory or write/read in/from memory
        INVALID_B64_FORMAT, ///< Invalide base64 format (string is ot base64 or in correpted)
        NO_DATA_TO_WORK, ///< Input is null
        UNKNOWN ///< Unkown error
    };

    /// @brief Encode buffer bytes by base64 algorithm
    /// @param data bytes buffer
    /// @return a base64 format string inside return result struct
    API ReturnResult<std::string,B64_eType> B64_encode(const bytes_buf& data);

    /// @brief Decode string of base64 algorithm format to a normal bytes buffer
    /// @param string base64 string 
    /// @return buffer of normal bytes inside return result struct
    API ReturnResult<bytes_buf,B64_eType> B64_decode(const std::string& string);

}