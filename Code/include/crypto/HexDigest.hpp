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
#include <unordered_map> 


// ==================================================================
// Namespace
// ==================================================================

/// @brief All crypto, encoding and hashing functions
namespace crypto
{ 
    /// @brief Contant string hex letters to raw byte
    inline const std::unordered_map<char, byte> HEX_TO_DEC = {
        {'0', 0},  {'1', 1},  {'2', 2},  {'3', 3},
        {'4', 4},  {'5', 5},  {'6', 6},  {'7', 7},
        {'8', 8},  {'9', 9},
        {'a', 10}, {'b', 11}, {'c', 12}, {'d', 13}, {'e', 14}, {'f', 15},
        {'A', 10}, {'B', 11}, {'C', 12}, {'D', 13}, {'E', 14}, {'F', 15}
    };

    /// @brief All errors types of hex digets functions
    enum class HexDigest_eType {
        NO_ERROR, ///< Every thing is clear
        INVALIDE_HEX_DIGEST_FORMAT, ///< The format of hex degest is false
        UNKNOWN ///< Unknown error
    };

    /// @brief Turn any vector of unsigned char to string by hex digest
    /// @param input Buffer of raw bytes
    /// @return string
    API ReturnResult<std::string, HexDigest_eType>
    hex_digest(
        const bytes_buf& input
    );

    /// @brief Turn any hex digest encoding string to a bytes buffer
    /// @param hex_str hex digest string
    /// @return bytes buffer
    API ReturnResult<bytes_buf, HexDigest_eType>
    hex2bytes(
        const std::string& hex_str
    );

}