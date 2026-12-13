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

// == Libs ==
#include <string>
#include <vector>
#include <memory>
#include <array>

// ==================================================================
// Types
// ==================================================================

// One raw byte
using byte = unsigned char;

// Bytes buffer
using bytes_buf = std::vector<byte>;

// Bytes array
template <std::size_t N>
using bytes_arr = std::array<byte, N>;

// ==================================================================
// Structs
// ==================================================================
    
/**
 * @brief Struct of any return in project, it contains value of any type, success bolean, and message from redirecture, and the error type as a unknown type to every returner set its specifications
 * @tparam ValueT the type oof the value returned
 * @tparam ErrorT the specificated error type for every returner
 */
template<typename ValueT, typename ErrorT> 
struct API ReturnResult {
    bool success; ///< is the return seccess
    ErrorT error_type; ///< the error specification
    std::string message; ///< message from returner
    ValueT value; ///< value returned

    explicit operator bool() const noexcept {return success;} 
};
