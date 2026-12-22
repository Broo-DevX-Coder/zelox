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
#include <map>
#include <unordered_map>
#include <algorithm>
#include <ostream>

// ==================================================================
// Types
// ==================================================================

// One raw byte
using byte = unsigned char;

// Bytes array
template <std::size_t N>
struct bytes_arr: public std::array<byte, N> {
    using std::array<byte, N>::array; // Use all parent's constructures

    /// @brief Create the array of from a string
    /// @param s_ String
    bytes_arr(const std::string& s_) {
        this->fill(0x00);
        const size_t count = std::min(N, s_.size());
        std::copy_n(s_.begin(), count, this->begin());
    }

    /// @brief Constructure of normal bytes array (all byts are 0x00)
    constexpr bytes_arr() noexcept { this->fill(0x00); }

    /// @brief convert the array of bytes to a string
    operator std::string() const {
        return std::string(this->begin(), this->end());
    }

    /// @brief Is the array empty ??
    explicit operator bool() const noexcept {
        return !std::ranges::all_of(*this, [](byte b){return b == 0x00;});
    }

    /// @brief Show if array is empty or all is 0x00
    constexpr bool empty() const noexcept {
        return 
            std::ranges::all_of(*this, [](byte b){return b == 0x00;}) ||
            this->size() == 0;
    }

    /// @brief Operator of comparition (equal) between normal string and bytes array  
    friend bool operator== (const bytes_arr<N>& op1, const std::string& op2) {
        // Test sizes
        if (op1.size() != op2.size()) 
            return false;
        // Test values 
        for (size_t i=0; i<op1.size(); i++) {
            if (op1[i] != op2[i]) {
                return false;
            }
        }
        return true;
    }

    /// @brief allow printing array of bytes in any output stream (std::cout ...)
    friend std::ostream& operator<< (std::ostream& os, const bytes_arr<N>& buff) {
        static constexpr char hex[] = "0123456789ABCDEF";

        os << "{";
        for (size_t i=0; i<buff.size(); i++) {
            if (i>0) os << ", ";
            os << "0x" << hex[buff[i] >> 4] << hex[buff[i] & 0x0f];
        }
        os << "}";

        return os;
    }
};

/// @brief The bytes buffer (vector of unsigned chars)
struct API bytes_buf: public std::vector<byte> {
    using std::vector<byte>::vector; // Get all constructures

    /// @brief Create the bytes vector from bytes array
    /// @tparam N Size of array
    /// @param a_ The array
    template<std::size_t N>
    bytes_buf(const bytes_arr<N>& a_):
        std::vector<byte>(a_.begin(),a_.end()) {}

    /// @brief Create the bytes vector from string
    /// @param a_ The string object
    bytes_buf(const std::string& s_):
        std::vector<byte>(s_.begin(),s_.end()) {}

    /// @brief Convert the vector to an array of N element
    /// @tparam N Size of array
    template<std::size_t N>
    operator bytes_arr<N>() const {
        bytes_arr<N> arr{};
        const size_t M = std::min(N, this->size());
        std::copy_n(this->begin(), M, arr.begin());
        return arr;
    }
 
    /// @brief Convert the vector to a string
    operator std::string() const {
        return std::string(this->begin(), this->end());
    }

    /// @brief Is the vector empty ??
    explicit operator bool() const noexcept {
        return !this->empty() && !std::ranges::all_of(*this, [](byte b){return b == 0x00;});
    } 

    /// @brief Operator of comparition (equal) between normal string and bytes buffer  
    friend bool operator== (const bytes_buf& op1, const std::string& op2) {
        // Test sizes
        if (op1.size() != op2.size()) 
            return false;
        // Test values 
        for (size_t i=0; i<op1.size(); i++) {
            if (op1[i] != op2[i]) {
                return false;
            }
        }
        return true;
    }  

    /// @brief allow printing buffer of bytes in any output stream (std::cout ...)
    friend std::ostream& operator<< (std::ostream& os, const bytes_buf& buff) {
        static constexpr char hex[] = "0123456789ABCDEF";

        os << "{";
        for (size_t i=0; i<buff.size(); i++) {
            if (i>0) os << ", ";
            os << "0x" << hex[buff[i] >> 4] << hex[buff[i] & 0x0f];
        }
        os << "}";

        return os;
    }
};

// ==================================================================
// operators
// ==================================================================

template<size_t N>
bool operator== (const bytes_buf& op1, const bytes_arr<N>& op2) {
    // Test sizes
    if (op1.size() != op2.size()) 
        return false;

    // Test values 
    for (size_t i=0; i<op1.size(); i++) {
        if (op1[i] != op2[i]) {
            return false;
        }
    }
    return true;
}

// ==================================================================
// Structs
// ==================================================================
    
/**
 * @brief Struct of any return in project, it contains value of any type, success bolean, and message from redirecture, and the error type as a unknown type to every returner set its specifications
 * @tparam ValueT the type oof the value returned
 * @tparam ErrorT the specificated error type for every returner
 */
template<typename ValueT, typename ErrorT> 
struct ReturnResult {
    bool success; ///< is the return seccess
    ErrorT error_type; ///< the error specification
    std::string message; ///< message from returner
    ValueT value; ///< value returned

    explicit operator bool() const noexcept {return success;} 
};
