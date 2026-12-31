#pragma once
#include <global_api.hpp>

// ==================================================================
// Include nessary headers
// ==================================================================

// == Libs ==

// Data types ==
#include <string>
#include <vector>
#include <array>
#include <map>
#include <unordered_map>
#include <string_view>
#include <initializer_list>

// I/O streams
#include <iostream>
#include <sstream>

// Others
#include <memory>
#include <cstddef>
#include <stdexcept>
#include <algorithm>

// ==================================================================
// Types
// ==================================================================

// One raw byte
using byte = unsigned char;

// ==================================================================
// Forwar declarations
// ==================================================================

namespace global {
    ZELOX_API std::string bytes_to_b64(const byte* b_, size_t s_);
    ZELOX_API std::string bytes_to_hex(const byte* b_, size_t s_);
}

// ==================================================================
// Structs
// ==================================================================
    
/**
 * @brief Struct of any return in project, it contains value of any type, success bolean, and message from redirecture, and the error type as a unknown type to every returner set its specifications
 * @tparam ValueT the type of the value returned
 * @tparam ErrorT the specificated error type for every returner
 */
template<typename ValueT, typename ErrorT> 
struct ReturnResult {
    bool success{}; ///< is the return seccess
    ErrorT error_type{}; ///< the error specification
    std::string message{}; ///< message from returner
    ValueT value{}; ///< value returned

    explicit operator bool() const noexcept {return success;} 
};

// Bytes array
template <std::size_t N>
struct bytes_arr final: public std::array<byte, N> {

    /// @brief Create the array of from a string
    /// @param s_ String
    explicit bytes_arr(std::string_view s_) {
        this->fill(0x00);
        const size_t count = std::min(N, s_.size());
        std::copy_n(s_.begin(), count, this->begin());
    }

    /// @brief Constructure of normal bytes array (all byts are 0x00)
    constexpr bytes_arr() noexcept { 
        this->fill(0x00); 
    }

    /// @brief Constructure of bytes_arr to accept creation from aggregation formula
    explicit bytes_arr(std::initializer_list<byte> l_) {
        if (l_.size() > N){
            std::stringstream ss;
            ss << "The array accept just " << N << " items or less";
            throw std::overflow_error(ss.str());
        }
        this->fill(0x00);
        std::copy_n(l_.begin(),l_.size(),this->begin());
    }

    /// @brief Are all bytes in buffer zero
    /// @return true: if empty() or all bytes are zero | false: if there is one byte != 0
    bool is_zero() const noexcept {
        if (this->empty()) return true;
        return std::ranges::all_of(*this, [](byte b){return b == 0x00;});
    }

    /// @brief Turn the array of bytes to a stl string
    /// @return the stl string
    std::string to_str() const {
        return std::string(this->begin(), this->end());
    }

    /// @brief Turn the array of bytes to a base64 format
    /// @return the base64 string
    std::string to_b64() const {
        return global::bytes_to_b64(this->data(), this->size());
    };

    /// @brief Turn the array of bytes to a hex digest format
    /// @return the hex string
    std::string to_hex() const {
        return global::bytes_to_hex(this->data(), this->size());
    }

    /// @brief convert the array of bytes to a string
    explicit operator std::string() const {
        return this->to_str();
    }

    /// @brief Operator of comparition (equal) between normal string and bytes array  
    friend bool operator== (const bytes_arr<N>& op1, std::string_view op2) {
        // Test sizes
        if (op1.size() != op2.size()) 
            return false;
        // Test values 
        for (size_t i=0; i<op1.size(); i++) {
            if (static_cast<byte>(op1[i]) != static_cast<byte>(op2[i])) {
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
struct bytes_buf final: public std::vector<byte> {
    using std::vector<byte>::vector; // Get all constructures

    /// @brief Create the bytes vector from bytes array
    /// @tparam N Size of array
    /// @param a_ The array
    template<std::size_t N>
    explicit bytes_buf(const bytes_arr<N>& a_):
        std::vector<byte>(a_.begin(),a_.end()) {}

    /// @brief Create the bytes vector from string
    /// @param a_ The string object
    explicit bytes_buf(std::string_view s_):
        std::vector<byte>(s_.begin(),s_.end()) {}

    /// @brief Set all buffer bbytes to a value
    /// @param b_ The byte value
    void fill(byte b_) noexcept {
        for (size_t i=0; i<this->size(); i++) {
            data()[i] = b_;
        }
    }

    /// @brief Are all bytes in buffer zero
    /// @return true: if empty() or all bytes are zero | false: if there is one byte != 0
    bool is_zero() const noexcept {
        if (this->empty()) return true;
        return std::ranges::all_of(*this, [](byte b){return b == 0x00;});
    }

    /// @brief Turn the array of bytes to a stl string
    /// @return the stl string
    std::string to_str() const {
        return std::string(this->begin(), this->end());
    }

    /// @brief Turn the array of bytes to a base64 format
    /// @return the base64 string
    std::string to_b64() const {
        return global::bytes_to_b64(this->data(), this->size());
    };

    /// @brief Turn the array of bytes to a hex digest format
    /// @return the hex string
    std::string to_hex() const {
        return global::bytes_to_hex(this->data(), this->size());
    }

    /// @brief Convert the vector to an array of N element
    /// @tparam N Size of array
    template<std::size_t N>
    explicit operator bytes_arr<N>() const {
        bytes_arr<N> arr{};
        const size_t M = std::min(N, this->size());
        std::copy_n(this->begin(), M, arr.begin());
        return arr;
    }
 
    /// @brief Convert the vector to a string
    explicit operator std::string() const {
        return this->to_str();
    }

    /// @brief Operator of comparition (equal) between normal string and bytes buffer  
    friend bool operator== (const bytes_buf& op1, std::string_view op2) {
        // Test sizes
        if (op1.size() != op2.size()) 
            return false;
        // Test values 
        for (size_t i=0; i<op1.size(); i++) {
            if (static_cast<byte>(op1[i]) != static_cast<byte>(op2[i])) {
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
// Helper functions
// ==================================================================

/// @brief Format strings safely so control chars (\0, \n, \r, \t) and non-ASCII bytes stay readable
/// @param input A normal string
/// @return The formatted string
inline std::string format_str(std::string_view input) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::ostringstream oss;
    oss << '"';
    for (byte c : input) {
        if (c == '\n') {
            oss << "\\n";
        } else if (c == '\r') {
            oss << "\\r";
        } else if (c == '\t') {
            oss << "\\t";
        } else if (c == '\0') {
            oss << "\\0";
        } else if (c == '\\') {
            oss << "\\\\";
        }else if (c == '"') {
            oss << "\\\"";
        } else if (c >= 0x20 && c <= 0x7E) {
            oss << static_cast<char>(c);
        } else {
            oss << "\\x" << hex[c >> 4] << hex[c & 0x0f];
        }
    }
    oss << '"';
    return oss.str();
}