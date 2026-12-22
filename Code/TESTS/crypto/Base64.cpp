// ==================================================================
// Include necessary headers
// ==================================================================

// == Libs ==
#include <gtest/gtest.h>
#include <iomanip>
#include <sstream>

// == Locals ==
#include "crypto/Base64.hpp"

// ==================================================================
// Static values & helpers
// ==================================================================

namespace {

const std::unordered_map<std::string, std::string> base64_test_vectors = {
    // RFC 4648 standard vectors
    {"f", "Zg=="},
    {"fo", "Zm8="},
    {"foo", "Zm9v"},
    {"foob", "Zm9vYg=="},
    {"fooba", "Zm9vYmE="},
    {"foobar", "Zm9vYmFy"},

    // Plain text with spaces and punctuation
    {"Hello, World!", "SGVsbG8sIFdvcmxkIQ=="},

    // Embedded newline in raw input (valid data, must be encoded normally)
    {"a\nb", "YQpi"},

    // Long input: 54 bytes -> 72 Base64 chars (crosses the 64-char line-wrap limit, no padding)
    {
        "foobarfoobarfoobar" "foobarfoobarfoobar" "foobarfoobarfoobar",
        "Zm9vYmFyZm9vYmFyZm9vYmFy" "Zm9vYmFyZm9vYmFyZm9vYmFy" "Zm9vYmFyZm9vYmFyZm9vYmFy"
    },

    // Long input: 49 bytes -> 68 Base64 chars (crosses the 64-char line-wrap limit, with '==' padding)
    {
        "foobarfoobarfoobar" "foobarfoobarfoobar" "foobarfoobar" "f",
        "Zm9vYmFyZm9vYmFyZm9vYmFy" "Zm9vYmFyZm9vYmFyZm9vYmFy" "Zm9vYmFyZm9vYmFy" "Zg=="
    }
};

const std::map<bytes_buf, std::string> binary_base64_tests = {
    // Null bytes (all 0 bits)
    {{0x00}, "AA=="},
    {{0x00, 0x00}, "AAA="},
    {{0x00, 0x00, 0x00}, "AAAA"},

    // Max bytes (all 1 bits — tests '/' character)
    {{0xFF}, "/w=="},
    {{0xFF, 0xFF}, "//8="},
    {{0xFF, 0xFF, 0xFF}, "////"},

    // Mixed binary (tests '+' character and all padding lengths)
    {{0x14, 0xFB, 0x9C, 0x03}, "FPucAw=="},
    {{0x14, 0xFB, 0x9C, 0x03, 0xD9}, "FPucA9k="},
    {{0x14, 0xFB, 0x9C, 0x03, 0xD9, 0x7E}, "FPucA9l+"},

    // Embedded nulls
    {{0x41, 0x00, 0x42}, "QQBC"},

    // Alphabet boundary characters (A, Z, a, z) and (0, 9, +, /)
    {{0x01, 0x96, 0xB3}, "AZaz"},
    {{0xD3, 0xDF, 0xBF}, "09+/"},

    // Signed/byte boundaries (0x7F and 0x80) with null byte
    {{0x7F, 0x80, 0x00}, "f4AA"},

    // '+' and '/' characters combined with padding
    {{0x01}, "AQ=="},
    {{0xFB}, "+w=="},
    {{0x00, 0xFF}, "AP8="},
    {{0xFB, 0xFF}, "+/8="},

    // Full Base64 alphabet: all 64 valid characters (48 bytes)
    {{
        0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8B, 0x30, 0xD3, 0x8F,
        0x41, 0x14, 0x93, 0x51, 0x55, 0x97, 0x61, 0x96, 0x9B, 0x71, 0xD7, 0x9F,
        0x82, 0x18, 0xA3, 0x92, 0x59, 0xA7, 0xA2, 0x9A, 0xAB, 0xB2, 0xDB, 0xAF,
        0xC3, 0x1C, 0xB3, 0xD3, 0x5D, 0xB7, 0xE3, 0x9E, 0xBB, 0xF3, 0xDF, 0xBF
    }, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"}
};

const std::vector<std::string> invalid_base64_tests = {
    // Invalid lengths (not a multiple of 4 / impossible 1-char remainder)
    "A",
    "Zg",
    "Zg=",
    "Zm9vY",

    // Invalid characters
    "Zm9!",       // Illegal symbol
    "Zm 9v",      // Whitespace
    "Zm9v\n",     // Newline (invalid in strict RFC 4648)
    "Zm-9",       // Base64URL char '-' in standard Base64
    "Zm_9",       // Base64URL char '_' in standard Base64

    // Invalid padding
    "=",
    "==",
    "===",
    "====",
    "A===",       // 3 padding chars with valid length (4)
    "Zg===",      // Too many padding chars
    "Z=g=",       // Padding in the middle
    "Zg==Zg==",   // Data after padding

    // Non-canonical trailing bits (strict decoders should reject)
    "Zh==",       // Last 4 bits of 'h' (100001) are non-zero
    "Zm9=",       // Last 2 bits of '9' (111101) are non-zero

    // Leading/trailing whitespace, CRLF, tabs, and spaces-only
    " Zm9v",
    "Zm9v ",
    " Zm9",
    "Zm9 ",
    "Zm9v\r\n",
    "Zm\t9v",
    "    ",

    // Characters immediately adjacent to alphabet ASCII boundaries
    "Zm9@",       // Before 'A'
    "Zm9[",       // After 'Z'
    "Zm9`",       // Before 'a'
    "Zm9{",       // After 'z'
    "Zm9:",       // After '9'
    "Zm9*",       // Before '+'
    "Zm9,",       // After '+'
    "Zm9.",       // Before '/'

    // Embedded null byte and non-ASCII byte
    std::string("Zm\0v", 4),
    std::string("Zm9\x80", 4)
};

// Format strings safely so control chars (\0, \n, \r, \t) and non-ASCII bytes stay readable
std::string format_str(const std::string& input) {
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
        } else if (c >= 0x20 && c <= 0x7E) {
            oss << static_cast<char>(c);
        } else {
            oss << "\\x"
                << std::uppercase << std::hex
                << std::setw(2) << std::setfill('0')
                << static_cast<unsigned>(c)
                << std::dec;
        }
    }
    oss << '"';
    return oss.str();
}

} // namespace

TEST(Crypto, Base64_Encode_expected_values) {

    // Test RFC 4648 string values
    for (const auto& [val, b64_val] : base64_test_vectors) {
        // Encode value
        auto b64_enc_r = crypto::B64_encode(val);

        EXPECT_TRUE(b64_enc_r)
            << "Input: " << format_str(val)
            << " Message: " << b64_enc_r.message
            << " Test: Base64_Encode_expected_values (string)";
        if (b64_enc_r) {
            EXPECT_EQ(b64_enc_r.value, b64_val)
                << "Input: " << format_str(val)
                << " Message: " << b64_enc_r.message
                << " Test: Base64_Encode_expected_values (string)";
        }
    }

    // Test raw bytes buffers encode
    for (const auto& [val, b64_val] : binary_base64_tests) {
        // Encode value
        auto b64_enc_r = crypto::B64_encode(val);

        EXPECT_TRUE(b64_enc_r)
            << "Input: " << val
            << " Message: " << b64_enc_r.message
            << " Test: Base64_Encode_expected_values (bytes)";
        if (b64_enc_r) {
            EXPECT_EQ(b64_enc_r.value, b64_val)
                << "Input: " << val
                << " Message: " << b64_enc_r.message
                << " Test: Base64_Encode_expected_values (bytes)";
        }
    }
}

TEST(Crypto, Base64_Decode_expected_values) {

    // Test expected strings
    for (const auto& [val, b64_val] : base64_test_vectors) {
        // Decode value
        auto b64_dec_r = crypto::B64_decode(b64_val);

        EXPECT_TRUE(b64_dec_r)
            << "Input: " << format_str(b64_val)
            << " Message: " << b64_dec_r.message
            << " Test: Base64_Decode_expected_values (string)";
        if (b64_dec_r) {
            EXPECT_EQ(b64_dec_r.value, val)
                << "Input: " << format_str(b64_val)
                << " Message: " << b64_dec_r.message
                << " Test: Base64_Decode_expected_values (string)";
        }
    }

    // Test raw bytes buffers decode
    for (const auto& [val, b64_val] : binary_base64_tests) {
        // Decode value
        auto b64_dec_r = crypto::B64_decode(b64_val);

        EXPECT_TRUE(b64_dec_r)
            << "Input: " << format_str(b64_val)
            << " Message: " << b64_dec_r.message
            << " Test: Base64_Decode_expected_values (bytes)";
        if (b64_dec_r) {
            EXPECT_EQ(b64_dec_r.value, val)
                << "Input: " << format_str(b64_val)
                << " Message: " << b64_dec_r.message
                << " Test: Base64_Decode_expected_values (bytes)";
        }
    }
}

// ==================================================================
// Expect errors
// ==================================================================

TEST(Crypto, Base64_Encode_errors) {
    // Test empty input
    bytes_buf empty_value = {};
    auto empty_ = crypto::B64_encode(empty_value);

    EXPECT_FALSE(empty_)
        << "Input: " << empty_value
        << " Message: " << empty_.message
        << " Test: Base64_Encode_errors (empty)";
    EXPECT_EQ(empty_.error_type, crypto::B64_eType::NO_DATA_TO_WORK)
        << "Input: " << empty_value
        << " Message: " << empty_.message
        << " Test: Base64_Encode_errors (empty)";
}

TEST(Crypto, Base64_Decode_errors) {
    // Test empty input
    bytes_buf empty_value = {};
    auto empty_ = crypto::B64_decode(empty_value);

    EXPECT_FALSE(empty_)
        << "Input: " << empty_value
        << " Message: " << empty_.message
        << " Test: Base64_Decode_errors (empty)";
    EXPECT_EQ(empty_.error_type, crypto::B64_eType::NO_DATA_TO_WORK)
        << "Input: " << empty_value
        << " Message: " << empty_.message
        << " Test: Base64_Decode_errors (empty)";

    // Test invalid values
    for (const auto& val : invalid_base64_tests) {
        auto res_ = crypto::B64_decode(val);

        EXPECT_FALSE(res_)
            << "Input: " << format_str(val)
            << " Message: " << res_.message
            << " Test: Base64_Decode_errors (invalid format)";
        EXPECT_EQ(res_.error_type, crypto::B64_eType::INVALID_B64_FORMAT)
            << "Input: " << format_str(val)
            << " Message: " << res_.message
            << " Test: Base64_Decode_errors (invalid format)";
    }
}