// ==================================================================
// Include nessary headers
// ==================================================================

// == Libs ==
#include <gtest/gtest.h>

// == Locals ==
#include "crypto/HexDigest.hpp"

// ==================================================================
// Static values
// ==================================================================

namespace {

// Hex string -> bytes_buf (Hex decoding tests)
std::unordered_map<std::string, bytes_buf> HexDecode_Expected = {
    // 1. Empty string
    {"", {}},

    // 2. Single byte (minimum value)
    {"00", {0x00}},

    // 3. Single byte (maximum value)
    {"ff", {0xFF}},

    // 4. Lowercase hex (ASCII: "abc")
    {"616263", {'a', 'b', 'c'}},

    // 5. Uppercase hex (ASCII: "ABC")
    {"414243", {'A', 'B', 'C'}},

    // 6. Mixed upper and lower case
    {"dEaDbEeF", {0xDE, 0xAD, 0xBE, 0xEF}},

    // 7. Leading, middle, and trailing zero bytes
    {"000100ff00", {0x00, 0x01, 0x00, 0xFF, 0x00}},

    // 8. Sequential values from 0x00 to 0x0F
    {"000102030405060708090a0b0c0d0e0f", {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    }},

    // 9. Alternating bit patterns
    {"aa55cc33", {0xAA, 0x55, 0xCC, 0x33}},

    // 10. Longer ASCII text ("Hello")
    {"48656c6c6f", {'H', 'e', 'l', 'l', 'o'}},

    // 11. 16-byte length (e.g., MD5 digest or GCM tag size)
    {"0123456789abcdef0123456789abcdef", {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    }},

    // 12. Low and high nibble boundaries
    {"0f10f0", {0x0F, 0x10, 0xF0}},
};

// bytes_buf -> Hex string (Hex encoding tests)
std::map<bytes_buf, std::string> HexEncode_Expected = {
    // 1. Empty buffer
    {{}, ""},

    // 2. Single byte (minimum value)
    {{0x00}, "00"},

    // 3. Single byte (maximum value)
    {{0xFF}, "ff"},

    // 4. Lowercase ASCII text: "abc"
    {{'a', 'b', 'c'}, "616263"},

    // 5. Uppercase ASCII text: "ABC"
    {{'A', 'B', 'C'}, "414243"},

    // 6. Common hex values
    {{0xDE, 0xAD, 0xBE, 0xEF}, "deadbeef"},

    // 7. Leading, middle, and trailing zero bytes
    {{0x00, 0x01, 0x00, 0xFF, 0x00}, "000100ff00"},

    // 8. Sequential values from 0x00 to 0x0F
    {{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    }, "000102030405060708090a0b0c0d0e0f"},

    // 9. Alternating bit patterns
    {{0xAA, 0x55, 0xCC, 0x33}, "aa55cc33"},

    // 10. Longer ASCII text: "Hello"
    {{'H', 'e', 'l', 'l', 'o'}, "48656c6c6f"},

    // 11. 16-byte length (e.g., MD5 digest or GCM tag size)
    {{
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    }, "0123456789abcdef0123456789abcdef"},

    // 12. Low and high nibble boundaries
    {{0x0F, 0x10, 0xF0}, "0f10f0"},
};

// Invalid hex strings (should be rejected by Hex decoder)
std::vector<std::string> HexDecode_Invalid = {
    // 1. Odd lengths
    "a",
    "0",
    "123",
    "abcde",

    // 2. Non-hex alphabetic characters (outside a-f / A-F)
    "gg",
    "azerty",
    "zz00",
    "123g",
    "0x",       // 'x' is invalid as a raw hex digit
    "0x1a",     // Prefixes are invalid in raw hex strings
    "0X1A",

    // 3. Whitespace
    " ",
    "  ",
    "12 34",
    " 1234",
    "1234 ",
    "12\n34",
    "12\t34",
    "12\r34",

    // 4. Symbols, punctuation, and separators
    "12:34",
    "12-34",
    "12_34",
    "12,34",
    "12.34",
    "\\x1a",
    "!!",
    "+1",
    "-1",
    "00/ff",

    // 5. Non-ASCII / Unicode characters
    "éé",
    "12é3",
    "٠١",       // Arabic-Indic digits
    "🔥",

    // 6. Embedded null character
    std::string("12\034", 4),
    std::string("\0\0", 2),
};
}

// ==================================================================
// Expected vales tests
// ==================================================================

// Hex string -> bytes_buf (Hex decoding tests)
TEST(Crypto, HexDecode_Expected_values) {
    
    for (const auto& [str,b_buf]: HexDecode_Expected) {
        // Turn Hex string to bytes buffer
        auto h2b_result = crypto::hex2bytes(str);

        // Outoouts verification
        ASSERT_TRUE(h2b_result) << " Test: Crypto.HexDecode_Expected_values";
        EXPECT_EQ(h2b_result.value,b_buf) << " Test: Crypto.HexDecode_Expected_values";
    }

}

// bytes_buf -> Hex string (Hex encoding tests)
TEST(Crypto, HexEncode_Expected_values) {

    for (const auto& [b_buf,str]: HexEncode_Expected) {
        // Turn Hex string to bytes buffer
        auto b2h_result = crypto::hex_digest(b_buf);

        // Outoouts verification
        EXPECT_TRUE(b2h_result) << " Test: Crypto.HexEncode_Expected_values";
        EXPECT_EQ(b2h_result.value,str) << " Test: Crypto.HexEncode_Expected_values";
    }

}

// ==================================================================
// Expected throw tests
// ==================================================================

// ivalide hex format (uncorrect hex numbers like h,u,o ..)
TEST(Crypto, HexDecode_expect_invalide_format) {

    for (const auto& value: HexDecode_Invalid) {
        auto h2b_result = crypto::hex2bytes(value);
        EXPECT_FALSE(h2b_result) << " Test: Crypto.HexDecode_expect_invalide_format";
        EXPECT_EQ(h2b_result.error_type, crypto::HexDigest_eType::INVALIDE_HEX_DIGEST_FORMAT) << " Test: Crypto.HexDecode_expect_invalide_format";
    }

}