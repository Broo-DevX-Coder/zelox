// ==================================================================
// Include necessary headers
// ==================================================================

// == Libs ==
#include <gtest/gtest.h>
#include <type_traits>

// == Locals ==
#include "global.hpp"

// ==================================================================
// Static values & helpers
// ==================================================================

namespace {

enum class TestErr {
    None,
    Failed
};

// Expected outputs for format_str()
const std::map<std::string, std::string> expected_formats = {
    // Empty string
    { "", "\"\"" },

    // Actual newline (0x0A) vs literal backslash + 'n' (0x5C, 0x6E)
    { "\n", "\"\\n\"" },
    { "\\n", "\"\\\\n\"" },

    // Carriage return and tab
    { "\r\t", "\"\\r\\t\"" },

    // Escaped quote and backslash edge cases
    { "a\"b", "\"a\\\"b\"" },
    { "\\", "\"\\\\\"" },
    { "a\\", "\"a\\\\\"" },
    { "\"\\\"", "\"\\\"\\\\\\\"\"" },

    // Embedded null byte
    { std::string("a\0b", 3), "\"a\\0b\"" },

    // Printable boundaries (0x20, 0x7E) and non-printable/non-ASCII bytes
    { std::string("\x01\x1F\x20\x7E\x7F\x80\xFF", 7), "\"\\x01\\x1F ~\\x7F\\x80\\xFF\"" },

    // Longer than typical SSO threshold (15 bytes on 64-bit libstdc++)
    { std::string(32, 'A'), std::string("\"") + std::string(32, 'A') + "\"" }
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

// bytes_buf -> Hex string (Hex encoding tests)
std::map<bytes_buf, std::string> bynary_hexdigest_tests = {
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

// Lightweight conversion test constants
const std::string k_empty_str = "";

const bytes_arr<0> k_empty_arr{};
const bytes_arr<3> k_abc_arr{ 'a', 'b', 'c' };
const bytes_buf k_empty_buf{};
const bytes_buf k_abc_buf{ 'a', 'b', 'c' };

const std::string k_abc_str = "abc";
const std::string k_abc_b64 = "YWJj";
const std::string k_abc_hex = "616263";

template <typename T>
std::string to_stream_str(const T& val) {
    std::ostringstream oss;
    oss << val;
    return oss.str();
}

}

// ==================================================================
// bytes_arr tests
// ==================================================================

TEST(Global, BytesArr_zero_and_empty) {
    constexpr bytes_arr<4> z{};
    EXPECT_TRUE(z.is_zero()) << " Input:" << z << " Test:Global.BytesArr_zero_and_empty Step:z_is_zero\n";
    EXPECT_FALSE(z.empty()) << " Input:" << z << " Test:Global.BytesArr_zero_and_empty Step:z_not_empty\n";
    EXPECT_EQ(z.size(), std::size_t{ 4 }) << " Input:" << z << " Test:Global.BytesArr_zero_and_empty Step:z_size\n";

    bytes_arr<0> e{};
    EXPECT_TRUE(e.empty()) << " Input:" << e << " Test:Global.BytesArr_zero_and_empty Step:e_empty\n";
    EXPECT_TRUE(e.is_zero()) << " Input:" << e << " Test:Global.BytesArr_zero_and_empty Step:e_is_zero\n";
    EXPECT_EQ(e.size(), std::size_t{ 0 }) << " Input:" << e << " Test:Global.BytesArr_zero_and_empty Step:e_size\n";
    EXPECT_EQ(to_stream_str(e), "{}") << " Input:" << e << " Test:Global.BytesArr_zero_and_empty Step:e_stream\n";

    bytes_arr<0> e_from_str("abc");
    EXPECT_TRUE(e_from_str.empty()) << " Input:\"abc\" Test:Global.BytesArr_zero_and_empty Step:e_from_str\n";
}

TEST(Global, BytesArr_init_and_truncation) {
    bytes_arr<4> a_init{ 0x41, 0x42 };
    bytes_arr<4> a_expected{ 0x41, 0x42, 0x00, 0x00 };
    EXPECT_EQ(a_init, a_expected) << " Input:{0x41, 0x42} Test:Global.BytesArr_init_and_truncation Step:partial_init\n";
    EXPECT_FALSE(a_init.is_zero()) << " Input:" << a_init << " Test:Global.BytesArr_init_and_truncation Step:not_zero\n";

    bytes_arr<4> a_hi("hi");
    EXPECT_EQ(a_hi.size(), std::size_t{ 4 }) << " Input:\"hi\" Test:Global.BytesArr_init_and_truncation Step:hi_size\n";
    EXPECT_FALSE(a_hi == "hi") << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:hi_not_eq_short\n";
    EXPECT_TRUE(a_hi != "hi") << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:hi_ne_short\n";
    EXPECT_TRUE(a_hi == std::string_view("hi\0\0", 4)) << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:hi_eq_padded\n";
    EXPECT_TRUE(std::string_view("hi\0\0", 4) == a_hi) << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:hi_eq_padded_rev\n";
    EXPECT_EQ(a_hi.to_str(), std::string("hi\0\0", 4)) << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:to_str\n";
    EXPECT_EQ(a_hi.to_str().size(), std::size_t{ 4 }) << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:to_str_size\n";
    EXPECT_EQ(static_cast<std::string>(a_hi), std::string("hi\0\0", 4)) << " Input:" << a_hi << " Test:Global.BytesArr_init_and_truncation Step:explicit_cast_str\n";

    bytes_arr<4> a_trunc("abcdef");
    EXPECT_TRUE(a_trunc == "abcd") << " Input:\"abcdef\" Test:Global.BytesArr_init_and_truncation Step:trunc_eq\n";
    EXPECT_EQ(a_trunc.to_str(), "abcd") << " Input:\"abcdef\" Test:Global.BytesArr_init_and_truncation Step:trunc_str\n";
}

TEST(Global, BytesArr_signed_char_equality) {
    bytes_arr<4> high{ 0xFF, 0x00, 0x01, 0x02 };
    std::string_view high_sv("\xFF\x00\x01\x02", 4);
    std::string_view diff_sv("\x7F\x00\x01\x02", 4);

    EXPECT_TRUE(high == high_sv) << " Input:" << high << " Test:Global.BytesArr_signed_char_equality Step:eq_fwd\n";
    EXPECT_TRUE(high_sv == high) << " Input:" << high << " Test:Global.BytesArr_signed_char_equality Step:eq_rev\n";
    EXPECT_FALSE(high != high_sv) << " Input:" << high << " Test:Global.BytesArr_signed_char_equality Step:ne_fwd\n";
    EXPECT_FALSE(high_sv != high) << " Input:" << high << " Test:Global.BytesArr_signed_char_equality Step:ne_rev\n";
    EXPECT_FALSE(high == diff_sv) << " Input:" << high << " Test:Global.BytesArr_signed_char_equality Step:diff_eq\n";
    EXPECT_TRUE(high != diff_sv) << " Input:" << high << " Test:Global.BytesArr_signed_char_equality Step:diff_ne\n";
}

TEST(Global, BytesArr_overflow_throws) {
    EXPECT_THROW(([&]() {
        bytes_arr<4> over{ 1, 2, 3, 4, 5 };
        (void)over;
    }()), std::overflow_error) << " Input:{1, 2, 3, 4, 5} Test:Global.BytesArr_overflow_throws Step:n4\n";

    EXPECT_THROW(([&]() {
        bytes_arr<0> over{ 0x01 };
        (void)over;
    }()), std::overflow_error) << " Input:{0x01} Test:Global.BytesArr_overflow_throws Step:n0\n";
}

TEST(Global, BytesArr_stream_output) {
    bytes_arr<4> a{ 0x00, 0x0F, 0xA5, 0xFF };
    EXPECT_EQ(to_stream_str(a), "{0x00, 0x0F, 0xA5, 0xFF}") << " Input:" << a << " Test:Global.BytesArr_stream_output Step:hex_format\n";
}

// ==================================================================
// bytes_buf tests
// ==================================================================

TEST(Global, BytesBuf_compare_bytes_arr) {
    bytes_buf b{ 0x01, 0x02, 0x03, 0xFF };
    bytes_arr<4> a4_same{ 0x01, 0x02, 0x03, 0xFF };
    bytes_arr<4> a4_diff{ 0x01, 0x02, 0x03, 0x7F };
    bytes_arr<3> a3{ 0x01, 0x02, 0x03 };

    EXPECT_TRUE(b == a4_same) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:same_fwd\n";
    EXPECT_TRUE(a4_same == b) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:same_rev\n";
    EXPECT_FALSE(b != a4_same) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:same_ne\n";

    EXPECT_FALSE(b == a4_diff) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:diff_fwd\n";
    EXPECT_FALSE(a4_diff == b) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:diff_rev\n";
    EXPECT_TRUE(b != a4_diff) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:diff_ne\n";

    EXPECT_FALSE(b == a3) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:size_fwd\n";
    EXPECT_FALSE(a3 == b) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:size_rev\n";
    EXPECT_TRUE(b != a3) << " Input:" << b << " Test:Global.BytesBuf_compare_bytes_arr Step:size_ne\n";
}

TEST(Global, BytesBuf_compare_and_convert_string) {
    bytes_buf high{ 0xFF, 0x00, 0x01, 0x02 };
    std::string_view high_sv("\xFF\x00\x01\x02", 4);
    EXPECT_TRUE(high == high_sv) << " Input:" << high << " Test:Global.BytesBuf_compare_and_convert_string Step:eq_fwd\n";
    EXPECT_TRUE(high_sv == high) << " Input:" << high << " Test:Global.BytesBuf_compare_and_convert_string Step:eq_rev\n";
    EXPECT_FALSE(high != high_sv) << " Input:" << high << " Test:Global.BytesBuf_compare_and_convert_string Step:ne_fwd\n";

    bytes_buf with_null(std::string_view("a\0b", 3));
    EXPECT_EQ(with_null.size(), std::size_t{ 3 }) << " Input:" << with_null << " Test:Global.BytesBuf_compare_and_convert_string Step:null_size\n";
    EXPECT_EQ(with_null.to_str(), std::string("a\0b", 3)) << " Input:" << with_null << " Test:Global.BytesBuf_compare_and_convert_string Step:to_str\n";
    EXPECT_EQ(static_cast<std::string>(with_null), std::string("a\0b", 3)) << " Input:" << with_null << " Test:Global.BytesBuf_compare_and_convert_string Step:explicit_cast_str\n";
}

TEST(Global, BytesBuf_convert_to_and_from_bytes_arr) {
    bytes_buf empty{};
    auto from_empty = static_cast<bytes_arr<4>>(empty);
    EXPECT_EQ(from_empty, (bytes_arr<4>{ 0x00, 0x00, 0x00, 0x00 })) << " Input:" << empty << " Test:Global.BytesBuf_convert_to_and_from_bytes_arr Step:empty\n";

    bytes_buf shorter{ 0x11, 0x22 };
    auto from_short = static_cast<bytes_arr<4>>(shorter);
    EXPECT_EQ(from_short, (bytes_arr<4>{ 0x11, 0x22, 0x00, 0x00 })) << " Input:" << shorter << " Test:Global.BytesBuf_convert_to_and_from_bytes_arr Step:shorter\n";

    bytes_buf exact{ 0x11, 0x22, 0x33, 0x44 };
    auto from_exact = static_cast<bytes_arr<4>>(exact);
    EXPECT_EQ(from_exact, (bytes_arr<4>{ 0x11, 0x22, 0x33, 0x44 })) << " Input:" << exact << " Test:Global.BytesBuf_convert_to_and_from_bytes_arr Step:exact\n";

    bytes_buf longer{ 0x11, 0x22, 0x33, 0x44, 0x55 };
    auto from_long = static_cast<bytes_arr<4>>(longer);
    EXPECT_EQ(from_long, (bytes_arr<4>{ 0x11, 0x22, 0x33, 0x44 })) << " Input:" << longer << " Test:Global.BytesBuf_convert_to_and_from_bytes_arr Step:longer\n";

    auto to_zero = static_cast<bytes_arr<0>>(longer);
    EXPECT_TRUE(to_zero.empty()) << " Input:" << longer << " Test:Global.BytesBuf_convert_to_and_from_bytes_arr Step:n0\n";

    bytes_arr<4> src_arr{ 0x0A, 0x0B, 0x0C, 0x0D };
    bytes_buf from_arr(src_arr);
    EXPECT_TRUE(from_arr == src_arr) << " Input:" << src_arr << " Test:Global.BytesBuf_convert_to_and_from_bytes_arr Step:from_arr\n";
}

TEST(Global, BytesBuf_fill_is_zero_and_stream) {
    bytes_buf empty{};
    empty.fill(0xAA);
    EXPECT_TRUE(empty.empty()) << " Input:" << empty << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:fill_empty_size\n";
    EXPECT_TRUE(empty.is_zero()) << " Input:" << empty << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:fill_empty_zero\n";
    EXPECT_EQ(to_stream_str(empty), "{}") << " Input:" << empty << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:empty_stream\n";

    bytes_buf b(4);
    EXPECT_TRUE(b.is_zero()) << " Input:" << b << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:initial_zero\n";
    EXPECT_FALSE(b.empty()) << " Input:" << b << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:initial_not_empty\n";

    b.fill(0xAA);
    EXPECT_FALSE(b.is_zero()) << " Input:" << b << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:after_fill_not_zero\n";
    EXPECT_EQ(to_stream_str(b), "{0xAA, 0xAA, 0xAA, 0xAA}") << " Input:" << b << " Test:Global.BytesBuf_fill_is_zero_and_stream Step:filled_stream\n";
}

// ==================================================================
// ReturnResult tests
// ==================================================================

TEST(Global, ReturnResult_aggregate_and_bool) {
    ReturnResult<bool, TestErr> r_ok{ true, TestErr::None, "ok", true };
    EXPECT_TRUE(r_ok) << " Message:" << r_ok.message << " Test:Global.ReturnResult_aggregate_and_bool Step:ok_bool\n";
    EXPECT_EQ(r_ok.error_type, TestErr::None) << " Test:Global.ReturnResult_aggregate_and_bool Step:ok_error\n";
    EXPECT_EQ(r_ok.message, "ok") << " Test:Global.ReturnResult_aggregate_and_bool Step:ok_msg\n";
    EXPECT_TRUE(r_ok.value) << " Test:Global.ReturnResult_aggregate_and_bool Step:ok_value\n";

    bool entered_ok_branch = false;
    if (r_ok) {
        entered_ok_branch = true;
    }
    EXPECT_TRUE(entered_ok_branch) << " Test:Global.ReturnResult_aggregate_and_bool Step:if_r_ok\n";

    ReturnResult<bool, TestErr> r_fail{ false, TestErr::Failed, "boom", false };
    EXPECT_FALSE(r_fail) << " Message:" << r_fail.message << " Test:Global.ReturnResult_aggregate_and_bool Step:fail_bool\n";
    EXPECT_EQ(r_fail.error_type, TestErr::Failed) << " Test:Global.ReturnResult_aggregate_and_bool Step:fail_error\n";
    EXPECT_TRUE(!r_fail) << " Test:Global.ReturnResult_aggregate_and_bool Step:not_r_fail\n";

    ReturnResult<int, TestErr> r_default{};
    EXPECT_FALSE(r_default) << " Test:Global.ReturnResult_aggregate_and_bool Step:default_bool\n";
    EXPECT_EQ(r_default.error_type, TestErr::None) << " Test:Global.ReturnResult_aggregate_and_bool Step:default_error\n";
    EXPECT_EQ(r_default.message, "") << " Test:Global.ReturnResult_aggregate_and_bool Step:default_msg\n";
    EXPECT_EQ(r_default.value, 0) << " Test:Global.ReturnResult_aggregate_and_bool Step:default_value\n";
}

// ==================================================================
// format_str tests
// ==================================================================

TEST(Global, FormatStr_expected_outputs) {
    for (const auto& [input, expected] : expected_formats) {
        const std::string actual = format_str(input);
        EXPECT_EQ(actual, expected)
            << " Input_size:" << input.size()
            << " Expected:" << expected
            << " Actual:" << actual
            << " Test:Global.FormatStr_expected_outputs Step:compare\n";
    }
}

TEST(Global, FormatStr_distinguishes_escapes_and_respects_slice) {
    const std::string actual_lf = format_str("\n");
    const std::string actual_literal_bs_n = format_str("\\n");
    EXPECT_EQ(actual_lf.size(), std::size_t{ 4 }) << " Test:Global.FormatStr_distinguishes_escapes_and_respects_slice Step:lf_size\n";
    EXPECT_EQ(actual_literal_bs_n.size(), std::size_t{ 5 }) << " Test:Global.FormatStr_distinguishes_escapes_and_respects_slice Step:bs_n_size\n";
    EXPECT_NE(actual_lf, actual_literal_bs_n) << " Test:Global.FormatStr_distinguishes_escapes_and_respects_slice Step:distinct\n";

    // Non-null-terminated string_view slice: slice[slice.size()] is 'c', not '\0'
    const std::string backing = "ab\\cd";
    const std::string_view slice(backing.data(), 3);
    EXPECT_EQ(format_str(slice), "\"ab\\\\\"") << " Test:Global.FormatStr_distinguishes_escapes_and_respects_slice Step:non_null_slice\n";
}

// ==================================================================
// Conversion tests (to_b64, to_hex, to_str & global helpers)
// ==================================================================

TEST(Global, BytesArr_conversions) {
    EXPECT_EQ(k_abc_arr.to_b64(), k_abc_b64) << " Input:" << k_abc_arr << " Test:Global.BytesArr_conversions Step:b64\n";
    EXPECT_EQ(k_abc_arr.to_hex(), k_abc_hex) << " Input:" << k_abc_arr << " Test:Global.BytesArr_conversions Step:hex\n";
    EXPECT_EQ(k_abc_arr.to_str(), k_abc_str) << " Input:" << k_abc_arr << " Test:Global.BytesArr_conversions Step:str\n";

    EXPECT_EQ(k_empty_arr.to_b64(), k_empty_str) << " Input:" << k_empty_arr << " Test:Global.BytesArr_conversions Step:empty_b64\n";
    EXPECT_EQ(k_empty_arr.to_hex(), k_empty_str) << " Input:" << k_empty_arr << " Test:Global.BytesArr_conversions Step:empty_hex\n";
    EXPECT_EQ(k_empty_arr.to_str(), k_empty_str) << " Input:" << k_empty_arr << " Test:Global.BytesArr_conversions Step:empty_str\n";
}

TEST(Global, BytesBuf_conversions) {
    EXPECT_EQ(k_abc_buf.to_b64(), k_abc_b64) << " Input:" << k_abc_buf << " Test:Global.BytesBuf_conversions Step:b64\n";
    EXPECT_EQ(k_abc_buf.to_hex(), k_abc_hex) << " Input:" << k_abc_buf << " Test:Global.BytesBuf_conversions Step:hex\n";
    EXPECT_EQ(k_abc_buf.to_str(), k_abc_str) << " Input:" << k_abc_buf << " Test:Global.BytesBuf_conversions Step:str\n";

    EXPECT_EQ(k_empty_buf.to_b64(), k_empty_str) << " Input:" << k_empty_buf << " Test:Global.BytesBuf_conversions Step:empty_b64\n";
    EXPECT_EQ(k_empty_buf.to_hex(), k_empty_str) << " Input:" << k_empty_buf << " Test:Global.BytesBuf_conversions Step:empty_hex\n";
    EXPECT_EQ(k_empty_buf.to_str(), k_empty_str) << " Input:" << k_empty_buf << " Test:Global.BytesBuf_conversions Step:empty_str\n";
}

TEST(Global, BytesToB64_basic) {
    EXPECT_EQ(global::bytes_to_b64(k_empty_buf.data(), k_empty_buf.size()), k_empty_str)
        << " Input:" << k_empty_buf << " Test:Global.BytesToB64_basic Step:empty\n";

    for (const auto& [input, expected] : binary_base64_tests) {
        EXPECT_EQ(global::bytes_to_b64(input.data(), input.size()), expected)
            << " Input:" << input << " Test:Global.BytesToB64_basic Step:map\n";
    }
}

TEST(Global, BytesToHex_basic) {
    for (const auto& [input, expected] : bynary_hexdigest_tests) {
        EXPECT_EQ(global::bytes_to_hex(input.data(), input.size()), expected)
            << " Input:" << input << " Test:Global.BytesToHex_basic Step:map\n";
    }
}

// ==================================================================
// Compile-time contracts (negative & explicit checks)
// ==================================================================

TEST(Global, CompileTime_type_contracts) {
    static_assert(std::is_same_v<byte, unsigned char>);
    static_assert(std::is_final_v<bytes_arr<4>>);
    static_assert(std::is_final_v<bytes_buf>);
    static_assert(std::is_aggregate_v<ReturnResult<bool, TestErr>>);

    // Implicit conversions must be blocked by `explicit`
    static_assert(!std::is_convertible_v<std::initializer_list<byte>, bytes_arr<4>>);
    static_assert(!std::is_convertible_v<std::string_view, bytes_arr<4>>);
    static_assert(!std::is_convertible_v<const char*, bytes_arr<4>>);
    static_assert(!std::is_convertible_v<bytes_arr<4>, std::string>);
    static_assert(!std::is_convertible_v<std::string_view, bytes_buf>);
    static_assert(!std::is_convertible_v<bytes_arr<4>, bytes_buf>);
    static_assert(!std::is_convertible_v<bytes_buf, bytes_arr<4>>);
    static_assert(!std::is_convertible_v<bytes_buf, std::string>);
    static_assert(!std::is_convertible_v<ReturnResult<bool, TestErr>, bool>);

    // Explicit direct conversions must remain allowed
    static_assert(std::is_constructible_v<std::string, bytes_arr<4>>);
    static_assert(std::is_constructible_v<std::string, bytes_buf>);
    static_assert(std::is_constructible_v<bool, ReturnResult<bool, TestErr>>);

    SUCCEED();
}

// ==================================================================
// Manual negative compile checks (uncomment ONE line at a time)
// ==================================================================
// void negative_compile_checks() {
//     bytes_arr<4> a1 = { 1, 2 };                   // must fail: explicit initializer_list ctor
//     bytes_arr<4> a2 = "hi";                       // must fail: explicit string_view ctor
//     std::string s = bytes_arr<4>{ "abcd" };       // must fail: explicit operator std::string()
//     ReturnResult<bool, TestErr> r{};
//     bool ok = r;                                  // must fail: explicit operator bool()
//     struct bad : public bytes_buf {};             // must fail: bytes_buf is final
//     int x = 5;
//     bytes_arr<4> a3{ x };                         // must fail: narrowing int -> byte
// }