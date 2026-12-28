// ==================================================================
// Include necessary headers
// ==================================================================

// == Libs ==
#include <gtest/gtest.h>

// == Locals ==
#include "crypto/SHA-256.hpp"
#include "crypto/Base64.hpp"
#include "crypto/HexDigest.hpp"

// ==================================================================
// Static values & helpers
// ==================================================================

namespace {

// The result of empty text
const bytes_buf empty_result = {
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
            0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
            0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
            0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
        };

// Expected results 
const std::map<std::string, bytes_buf> expacted_hashes = {

    // "abc" (3 byte) - NIST FIPS 180-4
    // Hex: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    {
        "abc",
        {
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
        }
    },

    // "hello world" (11 byte)
    // Hex: b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
    {
        "hello world",
        {
            0xb9, 0x4d, 0x27, 0xb9, 0x93, 0x4d, 0x3e, 0x08,
            0xa5, 0x2e, 0x52, 0xd7, 0xda, 0x7d, 0xab, 0xfa,
            0xc4, 0x84, 0xef, 0xe3, 0x7a, 0x53, 0x80, 0xee,
            0x90, 0x88, 0xf7, 0xac, 0xe2, 0xef, 0xcd, 0xe9
        }
    },

    // "message digest" (14 byte)
    // Hex: f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650
    {
        "message digest",
        {
            0xf7, 0x84, 0x6f, 0x55, 0xcf, 0x23, 0xe1, 0x4e,
            0xeb, 0xea, 0xb5, 0xb4, 0xe1, 0x55, 0x0c, 0xad,
            0x5b, 0x50, 0x9e, 0x33, 0x48, 0xfb, 0xc4, 0xef,
            0xa3, 0xa1, 0x41, 0x3d, 0x39, 0x3c, 0xb6, 0x50
        }
    },

    // "The quick brown fox jumps over the lazy dog" (43 byte)
    // Hex: d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592
    {
        "The quick brown fox jumps over the lazy dog",
        {
            0xd7, 0xa8, 0xfb, 0xb3, 0x07, 0xd7, 0x80, 0x94,
            0x69, 0xca, 0x9a, 0xbc, 0xb0, 0x08, 0x2e, 0x4f,
            0x8d, 0x56, 0x51, 0xe4, 0x6d, 0x3c, 0xdb, 0x76,
            0x2d, 0x02, 0xd0, 0xbf, 0x37, 0xc9, 0xe5, 0x92
        }
    },

    // "The quick brown fox jumps over the lazy dog." (44 bytes - including the period)
    // Hex: ef537f25c895bfa782526529a9b63d97aa631564d5d789c2b765448c8635fb6c
    {
        "The quick brown fox jumps over the lazy dog.",
        {
            0xef, 0x53, 0x7f, 0x25, 0xc8, 0x95, 0xbf, 0xa7,
            0x82, 0x52, 0x65, 0x29, 0xa9, 0xb6, 0x3d, 0x97,
            0xaa, 0x63, 0x15, 0x64, 0xd5, 0xd7, 0x89, 0xc2,
            0xb7, 0x65, 0x44, 0x8c, 0x86, 0x35, 0xfb, 0x6c
        }
    },

    // A 56-byte (448-bit) message - NIST FIPS 180-4 / RFC 6234
    // Hex: 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
    {
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        {
            0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
            0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
            0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
            0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1
        }
    },

    // A 112-byte (896-bit) message - NIST FIPS 180-4
    // Hex: cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1
    {
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        {
            0xcf, 0x5b, 0x16, 0xa7, 0x78, 0xaf, 0x83, 0x80,
            0x03, 0x6c, 0xe5, 0x9e, 0x7b, 0x04, 0x92, 0x37,
            0x0b, 0x24, 0x9b, 0x11, 0xe8, 0xf0, 0x7a, 0x51,
            0xaf, 0xac, 0x45, 0x03, 0x7a, 0xfe, 0xe9, 0xd1
        }
    },

    // One million 'a' characters (1,000,000 bytes) - message vector from FIPS
    // Hex: cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0
    {
        std::string(1000000, 'a'),
        {
            0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92,
            0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67,
            0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e,
            0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0
        }
    }
};

}

// ==================================================================
// Expected values
// ==================================================================

TEST(Crypto, SHA256_expected_hashes) {
    crypto::SHA_256 hash_obj;

    for (const auto& [val,hash]: expacted_hashes) {
        auto _result = hash_obj.new_context();
        EXPECT_TRUE(_result) << "Input:" << format_str(val) << " Message:" <<  _result.message << " Test:" << "Crypto.SHA256_expected_hashes" << " Step:new_context" <<'\n';

        if (_result) {
            _result = hash_obj.refresh();
            EXPECT_TRUE(_result) << "Input:" << format_str(val) << " Message:" <<  _result.message << " Test:" << "Crypto.SHA256_expected_hashes" << " Step:refresh" <<'\n';

            if (_result){
                _result = hash_obj.update_data(val);
                EXPECT_TRUE(_result) << "Input:" << format_str(val) << " Message:" <<  _result.message << "Test:" << "Crypto.SHA256_expected_hashes" << " Step:update_data" <<'\n';

                _result = hash_obj.finalyze();
                EXPECT_TRUE(_result) << "Input:" << format_str(val) << " Message:" <<  _result.message << "Test:" << "Crypto.SHA256_expected_hashes" << " Step:finalyze" <<'\n';

                auto res = hash_obj.get_bytes();
                EXPECT_TRUE(res) << "Input:" << format_str(val) << " Message:" <<  res.message << "Test:" << "Crypto.SHA256_expected_hashes" << " Step:get_bytes" <<'\n';

                EXPECT_EQ(res.value, hash) << "Input:" << format_str(val) << "Expected:" << hash << " Message:" <<  res.message << " Test:" << "Crypto.SHA256_expected_hashes" << " Step:get_bytes" <<'\n';

                auto b64_c_res = crypto::B64_encode(hash);
                EXPECT_TRUE(b64_c_res) << "Input:" << hash << " Message:" <<  b64_c_res.message << "Test:" << "Crypto.SHA256_expected_hashes" << " Step:real_convert_to_base64" <<'\n';

                auto b64_r = hash_obj.get_base64();
                EXPECT_TRUE(b64_r) << "Input:" << hash << " Message:" <<  b64_r.message << "Test:" << "Crypto.SHA256_expected_hashes" << " Step:get_base64_result" <<'\n';

                EXPECT_EQ(b64_c_res.value, b64_r.value) << "Input:" << format_str(b64_r.value) << "Expected:" << format_str(b64_c_res.value) << " Test:" << "Crypto.SHA256_expected_hashes" << " Step:compare_base64_output" <<'\n';

                auto hex_r = hash_obj.get_hex();
                EXPECT_TRUE(hex_r) << "Input:" << hash << " Message:" <<  hex_r.message << "Test:" << "Crypto.SHA256_expected_hashes" << " Step:get_hex_result" <<'\n';
                
                EXPECT_EQ(hex_r.value, crypto::hex_digest(hash).value) << "Input:" << format_str(hex_r.value) << "Expected:" << format_str(crypto::hex_digest(hash).value) << " Test:" << "Crypto.SHA256_expected_hashes" << " Step:compare_HexDigest_output" <<'\n';
            }
        }
    }
}

TEST(Crypto, SHA256_empty) {
    crypto::SHA_256 hash_obj;

    auto _result = hash_obj.new_context();
    EXPECT_TRUE(_result) << "Message:" <<  _result.message << " Test:" << "Crypto.SHA256_empty" << " Step:new_context" <<'\n';

    _result = hash_obj.refresh();
    EXPECT_TRUE(_result) << "Message:" <<  _result.message << " Test:" << "Crypto.SHA256_empty" << " Step:refresh" <<'\n';

    _result = hash_obj.finalyze();
    EXPECT_TRUE(_result) << "Input:" << "<null>" << " Message:" <<  _result.message << "Test:" << "Crypto.SHA256_empty" << " Step:finalyze" <<'\n';

    auto res = hash_obj.get_bytes();
    EXPECT_TRUE(res) << "Input:" << "<null>" << " Message:" <<  res.message << "Test:" << "Crypto.SHA256_empty" << " Step:get_bytes" <<'\n';

    EXPECT_EQ(res.value, empty_result) << "Input:" << "<null>" << "Expected:" << empty_result << " Message:" <<  res.message << " Test:" << "Crypto.SHA256_empty" << " Step:get_bytes" <<'\n';
}

// ===================================================
// Ecpected errors and behaviors
// ===================================================

TEST(Crypto, SHA256_empty_update) {
    crypto::SHA_256 hash_obj;

    auto _result = hash_obj.update_data(bytes_buf{});
    EXPECT_FALSE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_empty_update" << " Step:update_data" << '\n';
    EXPECT_EQ(_result.error_type, crypto::EVP_eType::NO_DATA_TO_WORK) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_empty_update" << " Step:update_data" << '\n';
}

TEST(Crypto, SHA256_get_before_finalyze) {
    crypto::SHA_256 hash_obj;

    auto res_bytes = hash_obj.get_bytes();
    EXPECT_FALSE(res_bytes) << " Message:" << res_bytes.message << " Test:" << "Crypto.SHA256_get_before_finalyze" << " Step:get_bytes" << '\n';
    EXPECT_EQ(res_bytes.error_type, crypto::EVP_eType::UNREADY_DATA) << " Message:" << res_bytes.message << " Test:" << "Crypto.SHA256_get_before_finalyze" << " Step:get_bytes" << '\n';

    auto res_hex = hash_obj.get_hex();
    EXPECT_FALSE(res_hex) << " Message:" << res_hex.message << " Test:" << "Crypto.SHA256_get_before_finalyze" << " Step:get_hex" << '\n';
    EXPECT_EQ(res_hex.error_type, crypto::EVP_eType::UNREADY_DATA) << " Message:" << res_hex.message << " Test:" << "Crypto.SHA256_get_before_finalyze" << " Step:get_hex" << '\n';

    auto res_b64 = hash_obj.get_base64();
    EXPECT_FALSE(res_b64) << " Message:" << res_b64.message << " Test:" << "Crypto.SHA256_get_before_finalyze" << " Step:get_base64" << '\n';
    EXPECT_EQ(res_b64.error_type, crypto::EVP_eType::UNREADY_DATA) << " Message:" << res_b64.message << " Test:" << "Crypto.SHA256_get_before_finalyze" << " Step:get_base64" << '\n';
}

TEST(Crypto, SHA256_after_finalyze) {
    crypto::SHA_256 hash_obj;

    auto _result = hash_obj.finalyze();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_after_finalyze" << " Step:finalyze" << '\n';

    _result = hash_obj.update_data(std::string("abc"));
    EXPECT_FALSE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_after_finalyze" << " Step:update_data" << '\n';
    EXPECT_EQ(_result.error_type, crypto::EVP_eType::FINALIZED_OBJECT) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_after_finalyze" << " Step:update_data" << '\n';

    _result = hash_obj.finalyze();
    EXPECT_FALSE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_after_finalyze" << " Step:finalyze_twice" << '\n';
    EXPECT_EQ(_result.error_type, crypto::EVP_eType::FINALIZED_OBJECT) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_after_finalyze" << " Step:finalyze_twice" << '\n';
}

TEST(Crypto, SHA256_multi_update) {
    crypto::SHA_256 hash_obj;

    auto _result = hash_obj.update_data(std::string("a"));
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_multi_update" << " Step:update_data" << '\n';

    _result = hash_obj.update_data(std::string("b"));
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_multi_update" << " Step:update_data" << '\n';

    _result = hash_obj.update_data(std::string("c"));
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_multi_update" << " Step:update_data" << '\n';

    _result = hash_obj.finalyze();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_multi_update" << " Step:finalyze" << '\n';

    auto res = hash_obj.get_bytes();
    EXPECT_TRUE(res) << " Message:" << res.message << " Test:" << "Crypto.SHA256_multi_update" << " Step:get_bytes" << '\n';
    EXPECT_EQ(res.value, expacted_hashes.at("abc")) << " Message:" << res.message << " Test:" << "Crypto.SHA256_multi_update" << " Step:get_bytes" << '\n';
}

TEST(Crypto, SHA256_reinitialyze) {
    crypto::SHA_256 hash_obj;

    EXPECT_TRUE(hash_obj.update_data(std::string("abc")));
    EXPECT_TRUE(hash_obj.finalyze());

    auto _result = hash_obj.new_context();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_reinitialyze" << " Step:new_context" << '\n';

    _result = hash_obj.refresh();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:" << "Crypto.SHA256_reinitialyze" << " Step:refresh" << '\n';

    auto res = hash_obj.get_bytes();
    EXPECT_FALSE(res) << " Message:" << res.message << " Test:" << "Crypto.SHA256_reinitialyze" << " Step:get_bytes_after_reset" << '\n';
    EXPECT_EQ(res.error_type, crypto::EVP_eType::UNREADY_DATA) << " Message:" << res.message << " Test:" << "Crypto.SHA256_reinitialyze" << " Step:get_bytes_after_reset" << '\n';

    EXPECT_TRUE(hash_obj.update_data(std::string("hello world")));
    EXPECT_TRUE(hash_obj.finalyze());

    res = hash_obj.get_bytes();
    EXPECT_TRUE(res) << " Message:" << res.message << " Test:" << "Crypto.SHA256_reinitialyze" << " Step:get_bytes" << '\n';
    EXPECT_EQ(res.value, expacted_hashes.at("hello world")) << " Message:" << res.message << " Test:" << "Crypto.SHA256_reinitialyze" << " Step:get_bytes" << '\n';
}

TEST(Crypto, SHA256_hex_and_base64) {
    crypto::SHA_256 hash_obj;

    EXPECT_TRUE(hash_obj.update_data(std::string("abc")));
    EXPECT_TRUE(hash_obj.finalyze());

    auto res_hex = hash_obj.get_hex();
    EXPECT_TRUE(res_hex) << " Message:" << res_hex.message << " Test:" << "Crypto.SHA256_hex_and_base64" << " Step:get_hex" << '\n';
    EXPECT_EQ(res_hex.value, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") << " Test:" << "Crypto.SHA256_hex_and_base64" << " Step:get_hex" << '\n';

    auto res_b64 = hash_obj.get_base64();
    EXPECT_TRUE(res_b64) << " Message:" << res_b64.message << " Test:" << "Crypto.SHA256_hex_and_base64" << " Step:get_base64" << '\n';
    EXPECT_EQ(res_b64.value, "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=") << " Test:" << "Crypto.SHA256_hex_and_base64" << " Step:get_base64" << '\n';
}

// Every data/output call right after new_context() (before refresh()) returns NOT_READY_OBJECT
TEST(Crypto, SHA256_not_ready_after_new_context) {
    crypto::SHA_256 hash_obj;

    auto _result = hash_obj.new_context();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:new_context\n";

    _result = hash_obj.update_data(std::string("abc"));
    EXPECT_FALSE(_result) << " Message:" << _result.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:update_data\n";
    EXPECT_EQ(_result.error_type, crypto::EVP_eType::NOT_READY_OBJECT) << " Test:Crypto.SHA256_not_ready_after_new_context Step:update_data\n";

    _result = hash_obj.finalyze();
    EXPECT_FALSE(_result) << " Message:" << _result.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:finalyze\n";
    EXPECT_EQ(_result.error_type, crypto::EVP_eType::NOT_READY_OBJECT) << " Test:Crypto.SHA256_not_ready_after_new_context Step:finalyze\n";

    auto res_bytes = hash_obj.get_bytes();
    EXPECT_FALSE(res_bytes) << " Message:" << res_bytes.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:get_bytes\n";
    EXPECT_EQ(res_bytes.error_type, crypto::EVP_eType::NOT_READY_OBJECT) << " Test:Crypto.SHA256_not_ready_after_new_context Step:get_bytes\n";

    auto res_hex = hash_obj.get_hex();
    EXPECT_FALSE(res_hex) << " Message:" << res_hex.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:get_hex\n";
    EXPECT_EQ(res_hex.error_type, crypto::EVP_eType::NOT_READY_OBJECT) << " Test:Crypto.SHA256_not_ready_after_new_context Step:get_hex\n";

    auto res_b64 = hash_obj.get_base64();
    EXPECT_FALSE(res_b64) << " Message:" << res_b64.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:get_base64\n";
    EXPECT_EQ(res_b64.error_type, crypto::EVP_eType::NOT_READY_OBJECT) << " Test:Crypto.SHA256_not_ready_after_new_context Step:get_base64\n";

    // Confirm recovery after refresh()
    _result = hash_obj.refresh();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:refresh\n";
    EXPECT_TRUE(hash_obj.update_data(std::string("abc")));
    EXPECT_TRUE(hash_obj.finalyze());
    res_bytes = hash_obj.get_bytes();
    EXPECT_TRUE(res_bytes) << " Message:" << res_bytes.message << " Test:Crypto.SHA256_not_ready_after_new_context Step:recover_get_bytes\n";
    EXPECT_EQ(res_bytes.value, expacted_hashes.at("abc")) << " Test:Crypto.SHA256_not_ready_after_new_context Step:recover_match\n";
}

// Reuses the existing EVP_MD_CTX via refresh() alone (no new_context())
TEST(Crypto, SHA256_refresh_reuse) {
    crypto::SHA_256 hash_obj;

    EXPECT_TRUE(hash_obj.update_data(std::string("abc")));
    EXPECT_TRUE(hash_obj.finalyze());
    auto res = hash_obj.get_bytes();
    EXPECT_TRUE(res) << " Message:" << res.message << " Test:Crypto.SHA256_refresh_reuse Step:first_get_bytes\n";
    EXPECT_EQ(res.value, expacted_hashes.at("abc")) << " Test:Crypto.SHA256_refresh_reuse Step:first_match\n";

    auto _result = hash_obj.refresh();
    EXPECT_TRUE(_result) << " Message:" << _result.message << " Test:Crypto.SHA256_refresh_reuse Step:refresh\n";

    res = hash_obj.get_bytes();
    EXPECT_FALSE(res) << " Message:" << res.message << " Test:Crypto.SHA256_refresh_reuse Step:get_after_refresh\n";
    EXPECT_EQ(res.error_type, crypto::EVP_eType::UNREADY_DATA) << " Test:Crypto.SHA256_refresh_reuse Step:get_after_refresh\n";

    EXPECT_TRUE(hash_obj.update_data(std::string("hello world")));
    EXPECT_TRUE(hash_obj.finalyze());
    res = hash_obj.get_bytes();
    EXPECT_TRUE(res) << " Message:" << res.message << " Test:Crypto.SHA256_refresh_reuse Step:second_get_bytes\n";
    EXPECT_EQ(res.value, expacted_hashes.at("hello world")) << " Test:Crypto.SHA256_refresh_reuse Step:second_match\n";
}

// Hashes all-zero buffers and binary data containing an embedded 0x00 byte
TEST(Crypto, SHA256_binary_and_zero_input) {
    crypto::SHA_256 hash_obj;

    // 1. Single 0x00 byte
    bytes_buf one_zero{ 0x00 };
    EXPECT_TRUE(hash_obj.update_data(one_zero)) << " Test:Crypto.SHA256_binary_and_zero_input Step:one_zero_update\n";
    EXPECT_TRUE(hash_obj.finalyze()) << " Test:Crypto.SHA256_binary_and_zero_input Step:one_zero_finalyze\n";
    auto hex_res = hash_obj.get_hex();
    EXPECT_TRUE(hex_res) << " Message:" << hex_res.message << " Test:Crypto.SHA256_binary_and_zero_input Step:one_zero_hex\n";
    EXPECT_EQ(hex_res.value, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d") << " Test:Crypto.SHA256_binary_and_zero_input Step:one_zero_match\n";

    // 2. 32 all-zero bytes
    bytes_buf zeros_32{
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    EXPECT_TRUE(hash_obj.refresh());
    EXPECT_TRUE(hash_obj.update_data(zeros_32)) << " Test:Crypto.SHA256_binary_and_zero_input Step:zeros_32_update\n";
    EXPECT_TRUE(hash_obj.finalyze()) << " Test:Crypto.SHA256_binary_and_zero_input Step:zeros_32_finalyze\n";
    hex_res = hash_obj.get_hex();
    EXPECT_TRUE(hex_res) << " Message:" << hex_res.message << " Test:Crypto.SHA256_binary_and_zero_input Step:zeros_32_hex\n";
    EXPECT_EQ(hex_res.value, "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925") << " Test:Crypto.SHA256_binary_and_zero_input Step:zeros_32_match\n";

    // 3. Embedded 0x00 byte ("a\0b"): single-shot must match chunked
    bytes_buf with_null{ 0x61, 0x00, 0x62 };
    EXPECT_TRUE(hash_obj.refresh());
    EXPECT_TRUE(hash_obj.update_data(with_null));
    EXPECT_TRUE(hash_obj.finalyze());
    auto single_res = hash_obj.get_bytes();
    EXPECT_TRUE(single_res) << " Message:" << single_res.message << " Test:Crypto.SHA256_binary_and_zero_input Step:embedded_single\n";

    EXPECT_TRUE(hash_obj.refresh());
    EXPECT_TRUE(hash_obj.update_data(std::string("a")));
    EXPECT_TRUE(hash_obj.update_data(one_zero));
    EXPECT_TRUE(hash_obj.update_data(std::string("b")));
    EXPECT_TRUE(hash_obj.finalyze());
    auto chunked_res = hash_obj.get_bytes();
    EXPECT_TRUE(chunked_res) << " Message:" << chunked_res.message << " Test:Crypto.SHA256_binary_and_zero_input Step:embedded_chunked\n";
    EXPECT_EQ(single_res.value, chunked_res.value) << " Test:Crypto.SHA256_binary_and_zero_input Step:embedded_match\n";
}