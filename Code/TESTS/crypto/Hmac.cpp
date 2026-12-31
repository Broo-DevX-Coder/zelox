// ==================================================================
// Include necessary headers
// ==================================================================

// == Libs ==
#include <gtest/gtest.h>

// == Locals ==
#include "crypto/Hmac.hpp"

// ==================================================================
// Static values & helpers
// ==================================================================

namespace {

struct HmacVector {
    const char* name;
    crypto::HmacAlgorithm algorithm;
    bytes_buf key;
    bytes_buf input;
    bytes_buf expected;
};

struct AlgoSpec {
    const char* name;
    crypto::HmacAlgorithm algorithm;
    std::size_t digest_size;
};

// Reusable RFC 2202 / RFC 4231 keys & messages
const bytes_buf k_rfc_key_1(20, byte{ 0x0b });
const bytes_buf k_rfc_msg_1("Hi There");

const bytes_buf k_rfc_key_2("Jefe");
const bytes_buf k_rfc_msg_2("what do ya want for nothing?");

const bytes_buf k_rfc_key_3(20, byte{ 0xaa });
const bytes_buf k_rfc_msg_3(50, byte{ 0xdd });

const bytes_buf k_rfc_key_6_sha1(80, byte{ 0xaa });
const bytes_buf k_rfc_key_6_sha2(131, byte{ 0xaa });
const bytes_buf k_rfc_msg_6("Test Using Larger Than Block-Size Key - Hash Key First");

const bytes_buf k_rfc_msg_7(
    "This is a test using a larger than block-size key and a larger "
    "than block-size data. The key needs to be hashed before being "
    "used by the HMAC algorithm."
);

// Empty key & input constants (HMAC-SHA256("", ""))
const bytes_buf k_empty_buf{};
const bytes_buf k_empty_sha256_expected = {
    0xb6, 0x13, 0x67, 0x9a, 0x08, 0x14, 0xd9, 0xec,
    0x77, 0x2f, 0x95, 0xd7, 0x78, 0xc3, 0x5f, 0xc5,
    0xff, 0x16, 0x97, 0xc4, 0x93, 0x71, 0x56, 0x53,
    0xc6, 0xc7, 0x12, 0x14, 0x42, 0x92, 0xc5, 0xad
};

// Standard test vectors (RFC 2202 & RFC 4231)
const std::vector<HmacVector> expected_vectors = {
    // RFC 2202 - Test Case 1 (HMAC-SHA1)
    {
        "RFC2202_TC1_SHA1",
        crypto::HmacAlgorithm::SHA1,
        k_rfc_key_1,
        k_rfc_msg_1,
        {
            0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64,
            0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37, 0x8c, 0x8e,
            0xf1, 0x46, 0xbe, 0x00
        }
    },

    // RFC 2202 - Test Case 2 (HMAC-SHA1)
    {
        "RFC2202_TC2_SHA1",
        crypto::HmacAlgorithm::SHA1,
        k_rfc_key_2,
        k_rfc_msg_2,
        {
            0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2,
            0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84, 0xdf, 0x9c,
            0x25, 0x9a, 0x7c, 0x79
        }
    },

    // RFC 2202 - Test Case 6 (HMAC-SHA1, key > block size)
    {
        "RFC2202_TC6_SHA1_LongKey",
        crypto::HmacAlgorithm::SHA1,
        k_rfc_key_6_sha1,
        k_rfc_msg_6,
        {
            0xaa, 0x4a, 0xe5, 0xe1, 0x52, 0x72, 0xd0, 0x0e,
            0x95, 0x70, 0x56, 0x37, 0xce, 0x8a, 0x3b, 0x55,
            0xed, 0x40, 0x21, 0x12
        }
    },

    // RFC 4231 - Test Case 1 (HMAC-SHA224)
    {
        "RFC4231_TC1_SHA224",
        crypto::HmacAlgorithm::SHA224,
        k_rfc_key_1,
        k_rfc_msg_1,
        {
            0x89, 0x6f, 0xb1, 0x12, 0x8a, 0xbb, 0xdf, 0x19,
            0x68, 0x32, 0x10, 0x7c, 0xd4, 0x9d, 0xf3, 0x3f,
            0x47, 0xb4, 0xb1, 0x16, 0x99, 0x12, 0xba, 0x4f,
            0x53, 0x68, 0x4b, 0x22
        }
    },

    // RFC 4231 - Test Case 2 (HMAC-SHA224)
    {
        "RFC4231_TC2_SHA224",
        crypto::HmacAlgorithm::SHA224,
        k_rfc_key_2,
        k_rfc_msg_2,
        {
            0xa3, 0x0e, 0x01, 0x09, 0x8b, 0xc6, 0xdb, 0xbf,
            0x45, 0x69, 0x0f, 0x3a, 0x7e, 0x9e, 0x6d, 0x0f,
            0x8b, 0xbe, 0xa2, 0xa3, 0x9e, 0x61, 0x48, 0x00,
            0x8f, 0xd0, 0x5e, 0x44
        }
    },

    // RFC 4231 - Test Case 1 (HMAC-SHA256)
    {
        "RFC4231_TC1_SHA256",
        crypto::HmacAlgorithm::SHA256,
        k_rfc_key_1,
        k_rfc_msg_1,
        {
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
            0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
            0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
            0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
        }
    },

    // RFC 4231 - Test Case 2 (HMAC-SHA256)
    {
        "RFC4231_TC2_SHA256",
        crypto::HmacAlgorithm::SHA256,
        k_rfc_key_2,
        k_rfc_msg_2,
        {
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
            0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
            0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
        }
    },

    // RFC 4231 - Test Case 3 (HMAC-SHA256, binary key & data)
    {
        "RFC4231_TC3_SHA256",
        crypto::HmacAlgorithm::SHA256,
        k_rfc_key_3,
        k_rfc_msg_3,
        {
            0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46,
            0x85, 0x4d, 0xb8, 0xeb, 0xd0, 0x91, 0x81, 0xa7,
            0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22,
            0xd9, 0x63, 0x55, 0x14, 0xce, 0xd5, 0x65, 0xfe
        }
    },

    // RFC 4231 - Test Case 6 (HMAC-SHA256, key > block size)
    {
        "RFC4231_TC6_SHA256_LongKey",
        crypto::HmacAlgorithm::SHA256,
        k_rfc_key_6_sha2,
        k_rfc_msg_6,
        {
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f,
            0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7, 0x7f,
            0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14,
            0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54
        }
    },

    // RFC 4231 - Test Case 7 (HMAC-SHA256, key & data > block size)
    {
        "RFC4231_TC7_SHA256_LongKeyAndData",
        crypto::HmacAlgorithm::SHA256,
        k_rfc_key_6_sha2,
        k_rfc_msg_7,
        {
            0x9b, 0x09, 0xff, 0xa7, 0x1b, 0x94, 0x2f, 0xcb,
            0x27, 0x63, 0x5f, 0xbc, 0xd5, 0xb0, 0xe9, 0x44,
            0xbf, 0xdc, 0x63, 0x64, 0x4f, 0x07, 0x13, 0x93,
            0x8a, 0x7f, 0x51, 0x53, 0x5c, 0x3a, 0x35, 0xe2
        }
    },

    // RFC 4231 - Test Case 1 (HMAC-SHA384)
    {
        "RFC4231_TC1_SHA384",
        crypto::HmacAlgorithm::SHA384,
        k_rfc_key_1,
        k_rfc_msg_1,
        {
            0xaf, 0xd0, 0x39, 0x44, 0xd8, 0x48, 0x95, 0x62,
            0x6b, 0x08, 0x25, 0xf4, 0xab, 0x46, 0x90, 0x7f,
            0x15, 0xf9, 0xda, 0xdb, 0xe4, 0x10, 0x1e, 0xc6,
            0x82, 0xaa, 0x03, 0x4c, 0x7c, 0xeb, 0xc5, 0x9c,
            0xfa, 0xea, 0x9e, 0xa9, 0x07, 0x6e, 0xde, 0x7f,
            0x4a, 0xf1, 0x52, 0xe8, 0xb2, 0xfa, 0x9c, 0xb6
        }
    },

    // RFC 4231 - Test Case 2 (HMAC-SHA384)
    {
        "RFC4231_TC2_SHA384",
        crypto::HmacAlgorithm::SHA384,
        k_rfc_key_2,
        k_rfc_msg_2,
        {
            0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31,
            0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a, 0x6b, 0x1b,
            0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47,
            0xe4, 0x2e, 0xc3, 0x73, 0x63, 0x22, 0x44, 0x5e,
            0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7,
            0x8b, 0x32, 0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49
        }
    },

    // RFC 4231 - Test Case 1 (HMAC-SHA512)
    {
        "RFC4231_TC1_SHA512",
        crypto::HmacAlgorithm::SHA512,
        k_rfc_key_1,
        k_rfc_msg_1,
        {
            0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d,
            0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
            0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78,
            0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
            0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02,
            0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
            0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70,
            0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54
        }
    },

    // RFC 4231 - Test Case 2 (HMAC-SHA512)
    {
        "RFC4231_TC2_SHA512",
        crypto::HmacAlgorithm::SHA512,
        k_rfc_key_2,
        k_rfc_msg_2,
        {
            0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2,
            0xe3, 0x95, 0xfb, 0xe7, 0x3b, 0x56, 0xe0, 0xa3,
            0x87, 0xbd, 0x64, 0x22, 0x2e, 0x83, 0x1f, 0xd6,
            0x10, 0x27, 0x0c, 0xd7, 0xea, 0x25, 0x05, 0x54,
            0x97, 0x58, 0xbf, 0x75, 0xc0, 0x5a, 0x99, 0x4a,
            0x6d, 0x03, 0x4f, 0x65, 0xf8, 0xf0, 0xe6, 0xfd,
            0xca, 0xea, 0xb1, 0xa3, 0x4d, 0x4a, 0x6b, 0x4b,
            0x63, 0x6e, 0x07, 0x0a, 0x38, 0xbc, 0xe7, 0x37
        }
    }
};

// All 11 supported algorithms with their expected digest lengths (bytes)
const std::vector<AlgoSpec> all_algorithms = {
    { "SHA1",       crypto::HmacAlgorithm::SHA1,       20 },
    { "SHA224",     crypto::HmacAlgorithm::SHA224,     28 },
    { "SHA256",     crypto::HmacAlgorithm::SHA256,     32 },
    { "SHA384",     crypto::HmacAlgorithm::SHA384,     48 },
    { "SHA512",     crypto::HmacAlgorithm::SHA512,     64 },
    { "SHA512_224", crypto::HmacAlgorithm::SHA512_224, 28 },
    { "SHA512_256", crypto::HmacAlgorithm::SHA512_256, 32 },
    { "SHA3_224",   crypto::HmacAlgorithm::SHA3_224,   28 },
    { "SHA3_256",   crypto::HmacAlgorithm::SHA3_256,   32 },
    { "SHA3_384",   crypto::HmacAlgorithm::SHA3_384,   48 },
    { "SHA3_512",   crypto::HmacAlgorithm::SHA3_512,   64 }
};

// Constants for binary / embedded-null tests
const bytes_buf k_bin_key{ 0x00, 0x01, 0x00, 0xFF };
const bytes_buf k_bin_msg_with_null{ 0x61, 0x00, 0x62 }; // "a\0b"
const bytes_buf k_bin_msg_prefix{ 0x61 };                // "a"

// Constants for error & mismatch tests
constexpr crypto::HmacAlgorithm k_default_algo = crypto::HmacAlgorithm::SHA256;
constexpr crypto::HmacAlgorithm k_alt_same_len_algo = crypto::HmacAlgorithm::SHA512_256;
constexpr crypto::HmacAlgorithm k_alt_diff_len_algo = crypto::HmacAlgorithm::SHA512;

const std::vector<crypto::HmacAlgorithm> invalid_algorithms = {
    static_cast<crypto::HmacAlgorithm>(-1),
    static_cast<crypto::HmacAlgorithm>(99),
    static_cast<crypto::HmacAlgorithm>(999)
};

const bytes_buf k_wrong_key("wrong_key");
const bytes_buf k_wrong_msg("wrong_message");
constexpr byte k_flip_mask = 0x01;
constexpr byte k_extra_byte = 0x00;

}

// ==================================================================
// Expected values & verification
// ==================================================================

TEST(Crypto, Hmac_expected_vectors) {
    for (const auto& vec : expected_vectors) {
        auto hash_res = crypto::Hmac_global_hash(vec.algorithm, vec.key, vec.input);
        EXPECT_TRUE(hash_res)
            << " Vector:" << vec.name
            << " Message:" << hash_res.message
            << " Test:Crypto.Hmac_expected_vectors Step:hash\n";
        EXPECT_EQ(hash_res.error_type, crypto::HMAC_eType::NO_ERROR)
            << " Vector:" << vec.name
            << " Test:Crypto.Hmac_expected_vectors Step:hash_error_type\n";
        EXPECT_EQ(hash_res.value, vec.expected)
            << " Vector:" << vec.name
            << " Expected:" << vec.expected
            << " Actual:" << hash_res.value
            << " Test:Crypto.Hmac_expected_vectors Step:hash_match\n";

        auto ver_res = crypto::Hmac_global_verifi(vec.algorithm, vec.key, vec.input, vec.expected);
        EXPECT_TRUE(ver_res)
            << " Vector:" << vec.name
            << " Message:" << ver_res.message
            << " Test:Crypto.Hmac_expected_vectors Step:verify\n";
        EXPECT_EQ(ver_res.error_type, crypto::HMAC_eType::NO_ERROR)
            << " Vector:" << vec.name
            << " Test:Crypto.Hmac_expected_vectors Step:verify_error_type\n";
        EXPECT_TRUE(ver_res.value)
            << " Vector:" << vec.name
            << " Test:Crypto.Hmac_expected_vectors Step:verify_value\n";
    }
}

TEST(Crypto, Hmac_all_algorithms_sizes_and_verify) {
    for (const auto& spec : all_algorithms) {
        auto first = crypto::Hmac_global_hash(spec.algorithm, k_rfc_key_2, k_rfc_msg_2);
        EXPECT_TRUE(first)
            << " Algo:" << spec.name
            << " Message:" << first.message
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:first_hash\n";
        EXPECT_EQ(first.error_type, crypto::HMAC_eType::NO_ERROR)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:error_type\n";
        EXPECT_EQ(first.value.size(), spec.digest_size)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:digest_size\n";
        EXPECT_FALSE(first.value.is_zero())
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:non_zero\n";

        // Determinism check
        auto second = crypto::Hmac_global_hash(spec.algorithm, k_rfc_key_2, k_rfc_msg_2);
        EXPECT_TRUE(second)
            << " Algo:" << spec.name
            << " Message:" << second.message
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:second_hash\n";
        EXPECT_EQ(first.value, second.value)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:deterministic\n";

        // Valid verification
        auto ver_ok = crypto::Hmac_global_verifi(spec.algorithm, k_rfc_key_2, k_rfc_msg_2, first.value);
        EXPECT_TRUE(ver_ok)
            << " Algo:" << spec.name
            << " Message:" << ver_ok.message
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:verify_ok\n";
        EXPECT_TRUE(ver_ok.value)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:verify_ok_value\n";

        // Tampered hash must fail verification
        bytes_buf tampered = first.value;
        tampered.front() ^= k_flip_mask;
        auto ver_bad = crypto::Hmac_global_verifi(spec.algorithm, k_rfc_key_2, k_rfc_msg_2, tampered);
        EXPECT_FALSE(ver_bad)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:verify_tampered\n";
        EXPECT_EQ(ver_bad.error_type, crypto::HMAC_eType::VERIFY_MISMATCH)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:verify_tampered_error\n";
        EXPECT_FALSE(ver_bad.value)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_all_algorithms_sizes_and_verify Step:verify_tampered_value\n";
    }
}

// ==================================================================
// Expected behaviors (empty & binary inputs)
// ==================================================================

TEST(Crypto, Hmac_empty_key_and_input) {
    // Known standard vector: HMAC-SHA256("", "")
    auto sha256_empty = crypto::Hmac_global_hash(k_default_algo, k_empty_buf, k_empty_buf);
    EXPECT_TRUE(sha256_empty)
        << " Message:" << sha256_empty.message
        << " Test:Crypto.Hmac_empty_key_and_input Step:sha256_both_empty\n";
    EXPECT_EQ(sha256_empty.value, k_empty_sha256_expected)
        << " Expected:" << k_empty_sha256_expected
        << " Actual:" << sha256_empty.value
        << " Test:Crypto.Hmac_empty_key_and_input Step:sha256_both_empty_match\n";

    // All 11 algorithms must accept empty key, empty input, and both empty
    for (const auto& spec : all_algorithms) {
        auto empty_key_res = crypto::Hmac_global_hash(spec.algorithm, k_empty_buf, k_rfc_msg_1);
        EXPECT_TRUE(empty_key_res)
            << " Algo:" << spec.name
            << " Message:" << empty_key_res.message
            << " Test:Crypto.Hmac_empty_key_and_input Step:empty_key\n";
        EXPECT_EQ(empty_key_res.value.size(), spec.digest_size)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_empty_key_and_input Step:empty_key_size\n";
        EXPECT_TRUE(crypto::Hmac_global_verifi(spec.algorithm, k_empty_buf, k_rfc_msg_1, empty_key_res.value))
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_empty_key_and_input Step:empty_key_verify\n";

        auto empty_msg_res = crypto::Hmac_global_hash(spec.algorithm, k_rfc_key_1, k_empty_buf);
        EXPECT_TRUE(empty_msg_res)
            << " Algo:" << spec.name
            << " Message:" << empty_msg_res.message
            << " Test:Crypto.Hmac_empty_key_and_input Step:empty_input\n";
        EXPECT_EQ(empty_msg_res.value.size(), spec.digest_size)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_empty_key_and_input Step:empty_input_size\n";
        EXPECT_TRUE(crypto::Hmac_global_verifi(spec.algorithm, k_rfc_key_1, k_empty_buf, empty_msg_res.value))
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_empty_key_and_input Step:empty_input_verify\n";

        auto both_empty_res = crypto::Hmac_global_hash(spec.algorithm, k_empty_buf, k_empty_buf);
        EXPECT_TRUE(both_empty_res)
            << " Algo:" << spec.name
            << " Message:" << both_empty_res.message
            << " Test:Crypto.Hmac_empty_key_and_input Step:both_empty\n";
        EXPECT_EQ(both_empty_res.value.size(), spec.digest_size)
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_empty_key_and_input Step:both_empty_size\n";
        EXPECT_TRUE(crypto::Hmac_global_verifi(spec.algorithm, k_empty_buf, k_empty_buf, both_empty_res.value))
            << " Algo:" << spec.name
            << " Test:Crypto.Hmac_empty_key_and_input Step:both_empty_verify\n";
    }
}

TEST(Crypto, Hmac_binary_and_embedded_null) {
    auto res_full = crypto::Hmac_global_hash(k_default_algo, k_bin_key, k_bin_msg_with_null);
    EXPECT_TRUE(res_full)
        << " Message:" << res_full.message
        << " Test:Crypto.Hmac_binary_and_embedded_null Step:hash_with_null\n";

    auto res_prefix = crypto::Hmac_global_hash(k_default_algo, k_bin_key, k_bin_msg_prefix);
    EXPECT_TRUE(res_prefix)
        << " Message:" << res_prefix.message
        << " Test:Crypto.Hmac_binary_and_embedded_null Step:hash_prefix\n";

    // Embedded 0x00 must NOT truncate the input
    EXPECT_NE(res_full.value, res_prefix.value)
        << " Test:Crypto.Hmac_binary_and_embedded_null Step:embedded_null_not_truncated\n";

    auto ver_res = crypto::Hmac_global_verifi(k_default_algo, k_bin_key, k_bin_msg_with_null, res_full.value);
    EXPECT_TRUE(ver_res)
        << " Message:" << ver_res.message
        << " Test:Crypto.Hmac_binary_and_embedded_null Step:verify_with_null\n";
    EXPECT_TRUE(ver_res.value)
        << " Test:Crypto.Hmac_binary_and_embedded_null Step:verify_value\n";
}

// ==================================================================
// Expected errors & verification failures
// ==================================================================

TEST(Crypto, Hmac_invalid_algorithm) {
    for (const auto bad_algo : invalid_algorithms) {
        auto hash_res = crypto::Hmac_global_hash(bad_algo, k_rfc_key_1, k_rfc_msg_1);
        EXPECT_FALSE(hash_res)
            << " Test:Crypto.Hmac_invalid_algorithm Step:hash\n";
        EXPECT_EQ(hash_res.error_type, crypto::HMAC_eType::INVALID_ALGORITHM)
            << " Message:" << hash_res.message
            << " Test:Crypto.Hmac_invalid_algorithm Step:hash_error_type\n";

        auto ver_res = crypto::Hmac_global_verifi(bad_algo, k_rfc_key_1, k_rfc_msg_1, k_empty_sha256_expected);
        EXPECT_FALSE(ver_res)
            << " Test:Crypto.Hmac_invalid_algorithm Step:verify\n";
        EXPECT_EQ(ver_res.error_type, crypto::HMAC_eType::INVALID_ALGORITHM)
            << " Message:" << ver_res.message
            << " Test:Crypto.Hmac_invalid_algorithm Step:verify_error_type\n";
        EXPECT_FALSE(ver_res.value)
            << " Test:Crypto.Hmac_invalid_algorithm Step:verify_value\n";
    }
}

TEST(Crypto, Hmac_verify_mismatch_cases) {
    auto valid = crypto::Hmac_global_hash(k_default_algo, k_rfc_key_1, k_rfc_msg_1);
    ASSERT_TRUE(valid)
        << " Message:" << valid.message
        << " Test:Crypto.Hmac_verify_mismatch_cases Step:setup_hash\n";

    // 1. Wrong key
    auto res_wrong_key = crypto::Hmac_global_verifi(k_default_algo, k_wrong_key, k_rfc_msg_1, valid.value);
    EXPECT_FALSE(res_wrong_key) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_key\n";
    EXPECT_EQ(res_wrong_key.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_key_err\n";
    EXPECT_FALSE(res_wrong_key.value) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_key_val\n";

    // 2. Wrong input
    auto res_wrong_msg = crypto::Hmac_global_verifi(k_default_algo, k_rfc_key_1, k_wrong_msg, valid.value);
    EXPECT_FALSE(res_wrong_msg) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_msg\n";
    EXPECT_EQ(res_wrong_msg.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_msg_err\n";
    EXPECT_FALSE(res_wrong_msg.value) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_msg_val\n";

    // 3. Different algorithm with same digest size (SHA256 vs SHA512_256)
    auto res_same_len_algo = crypto::Hmac_global_verifi(k_alt_same_len_algo, k_rfc_key_1, k_rfc_msg_1, valid.value);
    EXPECT_FALSE(res_same_len_algo) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_algo_same_len\n";
    EXPECT_EQ(res_same_len_algo.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_algo_same_len_err\n";

    // 4. Different algorithm with different digest size (SHA256 vs SHA512)
    auto res_diff_len_algo = crypto::Hmac_global_verifi(k_alt_diff_len_algo, k_rfc_key_1, k_rfc_msg_1, valid.value);
    EXPECT_FALSE(res_diff_len_algo) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_algo_diff_len\n";
    EXPECT_EQ(res_diff_len_algo.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:wrong_algo_diff_len_err\n";

    // 5. Empty hash
    auto res_empty_hash = crypto::Hmac_global_verifi(k_default_algo, k_rfc_key_1, k_rfc_msg_1, k_empty_buf);
    EXPECT_FALSE(res_empty_hash) << " Test:Crypto.Hmac_verify_mismatch_cases Step:empty_hash\n";
    EXPECT_EQ(res_empty_hash.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:empty_hash_err\n";

    // 6. Truncated hash (1 byte shorter)
    bytes_buf short_hash = valid.value;
    short_hash.pop_back();
    auto res_short = crypto::Hmac_global_verifi(k_default_algo, k_rfc_key_1, k_rfc_msg_1, short_hash);
    EXPECT_FALSE(res_short) << " Test:Crypto.Hmac_verify_mismatch_cases Step:short_hash\n";
    EXPECT_EQ(res_short.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:short_hash_err\n";

    // 7. Extended hash (1 extra byte)
    bytes_buf long_hash = valid.value;
    long_hash.push_back(k_extra_byte);
    auto res_long = crypto::Hmac_global_verifi(k_default_algo, k_rfc_key_1, k_rfc_msg_1, long_hash);
    EXPECT_FALSE(res_long) << " Test:Crypto.Hmac_verify_mismatch_cases Step:long_hash\n";
    EXPECT_EQ(res_long.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:long_hash_err\n";

    // 8. Flipped first and last byte
    bytes_buf flip_first = valid.value;
    flip_first.front() ^= k_flip_mask;
    auto res_first = crypto::Hmac_global_verifi(k_default_algo, k_rfc_key_1, k_rfc_msg_1, flip_first);
    EXPECT_FALSE(res_first) << " Test:Crypto.Hmac_verify_mismatch_cases Step:flip_first\n";
    EXPECT_EQ(res_first.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:flip_first_err\n";

    bytes_buf flip_last = valid.value;
    flip_last.back() ^= k_flip_mask;
    auto res_last = crypto::Hmac_global_verifi(k_default_algo, k_rfc_key_1, k_rfc_msg_1, flip_last);
    EXPECT_FALSE(res_last) << " Test:Crypto.Hmac_verify_mismatch_cases Step:flip_last\n";
    EXPECT_EQ(res_last.error_type, crypto::HMAC_eType::VERIFY_MISMATCH) << " Test:Crypto.Hmac_verify_mismatch_cases Step:flip_last_err\n";
}