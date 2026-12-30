// ==================================================================
// Include necessary headers
// ==================================================================

// == Libs ==
#include <gtest/gtest.h>
#include <string>
#include <vector>

// == Locals ==
#include "crypto/Argon2.hpp"

// ==================================================================
// Static values
// ==================================================================

namespace {

struct Argon2Vector {
    std::string input;
    std::string hash;
};

// --- Salts ---

// "0123456789abcdef0123456789abcdef" (32 bytes)
const bytes_arr<32> kat_salt {
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f',
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
};

const bytes_arr<32> alt_salt {
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
};

const bytes_arr<32> min_nonzero_salt {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

const bytes_arr<32> max_salt {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};

const bytes_arr<32> short_salt {
    0x01, 0x02, 0x03, 0x04
};

const bytes_arr<32> short_salt_zero_padded {
    0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// --- PHC format constants ---

const std::string expected_phc_prefix = "$argon2id$v=19$m=65536,t=5,p=1$";
const size_t expected_phc_len = 161;
const size_t prefix_pos = 0;

// --- 1. Expected values (Wrapper KATs: t=5, m=65536, p=1, l=64, salt=kat_salt) ---

const std::vector<Argon2Vector> expected_wrapper_hashes = {
    { "",                                            "$argon2id$v=19$m=65536,t=5,p=1$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$WZbzYtUk0NaJ+DkvYDmouk4e2l73PtSM3+N5Q/+ZMkeWfrx4QzHQH80XhTbK0MYMy0Eb28GzfoGYrHXwsUBVag" },
    { "abc",                                         "$argon2id$v=19$m=65536,t=5,p=1$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$tf2ALJeGuOoTM5WrWZt4cqo2sJb0ZmpKBKD11CkGP2zpJoMPEeXN6FWDkghpu8bfuKbdBD5jeeQpRzMlQ0kSgw" },
    { "password",                                    "$argon2id$v=19$m=65536,t=5,p=1$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$622lq7Zu3VJW3+LCfwBWVNQVAyDYv1tTg4VqgjgC+aEEhMDfjN18UvqK6JZncFZDjnW7rIJTNhlC6zAlF/LF0w" },
    { "hello world",                                 "$argon2id$v=19$m=65536,t=5,p=1$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$PXBrwpbXJ87bQhIwcR/4RCfeEDy2Ya0ej+t+j2otR8bwqWT/0sqVmfU8OYPJLUsOdk7WWExWlr6JmoOY0Hr/yg" },
    { "The quick brown fox jumps over the lazy dog", "$argon2id$v=19$m=65536,t=5,p=1$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$OFTq73yQptYgzRYUfRK95CpPf1CjdkAJww8aSILKHu2DuZi0PtCi+i50TEwXYb/7wwrr77MAvdYgsEN43QYy8g" }
};

// --- 2. Expected values (Standard external params - verify only) ---

const std::vector<Argon2Vector> expected_verify_only_hashes = {
    // t=2, m=65536, p=1, l=32, salt="somesalt"
    { "password", "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc" },
    // t=1, m=1024, p=2, l=32, salt="somesalt"
    { "password", "$argon2id$v=19$m=1024,t=1,p=2$c29tZXNhbHQ$RIMRxRPpcNAWhVpYNTPhJes8er3zBPSthtuH9vKcjoM" }
};

// --- 3. Fail test values ---

const bytes_buf sample_pwd("password");
const bytes_buf real_pwd("SecretPass123!");

const std::vector<std::string> wrong_passwords = {
    "wrong_password",
    "secretpass123!",
    "SecretPass123",
    "SecretPass123! ",
    " SecretPass123!",
    ""
};

const std::vector<std::string> malformed_hashes = {
    "",
    "not_an_argon2_hash",
    "$argon2id$v=19$m=65536,t=5,p=1$",
    "$argon2id$v=99$m=65536,t=5,p=1$c29tZXNhbHQ$c29tZWhhc2g",
    "$argon2id$v=19$m=0,t=5,p=1$c29tZXNhbHQ$c29tZWhhc2g",
    "$argon2id$v=19$m=65536,t=0,p=1$c29tZXNhbHQ$c29tZWhhc2g",
    "$argon2id$v=19$m=65536,t=5,p=0$c29tZXNhbHQ$c29tZWhhc2g"
};

const size_t truncate_len = 50;
const std::string bad_b64_padding = "===";
const std::string bad_b64_chars = "!@#";

// Positions inside the 161-char PHC output
const size_t salt_tamper_pos = 35;
const size_t digest_tamper_pos = 90;
const size_t null_inject_pos = 15;
const char flip_a = 'A';
const char flip_b = 'B';
const char null_char = '\0';

// Valid Argon2i & Argon2d hashes for "password" (must be rejected by argon2id_verify)
const std::vector<std::string> wrong_variant_hashes = {
    "$argon2i$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$lUZsxPkvh0lUYX7sCqEZXSKYCr1iXlysRHY646nLarc",
    "$argon2d$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$Li5eBf5XrCz0cuzQRe9oflYqmA/VAzmzichw4ZYrvEU"
};

// --- 4. Bordered input values ---

const bytes_buf empty_input{};
const bytes_buf space_input(" ");
const bytes_buf one_zero_byte{ 0x00 };

const bytes_buf zeros_32_bytes{
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

const bytes_buf null_ab{ 0x61, 0x00, 0x62 }; // "a\0b"
const bytes_buf null_ac{ 0x61, 0x00, 0x63 }; // "a\0c"
const bytes_buf just_a("a");

const bytes_buf large_input_a(std::string(16384, 'a'));
const bytes_buf large_input_b(std::string(16383, 'a') + "b");

const bytes_buf unicode_input("é\"rt(-===)srgcqseqrzseeswxgwsexdrcfgvhjb8522rdc !@#$%^&*()\n\t");

}

// ==================================================================
// Expected values
// ==================================================================

TEST(Crypto, Argon2_expected_hashes) {
    for (const auto& vec : expected_wrapper_hashes) {
        auto hash_res = crypto::argon2_hash(bytes_buf(vec.input), kat_salt);
        EXPECT_TRUE(hash_res) << "Input:" << format_str(vec.input) << " Message:" << hash_res.message << " Test:Crypto.Argon2_expected_hashes Step:hash\n";
        EXPECT_EQ(hash_res.error_type, ARGON2_OK) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_hashes Step:hash_error_code\n";
        EXPECT_EQ(hash_res.value.rfind(expected_phc_prefix, prefix_pos), prefix_pos) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_hashes Step:phc_prefix\n";
        EXPECT_EQ(hash_res.value.size(), expected_phc_len) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_hashes Step:phc_length\n";
        EXPECT_EQ(hash_res.value, vec.hash) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_hashes Step:compare_hash\n";

        auto ver_res = crypto::argon2_verifi(vec.hash, bytes_buf(vec.input));
        EXPECT_TRUE(ver_res) << "Input:" << format_str(vec.input) << " Message:" << ver_res.message << " Test:Crypto.Argon2_expected_hashes Step:verifi\n";
        EXPECT_TRUE(ver_res.value) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_hashes Step:verifi_value\n";
        EXPECT_EQ(ver_res.error_type, ARGON2_OK) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_hashes Step:verifi_error_code\n";
    }
}

TEST(Crypto, Argon2_expected_verify_standard_params) {
    for (const auto& vec : expected_verify_only_hashes) {
        auto ver_res = crypto::argon2_verifi(vec.hash, bytes_buf(vec.input));
        EXPECT_TRUE(ver_res) << "Input:" << format_str(vec.input) << " Message:" << ver_res.message << " Test:Crypto.Argon2_expected_verify_standard_params Step:verifi\n";
        EXPECT_TRUE(ver_res.value) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_verify_standard_params Step:verifi_value\n";
        EXPECT_EQ(ver_res.error_type, ARGON2_OK) << "Input:" << format_str(vec.input) << " Test:Crypto.Argon2_expected_verify_standard_params Step:verifi_error_code\n";
    }
}

TEST(Crypto, Argon2_expected_salt_behavior) {
    auto fixed_1 = crypto::argon2_hash(sample_pwd, kat_salt);
    auto fixed_2 = crypto::argon2_hash(sample_pwd, kat_salt);
    EXPECT_TRUE(fixed_1) << " Message:" << fixed_1.message << " Test:Crypto.Argon2_expected_salt_behavior Step:fixed_hash_1\n";
    EXPECT_TRUE(fixed_2) << " Message:" << fixed_2.message << " Test:Crypto.Argon2_expected_salt_behavior Step:fixed_hash_2\n";
    EXPECT_EQ(fixed_1.value, fixed_2.value) << " Test:Crypto.Argon2_expected_salt_behavior Step:same_salt_determinism\n";

    auto fixed_alt = crypto::argon2_hash(sample_pwd, alt_salt);
    EXPECT_TRUE(fixed_alt) << " Message:" << fixed_alt.message << " Test:Crypto.Argon2_expected_salt_behavior Step:alt_salt_hash\n";
    EXPECT_NE(fixed_1.value, fixed_alt.value) << " Test:Crypto.Argon2_expected_salt_behavior Step:diff_salt_output\n";

    auto rand_1 = crypto::argon2_hash(sample_pwd);
    auto rand_2 = crypto::argon2_hash(sample_pwd);
    EXPECT_TRUE(rand_1) << " Message:" << rand_1.message << " Test:Crypto.Argon2_expected_salt_behavior Step:random_hash_1\n";
    EXPECT_TRUE(rand_2) << " Message:" << rand_2.message << " Test:Crypto.Argon2_expected_salt_behavior Step:random_hash_2\n";
    EXPECT_NE(rand_1.value, rand_2.value) << " Test:Crypto.Argon2_expected_salt_behavior Step:random_salt_uniqueness\n";

    auto ver_1 = crypto::argon2_verifi(rand_1.value, sample_pwd);
    auto ver_2 = crypto::argon2_verifi(rand_2.value, sample_pwd);
    EXPECT_TRUE(ver_1) << " Message:" << ver_1.message << " Test:Crypto.Argon2_expected_salt_behavior Step:verifi_rand_1\n";
    EXPECT_TRUE(ver_2) << " Message:" << ver_2.message << " Test:Crypto.Argon2_expected_salt_behavior Step:verifi_rand_2\n";
}

// ==================================================================
// Expected fails
// ==================================================================

TEST(Crypto, Argon2_fail_wrong_password) {
    auto hash_res = crypto::argon2_hash(real_pwd, kat_salt);
    ASSERT_TRUE(hash_res) << " Message:" << hash_res.message << " Test:Crypto.Argon2_fail_wrong_password Step:hash\n";

    for (const auto& wrong : wrong_passwords) {
        auto ver_res = crypto::argon2_verifi(hash_res.value, bytes_buf(wrong));
        EXPECT_FALSE(ver_res) << "Input:" << format_str(wrong) << " Message:" << ver_res.message << " Test:Crypto.Argon2_fail_wrong_password Step:verifi\n";
        EXPECT_FALSE(ver_res.value) << "Input:" << format_str(wrong) << " Test:Crypto.Argon2_fail_wrong_password Step:verifi_value\n";
        EXPECT_EQ(ver_res.error_type, ARGON2_VERIFY_MISMATCH) << "Input:" << format_str(wrong) << " Message:" << ver_res.message << " Test:Crypto.Argon2_fail_wrong_password Step:error_code\n";
    }
}

TEST(Crypto, Argon2_fail_malformed_hash) {
    for (const auto& bad_hash : malformed_hashes) {
        auto ver_res = crypto::argon2_verifi(bad_hash, sample_pwd);
        EXPECT_FALSE(ver_res) << "Input:" << format_str(bad_hash) << " Message:" << ver_res.message << " Test:Crypto.Argon2_fail_malformed_hash Step:verifi\n";
        EXPECT_FALSE(ver_res.value) << "Input:" << format_str(bad_hash) << " Test:Crypto.Argon2_fail_malformed_hash Step:verifi_value\n";
        EXPECT_NE(ver_res.error_type, ARGON2_OK) << "Input:" << format_str(bad_hash) << " Test:Crypto.Argon2_fail_malformed_hash Step:error_code\n";
    }

    auto valid_res = crypto::argon2_hash(sample_pwd, kat_salt);
    ASSERT_TRUE(valid_res) << " Message:" << valid_res.message << " Test:Crypto.Argon2_fail_malformed_hash Step:valid_hash\n";

    auto ver_trunc = crypto::argon2_verifi(valid_res.value.substr(prefix_pos, truncate_len), sample_pwd);
    EXPECT_FALSE(ver_trunc) << " Message:" << ver_trunc.message << " Test:Crypto.Argon2_fail_malformed_hash Step:truncated_hash\n";

    auto ver_pad = crypto::argon2_verifi(valid_res.value + bad_b64_padding, sample_pwd);
    EXPECT_FALSE(ver_pad) << " Message:" << ver_pad.message << " Test:Crypto.Argon2_fail_malformed_hash Step:bad_b64_padding\n";

    auto ver_chars = crypto::argon2_verifi(valid_res.value + bad_b64_chars, sample_pwd);
    EXPECT_FALSE(ver_chars) << " Message:" << ver_chars.message << " Test:Crypto.Argon2_fail_malformed_hash Step:bad_b64_chars\n";
}

TEST(Crypto, Argon2_fail_tampered_hash) {
    auto valid_res = crypto::argon2_hash(sample_pwd, kat_salt);
    ASSERT_TRUE(valid_res) << " Message:" << valid_res.message << " Test:Crypto.Argon2_fail_tampered_hash Step:valid_hash\n";

    std::string tampered_salt = valid_res.value;
    tampered_salt[salt_tamper_pos] = (tampered_salt[salt_tamper_pos] == flip_a) ? flip_b : flip_a;

    auto ver_salt = crypto::argon2_verifi(tampered_salt, sample_pwd);
    EXPECT_FALSE(ver_salt) << " Message:" << ver_salt.message << " Test:Crypto.Argon2_fail_tampered_hash Step:tampered_salt\n";
    EXPECT_EQ(ver_salt.error_type, ARGON2_VERIFY_MISMATCH) << " Message:" << ver_salt.message << " Test:Crypto.Argon2_fail_tampered_hash Step:tampered_salt_code\n";

    std::string tampered_digest = valid_res.value;
    tampered_digest[digest_tamper_pos] = (tampered_digest[digest_tamper_pos] == flip_a) ? flip_b : flip_a;

    auto ver_digest = crypto::argon2_verifi(tampered_digest, sample_pwd);
    EXPECT_FALSE(ver_digest) << " Message:" << ver_digest.message << " Test:Crypto.Argon2_fail_tampered_hash Step:tampered_digest\n";
    EXPECT_EQ(ver_digest.error_type, ARGON2_VERIFY_MISMATCH) << " Message:" << ver_digest.message << " Test:Crypto.Argon2_fail_tampered_hash Step:tampered_digest_code\n";
}

TEST(Crypto, Argon2_fail_wrong_variant) {
    for (const auto& variant_hash : wrong_variant_hashes) {
        auto ver_res = crypto::argon2_verifi(variant_hash, sample_pwd);
        EXPECT_FALSE(ver_res) << "Input:" << format_str(variant_hash) << " Message:" << ver_res.message << " Test:Crypto.Argon2_fail_wrong_variant Step:verifi\n";
        EXPECT_FALSE(ver_res.value) << "Input:" << format_str(variant_hash) << " Test:Crypto.Argon2_fail_wrong_variant Step:verifi_value\n";
        EXPECT_EQ(ver_res.error_type, ARGON2_DECODING_FAIL) << "Input:" << format_str(variant_hash) << " Message:" << ver_res.message << " Test:Crypto.Argon2_fail_wrong_variant Step:error_code\n";
    }
}

// ==================================================================
// Bordered inputs
// ==================================================================

TEST(Crypto, Argon2_border_empty_and_zeros) {
    auto res_empty = crypto::argon2_hash(empty_input, kat_salt);
    auto res_one   = crypto::argon2_hash(one_zero_byte, kat_salt);
    auto res_32    = crypto::argon2_hash(zeros_32_bytes, kat_salt);

    EXPECT_TRUE(res_empty) << " Message:" << res_empty.message << " Test:Crypto.Argon2_border_empty_and_zeros Step:hash_empty\n";
    EXPECT_TRUE(res_one)   << " Message:" << res_one.message   << " Test:Crypto.Argon2_border_empty_and_zeros Step:hash_one_zero\n";
    EXPECT_TRUE(res_32)    << " Message:" << res_32.message    << " Test:Crypto.Argon2_border_empty_and_zeros Step:hash_zeros_32\n";

    EXPECT_NE(res_empty.value, res_one.value) << " Test:Crypto.Argon2_border_empty_and_zeros Step:empty_vs_one_zero\n";
    EXPECT_NE(res_one.value, res_32.value)    << " Test:Crypto.Argon2_border_empty_and_zeros Step:one_zero_vs_zeros_32\n";

    auto ver_empty = crypto::argon2_verifi(res_empty.value, empty_input);
    auto ver_one   = crypto::argon2_verifi(res_one.value, one_zero_byte);
    auto ver_32    = crypto::argon2_verifi(res_32.value, zeros_32_bytes);
    EXPECT_TRUE(ver_empty) << " Message:" << ver_empty.message << " Test:Crypto.Argon2_border_empty_and_zeros Step:verifi_empty\n";
    EXPECT_TRUE(ver_one)   << " Message:" << ver_one.message   << " Test:Crypto.Argon2_border_empty_and_zeros Step:verifi_one_zero\n";
    EXPECT_TRUE(ver_32)    << " Message:" << ver_32.message    << " Test:Crypto.Argon2_border_empty_and_zeros Step:verifi_zeros_32\n";

    auto ver_space = crypto::argon2_verifi(res_empty.value, space_input);
    EXPECT_FALSE(ver_space) << " Message:" << ver_space.message << " Test:Crypto.Argon2_border_empty_and_zeros Step:empty_reject_space\n";
    EXPECT_EQ(ver_space.error_type, ARGON2_VERIFY_MISMATCH) << " Test:Crypto.Argon2_border_empty_and_zeros Step:empty_reject_space_code\n";

    auto ver_empty_zero = crypto::argon2_verifi(res_empty.value, one_zero_byte);
    EXPECT_FALSE(ver_empty_zero) << " Message:" << ver_empty_zero.message << " Test:Crypto.Argon2_border_empty_and_zeros Step:empty_reject_zero\n";
    EXPECT_EQ(ver_empty_zero.error_type, ARGON2_VERIFY_MISMATCH) << " Test:Crypto.Argon2_border_empty_and_zeros Step:empty_reject_zero_code\n";

    auto ver_one_32 = crypto::argon2_verifi(res_one.value, zeros_32_bytes);
    EXPECT_FALSE(ver_one_32) << " Message:" << ver_one_32.message << " Test:Crypto.Argon2_border_empty_and_zeros Step:one_reject_zeros_32\n";
    EXPECT_EQ(ver_one_32.error_type, ARGON2_VERIFY_MISMATCH) << " Test:Crypto.Argon2_border_empty_and_zeros Step:one_reject_zeros_32_code\n";
}

TEST(Crypto, Argon2_border_embedded_null) {
    auto hash_res = crypto::argon2_hash(null_ab, kat_salt);
    EXPECT_TRUE(hash_res) << " Message:" << hash_res.message << " Test:Crypto.Argon2_border_embedded_null Step:hash\n";

    auto ver_exact = crypto::argon2_verifi(hash_res.value, null_ab);
    EXPECT_TRUE(ver_exact) << " Message:" << ver_exact.message << " Test:Crypto.Argon2_border_embedded_null Step:verifi_exact\n";

    auto ver_trunc = crypto::argon2_verifi(hash_res.value, just_a);
    EXPECT_FALSE(ver_trunc) << " Message:" << ver_trunc.message << " Test:Crypto.Argon2_border_embedded_null Step:reject_truncated\n";
    EXPECT_EQ(ver_trunc.error_type, ARGON2_VERIFY_MISMATCH) << " Test:Crypto.Argon2_border_embedded_null Step:reject_truncated_code\n";

    auto ver_diff = crypto::argon2_verifi(hash_res.value, null_ac);
    EXPECT_FALSE(ver_diff) << " Message:" << ver_diff.message << " Test:Crypto.Argon2_border_embedded_null Step:reject_diff_after_null\n";
    EXPECT_EQ(ver_diff.error_type, ARGON2_VERIFY_MISMATCH) << " Test:Crypto.Argon2_border_embedded_null Step:reject_diff_after_null_code\n";
}

TEST(Crypto, Argon2_border_large_and_unicode) {
    auto res_large = crypto::argon2_hash(large_input_a, kat_salt);
    EXPECT_TRUE(res_large) << " Message:" << res_large.message << " Test:Crypto.Argon2_border_large_and_unicode Step:hash_large\n";

    auto ver_large = crypto::argon2_verifi(res_large.value, large_input_a);
    EXPECT_TRUE(ver_large) << " Message:" << ver_large.message << " Test:Crypto.Argon2_border_large_and_unicode Step:verifi_large\n";

    auto ver_diff = crypto::argon2_verifi(res_large.value, large_input_b);
    EXPECT_FALSE(ver_diff) << " Message:" << ver_diff.message << " Test:Crypto.Argon2_border_large_and_unicode Step:reject_last_byte_diff\n";
    EXPECT_EQ(ver_diff.error_type, ARGON2_VERIFY_MISMATCH) << " Test:Crypto.Argon2_border_large_and_unicode Step:reject_last_byte_diff_code\n";

    auto res_uni = crypto::argon2_hash(unicode_input, kat_salt);
    EXPECT_TRUE(res_uni) << " Message:" << res_uni.message << " Test:Crypto.Argon2_border_large_and_unicode Step:hash_unicode\n";

    auto ver_uni = crypto::argon2_verifi(res_uni.value, unicode_input);
    EXPECT_TRUE(ver_uni) << " Message:" << ver_uni.message << " Test:Crypto.Argon2_border_large_and_unicode Step:verifi_unicode\n";
}

TEST(Crypto, Argon2_border_extreme_salts) {
    auto res_min = crypto::argon2_hash(sample_pwd, min_nonzero_salt);
    auto res_max = crypto::argon2_hash(sample_pwd, max_salt);

    EXPECT_TRUE(res_min) << " Message:" << res_min.message << " Test:Crypto.Argon2_border_extreme_salts Step:hash_min_salt\n";
    EXPECT_TRUE(res_max) << " Message:" << res_max.message << " Test:Crypto.Argon2_border_extreme_salts Step:hash_max_salt\n";
    EXPECT_NE(res_min.value, res_max.value) << " Test:Crypto.Argon2_border_extreme_salts Step:distinct_hashes\n";

    auto ver_min = crypto::argon2_verifi(res_min.value, sample_pwd);
    auto ver_max = crypto::argon2_verifi(res_max.value, sample_pwd);
    EXPECT_TRUE(ver_min) << " Message:" << ver_min.message << " Test:Crypto.Argon2_border_extreme_salts Step:verifi_min_salt\n";
    EXPECT_TRUE(ver_max) << " Message:" << ver_max.message << " Test:Crypto.Argon2_border_extreme_salts Step:verifi_max_salt\n";
}

TEST(Crypto, Argon2_border_null_in_hash) {
    auto valid_res = crypto::argon2_hash(sample_pwd, kat_salt);
    ASSERT_TRUE(valid_res) << " Message:" << valid_res.message << " Test:Crypto.Argon2_border_null_in_hash Step:valid_hash\n";

    std::string broken_hash = valid_res.value;
    broken_hash[null_inject_pos] = null_char;

    auto ver_res = crypto::argon2_verifi(broken_hash, sample_pwd);
    EXPECT_FALSE(ver_res) << " Message:" << ver_res.message << " Test:Crypto.Argon2_border_null_in_hash Step:verifi\n";
    EXPECT_EQ(ver_res.error_type, ARGON2_DECODING_FAIL) << " Message:" << ver_res.message << " Test:Crypto.Argon2_border_null_in_hash Step:error_code\n";
}

TEST(Crypto, Argon2_border_short_salt_zero_padded) {
    auto res_short  = crypto::argon2_hash(sample_pwd, short_salt);
    auto res_padded = crypto::argon2_hash(sample_pwd, short_salt_zero_padded);

    EXPECT_TRUE(res_short)  << " Message:" << res_short.message  << " Test:Crypto.Argon2_border_short_salt_zero_padded Step:hash_short_salt\n";
    EXPECT_TRUE(res_padded) << " Message:" << res_padded.message << " Test:Crypto.Argon2_border_short_salt_zero_padded Step:hash_padded_salt\n";
    EXPECT_EQ(res_short.value, res_padded.value) << " Test:Crypto.Argon2_border_short_salt_zero_padded Step:compare_hashes\n";

    auto ver_res = crypto::argon2_verifi(res_short.value, sample_pwd);
    EXPECT_TRUE(ver_res) << " Message:" << ver_res.message << " Test:Crypto.Argon2_border_short_salt_zero_padded Step:verifi\n";
}