#include <iostream>
#include <cassert>
#include <openssl/rand.h>
#include "crypto/AES-256-GCM.hpp"

void run_aes_gcm_tests() {
    using namespace crypto;

    // 1. Generate a random 32-byte (256-bit) key
    bytes_arr<32> key{};
    assert(RAND_bytes(key.data(), key.size()) == 1 && "Failed to generate random key");

    const std::string secret_message = "Zelox Daemon Secret Payload - AES-256-GCM Test!";
    bytes_buf plaintext(secret_message);

    // =========================================================================
    // Test 1: Standard Encryption (with Multi-Chunk Streaming)
    // =========================================================================
    AES_256_GCM cipher(key, AES_256_GCM_operations::ENCRIPTION);
    assert(cipher && "Constructor failed");

    // Pass an empty array; ENCRIPTION mode generates a secure random IV internally
    auto iv_res = cipher.initialyze_iv(bytes_arr<12>{});
    if (!iv_res)
        std::cout << iv_res.message << '\n' ;

    assert(iv_res && "Failed to initialize IV");

    // Split plaintext into two chunks to verify streaming update_data()
    bytes_buf chunk1(plaintext.begin(), plaintext.begin() + 15);
    bytes_buf chunk2(plaintext.begin() + 15, plaintext.end());

    assert(cipher.update_data(chunk1) && "Failed to update chunk 1");
    assert(cipher.update_data(chunk2) && "Failed to update chunk 2");

    auto enc_res = cipher.encrypt();
    assert(enc_res && "Encryption failed");
    assert(enc_res.value.output_len == plaintext.size() && "Ciphertext length mismatch");

    std::cout << "[PASS] Test 1: Encryption succeeded.\n";
    std::cout << "       Ciphertext (B64): " << enc_res.value.B64_data << "\n";
    std::cout << "       Tag        (B64): " << enc_res.value.B64_tag << "\n";
    std::cout << "       IV         (B64): " << enc_res.value.B64_iv << "\n\n";

    // =========================================================================
    // Test 2: Context Reuse via refresh() & Decryption
    // =========================================================================
    assert(cipher.refresh(AES_256_GCM_operations::DECRIPTION) && "Refresh failed");
    assert(cipher.initialyze_key(key) && "Re-initializing key failed");
    assert(cipher.initialyze_iv(enc_res.value.iv, true) && "Initializing IV for decryption failed");
    assert(cipher.initialyze_tag(enc_res.value.tag) && "Initializing Tag for decryption failed");

    assert(cipher.update_data(enc_res.value.data) && "Decryption update_data failed");

    auto dec_res = cipher.decrypt();
    assert(dec_res && "Decryption failed");

    std::string recovered_text = dec_res.value.data;
    assert(recovered_text == secret_message && "Decrypted text does not match original!");

    std::cout << "[PASS] Test 2: Refresh & Decryption matched original text.\n";
    std::cout << "       Recovered: " << recovered_text << "\n\n";

    // =========================================================================
    // Test 3: Tamper Detection (GCM Authentication Tag Verification)
    // =========================================================================
    bytes_buf tampered_data = enc_res.value.data;
    tampered_data[0] ^= 0xFF; // Flip bits in a single ciphertext byte

    assert(cipher.refresh(AES_256_GCM_operations::DECRIPTION));
    assert(cipher.initialyze_key(key));
    assert(cipher.initialyze_iv(enc_res.value.iv, true));
    assert(cipher.initialyze_tag(enc_res.value.tag));
    assert(cipher.update_data(tampered_data));

    auto tamper_res = cipher.decrypt();
    assert(!tamper_res && "SECURITY BUG: Tampered data passed decryption!");
    assert(tamper_res.error_type == EVP_eType::ENCRIPTION_ERROR);

    std::cout << "[PASS] Test 3: Tampered ciphertext was successfully rejected!\n\n";

    // =========================================================================
    // Test 4: State Machine Enforcement (Post-Finalization Guard)
    // =========================================================================
    auto double_decrypt = cipher.decrypt(); // Attempt to decrypt again after FINALYZED
    assert(!double_decrypt && double_decrypt.error_type == EVP_eType::FINALIZED_OBJECT);

    std::cout << "[PASS] Test 4: State machine blocked invalid post-finalization call.\n";
}

int main() {
    run_aes_gcm_tests();
    std::cout << "\nAll AES-256-GCM tests passed successfully!\n";
    return 0;
}