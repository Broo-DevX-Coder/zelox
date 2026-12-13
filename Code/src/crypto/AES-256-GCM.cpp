// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/AES-256-GCM.hpp"

// == OpenSSl ==
#include <openssl/rand.h>

// ==================================================================
// Vars
// ==================================================================

// == namespaces ==
namespace CIPHER = lib::cipher;
namespace OP = CIPHER::operations;

// ==================================================================
// AES 256 GCM class
// ==================================================================

// Constructure
CIPHER::AES_256_GCM::AES_256_GCM(
    const std::array<byte,32>& key, int operation
) {
    ctx_ = EVP_CIPHER_CTX_new();

    if (operation == OP::CIPHER_AES_256_GCM_ENCRYPTION) {
        RAND_bytes(
            iv_.data(),
            iv_.size()
        );
        EVP_EncryptInit_ex(
            ctx_,
            EVP_aes_256_gcm(),
            nullptr,
            key.data(),
            iv_.data()
        );
    } else {
        EVP_DecryptInit_ex(
            ctx_,
            EVP_aes_256_gcm(),
            nullptr,
            nullptr,
            nullptr
        );
    }
    key_ = key;
    curent_operation = operation;
    op = 0;
    input_len = 0;
}

// update data buffer by bytes buffer
void 
CIPHER::AES_256_GCM::update_data(
    const std::vector<byte>& data
) {
    if (op != 0) return;

    input_len += data.size();
    output.resize(input_len + 32);

    int outlen = 0;

    if (curent_operation == OP::CIPHER_AES_256_GCM_ENCRYPTION) {
        EVP_EncryptUpdate(
            ctx_,
            output.data() + output_len,
            &outlen,
            data.data(),
            data.size()
        );
    } else {
        EVP_DecryptUpdate(
        ctx_,
        output.data() + output_len,
        &outlen,
        data.data(),
        data.size()
    );
    }

    output_len += outlen;
    
}

// update data buffer by string
void 
CIPHER::AES_256_GCM::update_data_via_str(
    const std::string& data
) {
    if (op != 0) return;

    input_len += data.size();
    output.resize(input_len + 32);

    int outlen = 0;

    if (curent_operation == OP::CIPHER_AES_256_GCM_ENCRYPTION) {
        EVP_EncryptUpdate(
            ctx_,
            output.data() + output_len,
            &outlen,
            reinterpret_cast<const byte*>(data.data()),
            data.size()
        );
    } else {
        EVP_DecryptUpdate(
            ctx_,
            output.data() + output_len,
            &outlen,
            reinterpret_cast<const byte*>(data.data()),
            data.size()
        );
    }

    output_len += outlen;
}


// initialyze iv for decryption
void 
CIPHER::AES_256_GCM::initialize_decrypt(
    const std::array<byte,12>&  iv,
    const std::array<byte,16>& tag
) {
    if (curent_operation == OP::CIPHER_AES_256_GCM_ENCRYPTION) {return ;}
    tag_ = tag;
    iv_ = iv;
    EVP_CIPHER_CTX_ctrl(
        ctx_,
        EVP_CTRL_GCM_SET_IVLEN,
        iv.size(),
        nullptr
    );
    EVP_DecryptInit_ex(
        ctx_,
        nullptr,
        nullptr,
        key_.data(),
        iv.data()
    );
}

// finalyze encryption and get data
[[nodiscard]]
CIPHER::structs::AES_256_GCM_Encryption CIPHER::AES_256_GCM::encrypt() {
    if (curent_operation == OP::CIPHER_AES_256_GCM_DECRYPTION || op != 0) {

        return structs::AES_256_GCM_Encryption ({
            tag_,
            iv_,
            std::vector<byte>(),
            0,
            0,
        });

    }
    int out = 0;

    int out_r = EVP_EncryptFinal_ex(
        ctx_,
        output.data() + output_len,
        &out
    );
    EVP_CIPHER_CTX_ctrl(
        ctx_,
        EVP_CTRL_GCM_GET_TAG,
        16,
        tag_.data()
    );

    output_len += out;
    output.resize(output_len);

    op = 1;

    return structs::AES_256_GCM_Encryption({
        tag_,
        iv_,
        output,
        output_len,
        out_r
    });
}

// finalyze encryption and get data
[[nodiscard]]
CIPHER::structs::AES_256_GCM_Decryption CIPHER::AES_256_GCM::decrypt() {
    if (curent_operation == OP::CIPHER_AES_256_GCM_ENCRYPTION || op != 0) {

        return structs::AES_256_GCM_Decryption ({
            iv_,
            std::vector<byte>(),
            0,
            0,
        });

    }

    EVP_CIPHER_CTX_ctrl(
        ctx_,
        EVP_CTRL_GCM_SET_TAG,
        tag_.size(),
        const_cast<byte*>(tag_.data())
    );

    int out = 0;

    int out_r = EVP_DecryptFinal_ex(
        ctx_,
        output.data() + output_len,
        &out
    );

    output_len += out;
    output.resize(output_len);

    op = 1;

    return structs::AES_256_GCM_Decryption({
        iv_,
        output,
        output_len,
        out_r
    });
}

CIPHER::AES_256_GCM::~AES_256_GCM() {
    EVP_CIPHER_CTX_free(ctx_);
}

// ============================================================
// Example 
// ===============================================================

/*
// ===== encription =====
    
    std::string d = "i have absolutly any idea :D";
    std::vector<byte> da(d.begin(),d.end());
    std::array<byte,32> key;
    RAND_bytes (
        key.data(), key.size()
    );
    lib::cipher::AES_256_GCM cipher(key,lib::cipher::operations::CIPHER_AES_256_GCM_ENCRYPTION);
    cipher.update_data(da);
    auto enc = cipher.encrypt();
    auto tag = enc.tag;
    auto iv = enc.iv;

    auto enc_da = lib::cipher::C_B64_encode(enc.data);
    auto enc_tag = lib::cipher::C_B64_encode(std::vector<byte>(tag.begin(),tag.end()));
    auto enc_key = lib::cipher::C_B64_encode(std::vector<byte>(key.begin(),key.end()));
    auto enc_iv = lib::cipher::C_B64_encode(std::vector<byte>(iv.begin(),iv.end()));

    std::cout << enc_da << 
    std::endl << enc_tag << 
    std::endl << enc_iv << 
    std::endl << enc_key << 
    std::endl << std::flush;

    // ==== decryption ====

    
    auto data = lib::cipher::C_B64_decode("7a6VTRbw2UXOB0iKos1xecjD79B$RSGij8fB$=-");
    auto key = lib::cipher::C_B64_decode("c6DqrNU5FDxLZtYBeE3h1hBq3mGAmLS9XxJtvc@W5W-===");
    auto tag = lib::cipher::C_B64_decode("xfUTA@8uqoi5sm4@EuFGG--");
    auto iv = lib::cipher::C_B64_decode("HadqQHp8dI37VcEg");

    std::array<byte, 32> key_a; 
    std::array<byte, 16> tag_a; 
    std::array<byte, 12> iv_a; 

    std::copy_n(key.begin(),32,key_a.begin());
    std::copy_n(tag.begin(),16,tag_a.begin());
    std::copy_n(iv.begin(),12,iv_a.begin());

    lib::cipher::AES_256_GCM cipher(key_a, lib::cipher::operations::CIPHER_AES_256_GCM_DECRYPTION);

    cipher.initialize_decrypt(iv_a, tag_a);    
    cipher.update_data(data);

    auto decrypted_data = cipher.decrypt().data;
    auto str_decrypted_data = std::string(decrypted_data.begin(),decrypted_data.end());

    std::cout << str_decrypted_data << std::endl << std::flush;
*/