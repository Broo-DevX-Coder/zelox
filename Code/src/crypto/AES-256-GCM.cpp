// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/AES-256-GCM.hpp"
#include "crypto/Base64.hpp"
#include "crypto/HexDigest.hpp"

// == OpenSSl ==
#include <openssl/rand.h>

// ==================================================================
// Constructure
// ==================================================================

crypto::AES_256_GCM::AES_256_GCM(
    const bytes_arr<32>& key,
    crypto::AES_256_GCM_operations operation
) {
    // Set operation
    curent_operation = operation;

    // Initialyze context pointer
    if (!new_context())
        return;

    // Initialyze every thing else key context
    refresh(operation);

    // Initialyze key value
    initialyze_key(key);

    // Initialyze iv when operation is encryption
    if (operation == AES_256_GCM_operations::ENCRIPTION)
        initialyze_iv();
}

// ==================================================================
// Create a new context
// ==================================================================

ReturnResult<bool, crypto::EVP_eType> 
crypto::AES_256_GCM::new_context() {
    // Create a new context
    ctx_ = nullptr;
    ctx_ = Evp_Cipher_Ptr(EVP_CIPHER_CTX_new()); 

    if (!ctx_) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    // Clear stale data/flags so they cannot be used with the blank context
    key_.fill(0x00);
    iv_.fill(0x00);
    tag_.fill(0x00);
    input_len = 0;
    output_len = 0;
    output.clear();
    has_key_ = false;
    has_iv_ = false;
    has_tag_ = false;

    status = EVP_statuses::NOT_READY;
    error = EVP_eType::NO_ERROR;

    return make_evp_error<bool>(EVP_eType::NO_ERROR);
}

// ==================================================================
// Refresh all settings of object
// ==================================================================

ReturnResult<bool, crypto::EVP_eType>
crypto::AES_256_GCM::refresh(
    crypto::AES_256_GCM_operations operation
) {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);

    // Reset context
    int r = EVP_CIPHER_CTX_reset(ctx_.get());
    if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    // reset all vars
    curent_operation = operation;
    key_.fill(0x00);
    iv_.fill(0x00);
    tag_.fill(0x00);
    input_len = 0;
    output_len = 0;
    output.clear();
    has_key_ = false;
    has_iv_ = false;
    has_tag_ = false;

    // Set encription/decription context settings
    if (operation == AES_256_GCM_operations::ENCRIPTION) {
        // Initialyze encryption context
        r = EVP_EncryptInit_ex(ctx_.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr);

    } else {
        // Initialyze decryption context
        r = EVP_DecryptInit_ex(ctx_.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    }

    // return error if failed
    if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    // Change object status
    status = EVP_statuses::NEED_MORE_DATA;
    error = EVP_eType::NO_ERROR;

    need_more_data();
    return make_evp_error<bool>(EVP_eType::NO_ERROR);
}

// ==================================================================
// Initialyze cipher key
// ==================================================================

ReturnResult<bool, crypto::EVP_eType> 
crypto::AES_256_GCM::initialyze_key(const bytes_arr<32>& key) {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bool>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED)
        return make_evp_error<bool>(EVP_eType::FINALIZED_OBJECT);

    int r;
    key_ = key;
    if (curent_operation == AES_256_GCM_operations::ENCRIPTION) {
        r = EVP_EncryptInit_ex(ctx_.get(), nullptr, nullptr, key_.data(), nullptr);
    } else {
        r = EVP_DecryptInit_ex(ctx_.get(), nullptr, nullptr, key_.data(), nullptr);
    }

    // return error if failed
    if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    has_key_ = true;
    need_more_data();
    return make_evp_error<bool>(EVP_eType::NO_ERROR);
}


// ==================================================================
// Initialyze cipher iv (when curent_operation is encryption, replaced by randome input)
// ==================================================================

ReturnResult<bool, crypto::EVP_eType> 
crypto::AES_256_GCM::initialyze_iv(
    const bytes_arr<12>& iv,
    bool force_manual_iv
) {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bool>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED)
        return make_evp_error<bool>(EVP_eType::FINALIZED_OBJECT);

    if (force_manual_iv || curent_operation == AES_256_GCM_operations::DECRIPTION) {
        iv_ = iv;
    } else {
        int r = RAND_bytes(iv_.data(), iv_.size());
        if (r != 1) {
            status = EVP_statuses::ERROR;
            error = EVP_eType::MEMORY_ERROR;
            return make_evp_error<bool>(error);
        }
    }

    // Put iv to Cipher context
    int r;
    if (curent_operation == AES_256_GCM_operations::ENCRIPTION) {
        r = EVP_EncryptInit_ex(ctx_.get(), nullptr, nullptr, nullptr, iv_.data());
    } else {
        r = EVP_DecryptInit_ex(ctx_.get(), nullptr, nullptr, nullptr, iv_.data());
    }

    // return error if failed
    if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    has_iv_ = true;
    need_more_data();
    return make_evp_error<bool>(EVP_eType::NO_ERROR);
}


// ==================================================================
// Initialyze cipher tag (ignored when curent_operation is encryption)
// ==================================================================

ReturnResult<bool, crypto::EVP_eType> 
crypto::AES_256_GCM::initialyze_tag(const bytes_arr<16>& tag) {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bool>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED)
        return make_evp_error<bool>(EVP_eType::FINALIZED_OBJECT);
    else if (curent_operation != AES_256_GCM_operations::DECRIPTION)
        return make_evp_error<bool>(EVP_eType::UNALLOWED_OPERATION);

    // Set tag value
    tag_ = tag;
    int r = EVP_CIPHER_CTX_ctrl(
        ctx_.get(),
        EVP_CTRL_GCM_SET_TAG,
        tag_.size(),
        const_cast<byte*>(tag_.data())
    );

    // return error if failed
    if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    has_tag_ = true;
    need_more_data();
    return make_evp_error<bool>(EVP_eType::NO_ERROR);
}



// ==================================================================
// update data buffer by bytes buffer
// ==================================================================

ReturnResult<bool, crypto::EVP_eType> 
crypto::AES_256_GCM::update_data(
    const bytes_buf& data
) {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bool>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED)
        return make_evp_error<bool>(EVP_eType::FINALIZED_OBJECT);
    else if (data.size() == 0)
        return make_evp_error<bool>(EVP_eType::NO_DATA_TO_WORK);
    else if (need_more_data())
        return make_evp_error<bool>(needed_setting());

    // Update output's info
    input_len += data.size();
    output.resize(input_len + 32);
    int outlen = 0;

    // Update data
    int r;
    if (curent_operation == AES_256_GCM_operations::ENCRIPTION) {
        r = EVP_EncryptUpdate(
            ctx_.get(),
            output.data() + output_len,
            &outlen,
            data.data(),
            data.size()
        );
    } else {
        r = EVP_DecryptUpdate(
            ctx_.get(),
            output.data() + output_len,
            &outlen,
            data.data(),
            data.size()
        );
    }

    output_len += outlen;

    // return error if failed
    if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }
    return make_evp_error<bool>(EVP_eType::NO_ERROR);
}

// ==================================================================
// finalyze encryption and get data
// ==================================================================

[[nodiscard]]
ReturnResult<crypto::AES_256_GCM_Encryption_out, crypto::EVP_eType> 
crypto::AES_256_GCM::encrypt() {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<AES_256_GCM_Encryption_out>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<AES_256_GCM_Encryption_out>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED)
        return make_evp_error<AES_256_GCM_Encryption_out>(EVP_eType::FINALIZED_OBJECT);
    else if (curent_operation != AES_256_GCM_operations::ENCRIPTION)
        return make_evp_error<AES_256_GCM_Encryption_out>(EVP_eType::UNALLOWED_OPERATION);
    else if (need_more_data())
        return make_evp_error<AES_256_GCM_Encryption_out>(needed_setting());
    
    int out = 0;

    int out_r = EVP_EncryptFinal_ex(
        ctx_.get(),
        output.data() + output_len,
        &out
    );
    int r = EVP_CIPHER_CTX_ctrl(
        ctx_.get(),
        EVP_CTRL_GCM_GET_TAG,
        16,
        tag_.data()
    );

    if (out_r != 1) {
        status = EVP_statuses::FINALYZED;
        error = EVP_eType::ENCRIPTION_ERROR;
        return make_evp_error<AES_256_GCM_Encryption_out>(error);
    } else if (r != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::UNKNOWN;
        return make_evp_error<AES_256_GCM_Encryption_out>(error);
    }

    output_len += out;
    output.resize(output_len);

    status = EVP_statuses::FINALYZED;

    auto tag_b64 = B64_encode(bytes_buf(tag_));
    auto iv_b64 = B64_encode(bytes_buf(iv_));
    auto data_b64 = B64_encode(output);

    auto res = AES_256_GCM_Encryption_out({
        tag_,
        iv_,
        output,
        tag_b64.value,
        iv_b64.value,
        data_b64.value,
        crypto::hex_digest(bytes_buf(tag_)).value,
        crypto::hex_digest(bytes_buf(iv_)).value,
        crypto::hex_digest(output).value,
        output_len
    });

    if ((!tag_b64 || !iv_b64 || !data_b64) && input_len != 0){
        std::string msg;
        if (!tag_b64) msg = tag_b64.message;
        if (!iv_b64) msg = iv_b64.message;
        if (!data_b64) msg = data_b64.message;
        return {false, EVP_eType::B64_ERROR, "B64 error: "+msg, res};
    } else
        return {true, EVP_eType::NO_ERROR, "", res};
}

// ==================================================================
// finalyze encryption and get data
// ==================================================================

[[nodiscard]]
ReturnResult<crypto::AES_256_GCM_Decryption_out, crypto::EVP_eType> 
crypto::AES_256_GCM::decrypt() {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<AES_256_GCM_Decryption_out>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<AES_256_GCM_Decryption_out>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED)
        return make_evp_error<AES_256_GCM_Decryption_out>(EVP_eType::FINALIZED_OBJECT);
    else if (curent_operation != AES_256_GCM_operations::DECRIPTION)
        return make_evp_error<AES_256_GCM_Decryption_out>(EVP_eType::UNALLOWED_OPERATION);
    else if (need_more_data())
        return make_evp_error<AES_256_GCM_Decryption_out>(needed_setting());

    int out = 0;

    int out_r = EVP_DecryptFinal_ex(
        ctx_.get(),
        output.data() + output_len,
        &out
    );

    if (out_r != 1) {
        status = EVP_statuses::FINALYZED;
        error = EVP_eType::ENCRIPTION_ERROR;
        return make_evp_error<AES_256_GCM_Decryption_out>(error);
    }

    output_len += out;
    output.resize(output_len);

    int r = EVP_CIPHER_CTX_ctrl(
        ctx_.get(),
        EVP_CTRL_GCM_GET_TAG,
        16,
        tag_.data()
    );

    status = EVP_statuses::FINALYZED;

    auto data_b64 = B64_encode(output);

    auto res = AES_256_GCM_Decryption_out({
        output,
        tag_,
        data_b64.value,
        B64_encode(bytes_buf(tag_)).value,
        crypto::hex_digest(output).value,
        crypto::hex_digest(bytes_buf(tag_)).value,
        output_len
    });

    if (!data_b64 && input_len != 0)
        return {false, EVP_eType::B64_ERROR, "B64 error: "+data_b64.message,res};
    else
        return {true,EVP_eType::NO_ERROR,"",res};
}