// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/SHA-256.hpp"
#include "crypto/Base64.hpp"

// == Libs ==
#include <iomanip>

// ==================================================================
// Constructure
// ==================================================================

crypto::SHA_256::SHA_256() {
    // Create a new context
    if (!new_context())
        return;
    
    // Initialyze the context
    refresh();
}

// ==================================================================
// Initialyze context
// ==================================================================

ReturnResult<bool ,crypto::EVP_eType>
crypto::SHA_256::new_context() {
    ctx_ =  EvpMD_Ptr(EVP_MD_CTX_new());
    if (!ctx_) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    }

    hash.resize(32);
    hash.fill(0x00);
    hash_len = 0;
    hash.assign(32,0);

    status = EVP_statuses::NOT_READY;
    error = EVP_eType::NO_ERROR;
    return make_evp_error<bool>(error);
}

// ==================================================================
// Refresh the curent context
// ==================================================================

ReturnResult<bool ,crypto::EVP_eType>
crypto::SHA_256::refresh() {
    if (error != EVP_eType::NO_ERROR)
        return make_evp_error<bool>(error);

    hash.resize(32);
    hash.fill(0x00);
    hash_len = 0;
    hash.assign(32,0);

    // refresh the curent context data
    int re = EVP_DigestInit_ex(
        ctx_.get(),
        EVP_sha256(),
        nullptr
    );

    // Return result of refresh
    if (re != 1) {
        status = EVP_statuses::ERROR;
        error = EVP_eType::MEMORY_ERROR;
        return make_evp_error<bool>(error);
    } else {
        status = EVP_statuses::READY_TO_DATA;
        error = EVP_eType::NO_ERROR;
        return make_evp_error<bool>(error);
    }
}

// ==================================================================
// Update data via bytesbuffer
// ==================================================================

ReturnResult<bool, crypto::EVP_eType> 
crypto::SHA_256::update_data(
    const bytes_buf& data
) {
    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bool>(EVP_eType::NOT_READY_OBJECT);
    else if (data.empty()) 
        return make_evp_error<bool>(EVP_eType::NO_DATA_TO_WORK);
    else if (status == EVP_statuses::FINALYZED) 
        return make_evp_error<bool>(EVP_eType::FINALIZED_OBJECT);


    int i = EVP_DigestUpdate(
        ctx_.get(),
        data.data(),
        data.size()
    );

    return make_evp_error<bool>(i==1?EVP_eType::NO_ERROR: EVP_eType::UNKNOWN);
}

// ==================================================================
// Finalyze 
// ==================================================================

ReturnResult<bool, crypto::EVP_eType>  
crypto::SHA_256::finalyze() {

    if (status == EVP_statuses::ERROR)
        return make_evp_error<bool>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bool>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::FINALYZED) 
        return make_evp_error<bool>(EVP_eType::FINALIZED_OBJECT);
    
    int i = EVP_DigestFinal_ex(
        ctx_.get(),
        hash.data(),
        &hash_len
    );

    if (i == 1) status = EVP_statuses::FINALYZED;
    return make_evp_error<bool>(i==1?EVP_eType::NO_ERROR: EVP_eType::UNKNOWN);
}

// ==================================================================
// Get bytes buffer
// ==================================================================

[[nodiscard]]
ReturnResult<bytes_buf, crypto::EVP_eType>
crypto::SHA_256::get_bytes() {

    if (status == EVP_statuses::ERROR)
        return make_evp_error<bytes_buf>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<bytes_buf>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::READY_TO_DATA)
        return make_evp_error<bytes_buf>(EVP_eType::UNREADY_DATA);

    return {true,EVP_eType::NO_ERROR,"",hash};
}

// ==================================================================
// Get hix degest
// ==================================================================

[[nodiscard]]
ReturnResult<std::string, crypto::EVP_eType>
crypto::SHA_256::get_hex() {

    if (status == EVP_statuses::ERROR)
        return make_evp_error<std::string>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<std::string>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::READY_TO_DATA)
        return make_evp_error<std::string>(EVP_eType::UNREADY_DATA);


    std::stringstream ss;
    for (int i=0;i<hash_len;i++) {
        ss << std::hex
           << std::setw(2)
           << std::setfill('0')
           << static_cast<int>(hash[i]);
    }

    return {true,EVP_eType::NO_ERROR,"",ss.str()};
}

// ==================================================================
// Get basic base64 format hash
// ==================================================================

[[nodiscard]]
ReturnResult<std::string, crypto::EVP_eType> 
crypto::SHA_256::get_base64() {

    if (status == EVP_statuses::ERROR)
        return make_evp_error<std::string>(error);
    else if (status == EVP_statuses::NOT_READY)
        return make_evp_error<std::string>(EVP_eType::NOT_READY_OBJECT);
    else if (status == EVP_statuses::READY_TO_DATA)
        return make_evp_error<std::string>(EVP_eType::UNREADY_DATA);

    auto b64_data = crypto::B64_encode(hash);
    return {
        b64_data.success,
        b64_data?EVP_eType::NO_ERROR: EVP_eType::B64_ERROR,
        b64_data.message,
        b64_data.value
    };
}