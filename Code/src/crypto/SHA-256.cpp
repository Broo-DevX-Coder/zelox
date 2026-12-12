// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/SHA-256.hpp"
#include "crypto/Base64.hpp"

// == lib ==
#include <sstream>
#include <iomanip>


// ==================================================================
// Helpers
// ==================================================================
namespace {

    /// @brief A function to create error for SHA256 functions
    /// @tparam returnT The return type of function
    /// @param error The error code from enum of errors
    /// @return A full error struct ready to return directelly
    template<typename returnT>
    ReturnResult<returnT,crypto::SHA256_eType> 
    make_error(crypto::SHA256_eType error) {
        switch (error) {
        
        case crypto::SHA256_eType::MEMORY_ERROR:
            return {false,crypto::SHA256_eType::MEMORY_ERROR,"Unknown memory error"};

        case crypto::SHA256_eType::NO_DATA_TO_WORK:
            return {false,crypto::SHA256_eType::NO_DATA_TO_WORK,"Data entred are null"};

        case crypto::SHA256_eType::FINALIZED_OBJECT:
            return {false,crypto::SHA256_eType::FINALIZED_OBJECT,"The object of SHA256 is aleready finalized"};
        
        case crypto::SHA256_eType::UNREADY_DATA:
            return {false,crypto::SHA256_eType::UNREADY_DATA,"Hash data are not ready yet, finalyze object first"};

        case crypto::SHA256_eType::NOT_READY_OBJECT:
            return {false,crypto::SHA256_eType::NOT_READY_OBJECT,"The object of SHA256 is not ready yet"};

        case crypto::SHA256_eType::B64_ERROR:
            return {false,crypto::SHA256_eType::B64_ERROR,"Error from base64"};

        case crypto::SHA256_eType::UNKNOWN:
            return {false,crypto::SHA256_eType::UNKNOWN,"Unknown error"};
            
        case crypto::SHA256_eType::NO_ERROR:
            return {true,crypto::SHA256_eType::NO_ERROR};
        
        default: return {true,crypto::SHA256_eType::NO_ERROR};
        }
    }
}



// ==================================================================
// SHA-256 functions
// ==================================================================

// Constructure
crypto::SHA_256::SHA_256() {
    hash.resize(32);
    ctx_ =  Sha256_MvpPtr(EVP_MD_CTX_new());
    if (!ctx_) {
        status = SHA256_status::ERROR;
        error = SHA256_eType::MEMORY_ERROR;
        return;
    } 

    initialyze();
}

// Initialyze context
ReturnResult<bool ,crypto::SHA256_eType>
crypto::SHA_256::initialyze() {
    if (status == SHA256_status::ERROR) 
        return make_error<bool>(error);

    int re = EVP_DigestInit_ex(
        ctx_.get(),
        EVP_sha256(),
        nullptr
    );

    if (re != 1) {
        status = SHA256_status::ERROR;
        error = SHA256_eType::MEMORY_ERROR;
        return make_error<bool>(error);
    } else {
        hash_len = 0;
        hash.assign(32,0);
        status = SHA256_status::READY_TO_DATA;
        error = SHA256_eType::NO_ERROR;
        return make_error<bool>(error);
    }
}

// Update data via bytesbuffer
ReturnResult<bool, crypto::SHA256_eType> 
crypto::SHA_256::update_data(
    const bytes_buf& data
) {
    if (status == SHA256_status::ERROR)
        return make_error<bool>(error);
    else if (status == SHA256_status::NOT_READY)
        return make_error<bool>(SHA256_eType::NOT_READY_OBJECT);
    else if (data.empty()) 
        return make_error<bool>(SHA256_eType::NO_DATA_TO_WORK);
    else if (status == SHA256_status::FINALYZED) 
        return make_error<bool>(SHA256_eType::FINALIZED_OBJECT);


    int i = EVP_DigestUpdate(
        ctx_.get(),
        data.data(),
        data.size()
    );

    return make_error<bool>(i==1?SHA256_eType::NO_ERROR: SHA256_eType::UNKNOWN);
}

// Update data via string
ReturnResult<bool, crypto::SHA256_eType> 
crypto::SHA_256::update_via_str(
    const std::string& data
) {
    if (status == SHA256_status::ERROR)
        return make_error<bool>(error);
    else if (status == SHA256_status::NOT_READY)
        return make_error<bool>(SHA256_eType::NOT_READY_OBJECT);
    else if (data.empty()) 
        return make_error<bool>(SHA256_eType::NO_DATA_TO_WORK);
    else if (status == SHA256_status::FINALYZED) 
        return make_error<bool>(SHA256_eType::FINALIZED_OBJECT);

    int i = EVP_DigestUpdate(
        ctx_.get(),
        data.data(),
        data.size()
    );

    return make_error<bool>(i==1?SHA256_eType::NO_ERROR: SHA256_eType::UNKNOWN);
}

// Finalyze 
ReturnResult<bool, crypto::SHA256_eType>  
crypto::SHA_256::finalyze() {

    if (status == SHA256_status::ERROR)
        return make_error<bool>(error);
    else if (status == SHA256_status::NOT_READY)
        return make_error<bool>(SHA256_eType::NOT_READY_OBJECT);
    else if (status == SHA256_status::FINALYZED) 
        return make_error<bool>(SHA256_eType::FINALIZED_OBJECT);
    
    int i = EVP_DigestFinal_ex(
        ctx_.get(),
        hash.data(),
        &hash_len
    );

    if (i == 1) status = SHA256_status::FINALYZED;
    return make_error<bool>(i==1?SHA256_eType::NO_ERROR: SHA256_eType::UNKNOWN);
}

// Get bytes buffer
[[nodiscard]]
ReturnResult<bytes_buf, crypto::SHA256_eType>
crypto::SHA_256::get_bytes() {

    if (status == SHA256_status::ERROR)
        return make_error<bytes_buf>(error);
    else if (status == SHA256_status::NOT_READY)
        return make_error<bytes_buf>(SHA256_eType::NOT_READY_OBJECT);
    else if (status == SHA256_status::READY_TO_DATA)
        return make_error<bytes_buf>(SHA256_eType::UNREADY_DATA);

    return {true,SHA256_eType::NO_ERROR,"",hash};
}

// Get hix degest
[[nodiscard]]
ReturnResult<std::string, crypto::SHA256_eType>
crypto::SHA_256::get_hex() {

    if (status == SHA256_status::ERROR)
        return make_error<std::string>(error);
    else if (status == SHA256_status::NOT_READY)
        return make_error<std::string>(SHA256_eType::NOT_READY_OBJECT);
    else if (status == SHA256_status::READY_TO_DATA)
        return make_error<std::string>(SHA256_eType::UNREADY_DATA);


    std::stringstream ss;
    for (int i=0;i<hash_len;i++) {
        ss << std::hex
           << std::setw(2)
           << std::setfill('0')
           << static_cast<int>(hash[i]);
    }

    return {true,SHA256_eType::NO_ERROR,"",ss.str()};
}

// Get basic base64 format hash
[[nodiscard]]
ReturnResult<std::string, crypto::SHA256_eType> 
crypto::SHA_256::get_base64() {

    if (status == SHA256_status::ERROR)
        return make_error<std::string>(error);
    else if (status == SHA256_status::NOT_READY)
        return make_error<std::string>(SHA256_eType::NOT_READY_OBJECT);
    else if (status == SHA256_status::READY_TO_DATA)
        return make_error<std::string>(SHA256_eType::UNREADY_DATA);

    auto b64_data = crypto::B64_encode(hash);
    return {
        b64_data.success,
        b64_data?SHA256_eType::NO_ERROR: SHA256_eType::B64_ERROR,
        b64_data.message,
        b64_data.value
    };
}