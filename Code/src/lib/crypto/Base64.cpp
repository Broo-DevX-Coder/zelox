// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/Base64.hpp"

// == lib ==
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>

// ==================================================================
// helpers
// ==================================================================
namespace {

/// @brief Unique pointer that deletes and free memory of OpenSSL when the pointer out the scope
using BioPtr = std::unique_ptr<BIO, decltype([](BIO* ptr){ BIO_free_all(ptr); })>;

/// @brief Make a error from just the B64_eType type
/// @tparam returnT the returned value type
/// @param error B64_eType error
/// @return The full return type for every function
template<typename returnT>
ReturnResult<returnT, crypto::B64_eType>
make_error(crypto::B64_eType error) {
    switch (error) {
    case crypto::B64_eType::INVALID_B64_FORMAT:
        return {false,crypto::B64_eType::INVALID_B64_FORMAT,"Invalide Base64 format"};
    
    case crypto::B64_eType::MEMORY_ERROR:
        return {false,crypto::B64_eType::MEMORY_ERROR,"Unknown error in memory"};

    case crypto::B64_eType::NO_DATA_TO_WORK:
        return {false,crypto::B64_eType::NO_DATA_TO_WORK,"Data entred are null"};
        
    case crypto::B64_eType::NO_ERROR:
        return {true,crypto::B64_eType::NO_ERROR};
    
    default: return {false,crypto::B64_eType::UNKNOWN,"Unknown error"};
    }
}

// Base64 char value
int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// Is the Base64 correct
bool is_strict_base64(const std::string_view& input) {
    const size_t n = input.size();
    if (n == 0 || (n % 4) != 0)
        return false;

    size_t pad = 0;
    if (input[n - 1] == '=') {
        pad = 1;
        if (input[n - 2] == '=')
            pad = 2;
    }

    const size_t data_end = n - pad;
    for (size_t i = 0; i < data_end; ++i) {
        if (b64_val(input[i]) < 0)
            return false;
    }

    // Reject non-zero unused trailing bits
    if (pad == 2 && (b64_val(input[data_end - 1]) & 0x0F) != 0)
        return false;
    if (pad == 1 && (b64_val(input[data_end - 1]) & 0x03) != 0)
        return false;

    return true;
}

}


// ==================================================================
// Base64 Encode
// ==================================================================

ReturnResult<std::string,crypto::B64_eType>
crypto::B64_encode (
    const bytes_buf& input
) {
    // Verifi inputs
    if(input.empty())
        return make_error<std::string>(B64_eType::NO_DATA_TO_WORK);

    // Create b64 bio pointer
    BioPtr b64(BIO_new(BIO_f_base64()));

    // Create memory buffer
    BioPtr mem(BIO_new(BIO_s_mem()));

    if (!b64 || !mem)
        return make_error<std::string>(B64_eType::MEMORY_ERROR);

    // Link BIO pointers
    auto memptr = mem.get();
    BIO_push(b64.get(), mem.release());

    // Set base64 flag
    BIO_set_flags(b64.get(), BIO_FLAGS_BASE64_NO_NL);

    // Write data
    size_t written;
    BIO_write_ex(b64.get(), input.data(), input.size(), &written);

    if (written <= 0) {
        return make_error<std::string>(B64_eType::UNKNOWN);
    }

    // flush data
    BIO_flush(b64.get());

    // Get mem pointer
    BUF_MEM* buffer = nullptr;
    if (BIO_get_mem_ptr(memptr, &buffer) <= 0 || !buffer || !buffer->data)
        return make_error<std::string>(B64_eType::UNKNOWN);

    // Get data
    std::string result(
        buffer->data,
        buffer->length
    );

    // Return result
    return {true, B64_eType::NO_ERROR, "", result};
}


// ==================================================================
// Base64 Decode
// ==================================================================

ReturnResult<bytes_buf,crypto::B64_eType>
crypto::B64_decode(
    const std::string& input
) {
    // Verifi inputs
    if(input.empty())
        return make_error<bytes_buf>(B64_eType::NO_DATA_TO_WORK);

    // Verifi if base64 format
    if(!is_strict_base64(input))
        return make_error<bytes_buf>(B64_eType::INVALID_B64_FORMAT);

    // Create b64 bio pointer
    BioPtr b64(BIO_new(BIO_f_base64()));

    // Create memory buffer
    BioPtr mem(BIO_new_mem_buf(
        input.data(),
        input.size()
    ));

    // Link BIO pointers
    auto memptr = mem.get();
    BIO_push(b64.get(), mem.release());

    // Set base64 flag
    BIO_set_flags(b64.get(),BIO_FLAGS_BASE64_NO_NL);

    // Create result buffer
    bytes_buf result(input.size());

    // read the result
    size_t result_lenth;
    BIO_read_ex(
        b64.get(),
        result.data(),
        result.size(),
        &result_lenth
    );

    if (result_lenth == 0) {
        return make_error<bytes_buf>(B64_eType::INVALID_B64_FORMAT);
    } else if (result_lenth < 0) {
        return make_error<bytes_buf>(B64_eType::UNKNOWN);
    }

    // Resize the result buffer to correct size
    result.resize(result_lenth);

    // Return resul
    return {true, B64_eType::NO_ERROR, "", result};
}

// ==================================================================
// Global Base64 encode
// ==================================================================

std::string
global::bytes_to_b64(const byte* b_, size_t s_) {
    return crypto::B64_encode(bytes_buf(b_,b_+s_)).value;
}