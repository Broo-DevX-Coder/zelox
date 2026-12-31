// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "crypto/Argon2.hpp"

// == libs ==
#include <openssl/rand.h>
#include <cstring>

// ==================================================================
// Argon2 Hash
// ==================================================================

ReturnResult<std::string, Argon2_ErrorCodes>
crypto::argon2_hash (
    const bytes_buf& input,
    const bytes_arr<32>& salt
) {
    // Create the salt
    bytes_arr<32> slt;

    // Is there a costume salt, or create random one
    if (salt.is_zero() || salt.empty()){
        int r = RAND_bytes(
            slt.begin(),
            slt.size()
        );

        if (r != 1) {
            return {false, ARGON2_MEMORY_ALLOCATION_ERROR, argon2_error_message(ARGON2_MEMORY_ALLOCATION_ERROR)};
        }
    } else {
        slt = salt;
    }

    // Create the hash buffer
    std::string hash;
    hash.resize(256);

    // Start operation
    Argon2_ErrorCodes result = static_cast<Argon2_ErrorCodes>(argon2id_hash_encoded(
        5,
        65536,
        1,
        input.data(),
        input.size(),
        slt.data(),
        slt.size(),
        64,
        hash.data(),
        hash.size()
    ));

    // C
    if (result == ARGON2_OK) {
        hash.resize(std::strlen(hash.c_str()));
    }

    // Return the result
    return {
        result==ARGON2_OK, 
        result,
        argon2_error_message(result),
        hash
    };
}


// ==================================================================
// Argon2 Verifi
// ==================================================================

ReturnResult<bool, Argon2_ErrorCodes>
crypto::argon2_verifi(
    const std::string& hash,
    const bytes_buf& input
) {
    Argon2_ErrorCodes result = static_cast<Argon2_ErrorCodes>(argon2id_verify(
        hash.data(),
        input.data(),
        input.size()
    ));

    // Return the result
    return {
        result==ARGON2_OK, 
        result,
        argon2_error_message(result),
        result==ARGON2_OK
    };
}