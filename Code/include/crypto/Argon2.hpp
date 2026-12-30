#pragma once
#include <global_api.hpp>

// ==================================================================
// Include nessary headers
// ==================================================================

// == Local ==
#include "global.hpp"

// == Lib ==
#include <argon2.h>

// ==================================================================
// Namespace
// ==================================================================

/// @brief All crypto, encoding and hashing functions
namespace crypto
{
    /// @brief Argon2 hashing Algorithm wrapper function, used for hashing the passwords and secreat informations
    /// @param input vector of unsigned chars
    /// @return Argon2_result struct
    ZELOX_API ReturnResult<std::string, Argon2_ErrorCodes> argon2_hash(const bytes_buf& input, const bytes_arr<32>& salt=bytes_arr<32>{});

    /// @brief Verifi if the input is true or false
    /// @param hash The hashed message
    /// @param input The real data
    /// @return Verification result
    ZELOX_API ReturnResult<bool, Argon2_ErrorCodes> argon2_verifi(const std::string& hash, const bytes_buf& input);   
}