#pragma once

// ==================================================================
// Marcos
// ==================================================================
#ifdef BUILDING_COMPILER_DLL
    #if defined(_WIN32)
        #define ZELOX_API __declspec(dllexport)
    #else
        #define ZELOX_API __attribute__((visibility("default")))
    #endif
#else
    #if defined(_WIN32)
        #define ZELOX_API __declspec(dllimport)
    #else
        #define ZELOX_API 
    #endif
#endif