# Set Local Vars of versions
set(ToolVersion 0.0.1)
set(ToolSOVersion 1)

# Base settings for the project
cmake_minimum_required(VERSION 3.20)
project(zelox LANGUAGES CXX VERSION ${ToolVersion})

# C++ Standard settings
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Set output directories for binaries
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# Set RPATH
if(APPLE)
    set(CMAKE_BUILD_RPATH "@loader_path;@loader_path/../lib")
    set(CMAKE_INSTALL_RPATH "@loader_path;@loader_path/../lib")
elseif(UNIX) 
    set(CMAKE_BUILD_RPATH "$ORIGIN;$ORIGIN/../lib")
    set(CMAKE_INSTALL_RPATH "$ORIGIN;$ORIGIN/../lib")
endif()

# Initialize UTF-8 flag on MSVC
if(MSVC)
    add_compile_options(/utf-8)
endif()

# Enable compile commands for IDEs
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ASan and UBSan in Debug mode
if(CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
    enable_testing()
endif()

# Find required packages
find_package(ixwebsocket REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(ARGON2 REQUIRED IMPORTED_TARGET libargon2)

# target_link_libraries(your_target_name PRIVATE ixwebsocket::ixwebsocket OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB pthread)

# Add Directories for files
add_subdirectory(src)
add_subdirectory(app)

# Add tests
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_subdirectory(TESTS)
endif()