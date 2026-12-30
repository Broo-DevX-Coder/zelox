# Include gtests package
find_package(GTest REQUIRED)

# Stack all cpp source code files from app folder
file(GLOB_RECURSE APP_SOURCES
    "*.cpp"
)

# Create the target
add_executable(
    zelox-TESTS
    ${APP_SOURCES}
)

# Add include files to executable
target_include_directories(
    zelox-TESTS
    PRIVATE
    ./include
    ../include
    ../libraries
)

# Link target with needed libraries
target_link_libraries(
    zelox-TESTS
    PRIVATE

    # Installed libraries
    OpenSSL::SSL OpenSSL::Crypto 
    ZLIB::ZLIB pthread
    GTest::gtest_main
    PkgConfig::ARGON2
    

    # Local libraries
    zelib
)

include(GoogleTest)
gtest_discover_tests(zelox-TESTS)