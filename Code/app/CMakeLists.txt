# Stack all cpp source code files from app folder
file(GLOB_RECURSE APP_SOURCES
    "*.cpp"
)

# Create the target
add_executable(
    zelox
    ${APP_SOURCES}
)

# Add include files to executable
target_include_directories(
    zelox
    PRIVATE
    ../include
    ../libraries
)

target_link_libraries(
    zelox
    PRIVATE

    # Installed libraries
    OpenSSL::SSL OpenSSL::Crypto 
    ZLIB::ZLIB pthread
    PkgConfig::ARGON2

    # Local libraries
    zelib
)