# Stack all cpp source code files from app folder
file(GLOB_RECURSE APP_SOURCES
    "*.cpp"
)

# Create the target
add_executable(
    zelox-redirector
    ${APP_SOURCES}
)

# Add include files to executable
target_include_directories(
    zelox-redirector
    PRIVATE
    ../include
    ../libraries
)

target_link_libraries(
    zelox-redirector
    PRIVATE
    ixwebsocket::ixwebsocket OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB pthread
    crypto
)