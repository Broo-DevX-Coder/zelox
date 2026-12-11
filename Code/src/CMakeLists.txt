# =======================================================================
# Create a DLL or shared object
# =======================================================================
function(create_module NAME FOLDER)

    # Engine implementation and its internal/public declarations all remain
    # under the project source tree and include/ respectively.
    file(GLOB_RECURSE SOURCES
        ${FOLDER}/*.cpp
        ${PROJECT_SOURCE_DIR}/include/*.hpp
    )

    add_library(${NAME} SHARED ${SOURCES}) 

    # Link include directories to the target
    target_include_directories(${NAME} PRIVATE
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/libraries>
    )

    # Define macro BUILDING_COMPILER_DLL inside target
    target_compile_definitions(${NAME} PRIVATE
        BUILDING_COMPILER_DLL
    )

    # Set symbols visisblity in header
    set_target_properties(${NAME} PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )

endfunction()

# =======================================================================
# Creaet shared libraries
# =======================================================================

create_module(crypto ${CMAKE_CURRENT_SOURCE_DIR}/crypto)

# =======================================================================
# Shared libraries settings
# =======================================================================

#target_compile_definitions(valtcommand PRIVATE FMT_HEADER_ONLY)