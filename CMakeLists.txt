cmake_minimum_required(VERSION 3.16)

project(PFMPSI_OpenScience_Artifact LANGUAGES CXX)

# ============================================================
# C++ standard
# ============================================================
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# ============================================================
# Compiler options
# ============================================================
add_compile_options(
    -O3
    -Wall
    -Wextra
    -Wno-unused-parameter
)

# ============================================================
# Dependencies
# ============================================================
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(OpenMP)
find_package(libOTe REQUIRED)

# ------------------------------------------------------------
# NTL
# Your project contains an NTL directory, but NTL is usually
# linked as an installed library. The following paths support
# both local and system installations.
# ------------------------------------------------------------
find_path(NTL_INCLUDE_DIR
    NAMES NTL/GF2E.h
    PATHS
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/NTL/include
        /usr/local/include
        /usr/include
)

find_library(NTL_LIBRARY
    NAMES ntl libntl
    PATHS
        ${CMAKE_SOURCE_DIR}/NTL/lib
        ${CMAKE_SOURCE_DIR}/NTL/src
        /usr/local/lib
        /usr/lib
        /usr/lib/x86_64-linux-gnu
)

if(NOT NTL_INCLUDE_DIR OR NOT NTL_LIBRARY)
    message(FATAL_ERROR
        "NTL not found. Please install NTL, or make sure NTL/GF2E.h and libntl are visible."
    )
endif()

message(STATUS "Found NTL include: ${NTL_INCLUDE_DIR}")
message(STATUS "Found NTL library: ${NTL_LIBRARY}")

# ------------------------------------------------------------
# GMP / GMPXX
# NTL normally depends on GMP.
# ------------------------------------------------------------
find_library(GMP_LIBRARY
    NAMES gmp
    PATHS /usr/local/lib /usr/lib /usr/lib/x86_64-linux-gnu
)

find_library(GMPXX_LIBRARY
    NAMES gmpxx
    PATHS /usr/local/lib /usr/lib /usr/lib/x86_64-linux-gnu
)

if(NOT GMP_LIBRARY OR NOT GMPXX_LIBRARY)
    message(FATAL_ERROR "GMP/GMPXX not found. Please install libgmp-dev.")
endif()

message(STATUS "Found GMP: ${GMP_LIBRARY}")
message(STATUS "Found GMPXX: ${GMPXX_LIBRARY}")

# ============================================================
# Include directories
# ============================================================
include_directories(
    ${CMAKE_SOURCE_DIR}
    ${NTL_INCLUDE_DIR}
)

# ============================================================
# OKVS / PaXoS backend
# Files:
#   ObliviousDictionary.cpp
#   ObliviousDictionary.h
#   gf2e_mat_solve.h
#   Hasher.h
# ============================================================
add_library(okvs_backend STATIC
    ObliviousDictionary.cpp
)

target_link_libraries(okvs_backend
    PUBLIC
        ${NTL_LIBRARY}
        ${GMPXX_LIBRARY}
        ${GMP_LIBRARY}
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

if(OpenMP_CXX_FOUND)
    target_link_libraries(okvs_backend PUBLIC OpenMP::OpenMP_CXX)
endif()

# ============================================================
# Dataset generator
# File:
#   generateRandomData.cpp
# ============================================================
add_executable(generateRandomData
    generateRandomData.cpp
)

target_link_libraries(generateRandomData
    PRIVATE
        Threads::Threads
        OpenSSL::Crypto
)

# ============================================================
# Main PF-MPSI executable
# File:
#   pf_mpsi.cpp
# ============================================================
add_executable(pf_mpsi
    pf_mpsi.cpp
)

target_link_libraries(pf_mpsi
    PRIVATE
        okvs_backend
        ${NTL_LIBRARY}
        ${GMPXX_LIBRARY}
        ${GMP_LIBRARY}
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

if(OpenMP_CXX_FOUND)
    target_link_libraries(pf_mpsi PRIVATE OpenMP::OpenMP_CXX)
endif()

# ============================================================
# Revised multi-party protocol prototype
# Implements separate m_F/m_R parameters and the revised MLE tag flow.
# Malicious-secure SoftSpokenOT-4 is provided by libOTe; the binary error-correcting code remains modelled.
# ============================================================
add_executable(pf_mpsi_majorrevision
    pf_mpsi_mul.cpp
)

target_link_libraries(pf_mpsi_majorrevision
    PRIVATE
        Threads::Threads
        oc::libOTe
)

set_property(TARGET pf_mpsi_majorrevision PROPERTY CXX_STANDARD 17)

if(OpenMP_CXX_FOUND)
    target_link_libraries(pf_mpsi_majorrevision PRIVATE OpenMP::OpenMP_CXX)
endif()

# ============================================================
# Build and run hints
# ============================================================
message(STATUS "")
message(STATUS "Build commands:")
message(STATUS "  mkdir -p build")
message(STATUS "  cd build")
message(STATUS "  cmake .. -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=../third_party/libOTe-install")
message(STATUS "  cmake --build . -j")
message(STATUS "")
message(STATUS "Run examples:")
message(STATUS "  ./generateRandomData 1048576 0.25 128")
message(STATUS "  ./pf_mpsi")
message(STATUS "  ./pf_mpsi_majorrevision")
message(STATUS "Install the pinned libOTe dependency with: bash ./setup_libote.sh")
message(STATUS "")
