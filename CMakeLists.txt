cmake_minimum_required(VERSION 3.16)
project(filevault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Werror)

include(CTest)
enable_testing()

add_library(fvault_core STATIC
    src/secure_memory.cpp
    src/process_runner.cpp
    src/mount_inspector.cpp
    src/gocryptfs_backend.cpp
    src/vault_manager.cpp
)
target_include_directories(fvault_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(fvault_core PUBLIC cxx_std_17)

add_executable(fvault
    src/main.cpp
)
target_link_libraries(fvault PRIVATE fvault_core)

add_executable(test_m1_modules
    tests/test_m1_modules.cpp
)
target_link_libraries(test_m1_modules PRIVATE fvault_core)
add_test(NAME test_m1_modules COMMAND test_m1_modules)

add_executable(test_vault_manager
    tests/test_vault_manager.cpp
)
target_link_libraries(test_vault_manager PRIVATE fvault_core)
add_test(NAME test_vault_manager COMMAND test_vault_manager)
