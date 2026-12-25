cmake_minimum_required(VERSION 3.16)
project(filevault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Werror)

include(CTest)
enable_testing()

# Library and executable targets will be added in M1-M3.
# Unit tests will be registered with add_test() in M4.
