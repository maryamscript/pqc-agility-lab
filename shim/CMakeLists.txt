cmake_minimum_required(VERSION 3.14)
project(pqc_shim LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(pqc_shim src/pqc_shim.cpp)
target_include_directories(pqc_shim PUBLIC include)
if(MSVC)
  target_compile_options(pqc_shim PRIVATE /W4)
else()
  target_compile_options(pqc_shim PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(pqc_shim_demo src/demo_main.cpp)
target_link_libraries(pqc_shim_demo PRIVATE pqc_shim)

enable_testing()
add_executable(pqc_shim_tests tests/main_test.cpp)
target_link_libraries(pqc_shim_tests PRIVATE pqc_shim)
add_test(NAME pqc_shim_tests COMMAND pqc_shim_tests)
