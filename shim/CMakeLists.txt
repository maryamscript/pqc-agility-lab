cmake_minimum_required(VERSION 3.16)
project(pqc_shim LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
option(PQC_SHIM_SANITIZE "Build with address and undefined-behaviour sanitizers" OFF)

# ML-KEM first appeared in OpenSSL 3.5.
find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)

if(MSVC)
  add_compile_options(/W4)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()
if(PQC_SHIM_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(pqc_shim src/pqc_shim.cpp src/pq_kem.cpp)
target_include_directories(pqc_shim PUBLIC include)
target_link_libraries(pqc_shim PUBLIC OpenSSL::Crypto Threads::Threads)

add_executable(pqc_shim_demo src/demo_main.cpp)
target_link_libraries(pqc_shim_demo PRIVATE pqc_shim)

# The benchmark uses Linux process and CPU-counter interfaces.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(pqc_bench bench/bench_main.cpp)
  target_link_libraries(pqc_bench PRIVATE OpenSSL::Crypto)
endif()

add_executable(pqc_modes_bench bench/modes_main.cpp)
target_link_libraries(pqc_modes_bench PRIVATE pqc_shim)

enable_testing()
add_executable(pqc_shim_tests tests/main_test.cpp)
target_link_libraries(pqc_shim_tests PRIVATE pqc_shim)
add_test(NAME pqc_shim_tests COMMAND pqc_shim_tests)

# Official NIST known answers. Exit code 77 = the vector file is not there,
# which ctest reports as "Skipped", never as a pass.
add_executable(pqc_acvp_tests tests/acvp_test.cpp)
target_link_libraries(pqc_acvp_tests PRIVATE pqc_shim)
add_test(NAME mlkem768_nist_acvp
         COMMAND pqc_acvp_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/mlkem768_acvp.txt)
set_tests_properties(mlkem768_nist_acvp PROPERTIES SKIP_RETURN_CODE 77)

set(EXAMPLE_POLICY ${CMAKE_CURRENT_SOURCE_DIR}/../examples/config.yaml)
add_test(NAME demo_hybrid COMMAND pqc_shim_demo ${EXAMPLE_POLICY})
add_test(NAME demo_refuses_without_pqc
         COMMAND pqc_shim_demo --simulate-no-pqc ${EXAMPLE_POLICY})
set_tests_properties(demo_refuses_without_pqc PROPERTIES
                     PASS_REGULAR_EXPRESSION "refusing to start")
