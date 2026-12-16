cmake_minimum_required(VERSION 3.16)
project(ecogrid_edge_rtu VERSION 2.0.0 LANGUAGES CXX)

# EcoGrid Sentinel v2.0 - Course 1 edge RTU. Zero third-party dependencies (self-contained AES-256-GCM).
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Threads REQUIRED)

# v2.1 release guard: the published demo AES keys are compiled in ONLY in dev mode (classroom default).
#   cmake -S 1_edge-cpp -B build-release -DECOGRID_DEV_MODE=OFF   -> no key material in the binary;
#   sector_sim then refuses to start without ECOGRID_UPLINK_KEY_HEX / ECOGRID_DOWNLINK_KEY_HEX.
option(ECOGRID_DEV_MODE "Embed the published demo AES keys (classroom/lab builds only)" ON)
if(ECOGRID_DEV_MODE)
  add_compile_definitions(ECOGRID_DEV_MODE=1)
endif()

if(MSVC)
  add_compile_options(/W4 /permissive-)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

add_executable(sector_sim src/sector_sim.cpp)
target_include_directories(sector_sim PRIVATE include)
target_link_libraries(sector_sim PRIVATE Threads::Threads)

add_executable(test_vectors_cpp src/test_vectors_cpp.cpp)
target_include_directories(test_vectors_cpp PRIVATE include)

if(WIN32)
  target_link_libraries(sector_sim PRIVATE ws2_32)
  if(MINGW)
    # single self-contained .exe: no libstdc++/libgcc DLLs needed next to it
    target_link_options(sector_sim PRIVATE -static)
    target_link_options(test_vectors_cpp PRIVATE -static)
  endif()
endif()

enable_testing()
add_test(NAME golden_vectors COMMAND test_vectors_cpp ${CMAKE_CURRENT_SOURCE_DIR}/../shared/test_vectors.json)
add_test(NAME rtu_self_test COMMAND sector_sim --self-test)
