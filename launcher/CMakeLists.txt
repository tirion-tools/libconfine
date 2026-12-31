# The generic helper launcher library: policy schema (helper_policy.h), cross-platform linear handle &
# log-pump policy headers (handles.h, log_pump_policy.h -> confine_handles), and the Linux backend (linux/):
# the invocation contract, the descriptor-only box, the one-directory box and the dynamic-binary box.
# Links libseccomp (dynamic, LGPL-2.1) on Linux. Consumers add_subdirectory() this directory; built on its own
# it also builds and registers the unit tests with strict warnings as errors (tools/gate.sh launcher).
cmake_minimum_required(VERSION 3.25)
project(confine_launcher LANGUAGES CXX)

# Cross-platform header-only target for linear handle ownership (handles.h) and log-pump policy (log_pump_policy.h).
add_library(confine_handles INTERFACE)
target_include_directories(confine_handles INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(confine_handles INTERFACE cxx_std_20)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(LIBSECCOMP REQUIRED IMPORTED_TARGET libseccomp>=2.5)

  add_library(confine_launcher STATIC
    linux/box.cc
    linux/contract.cc
    linux/directory_box.cc
    linux/dynamic_box.cc
    linux/oneshot_box.cc)
  target_include_directories(confine_launcher PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_compile_features(confine_launcher PUBLIC cxx_std_20)
  target_link_libraries(confine_launcher PUBLIC PkgConfig::LIBSECCOMP confine_handles)
endif()

if(PROJECT_IS_TOP_LEVEL)
  set(_strict -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion -Werror)
  enable_testing()

  add_executable(handles_test tests/handles_test.cc)
  target_link_libraries(handles_test PRIVATE confine_handles)
  target_compile_options(handles_test PRIVATE ${_strict})
  add_test(NAME launcher.handles COMMAND handles_test)

  add_executable(log_pump_policy_test tests/log_pump_policy_test.cc)
  target_link_libraries(log_pump_policy_test PRIVATE confine_handles)
  target_compile_options(log_pump_policy_test PRIVATE ${_strict})
  add_test(NAME launcher.log_pump_policy COMMAND log_pump_policy_test)

  if(TARGET confine_launcher)
    target_compile_options(confine_launcher PRIVATE ${_strict})
    add_executable(contract_test tests/contract_test.cc)
    target_link_libraries(contract_test PRIVATE confine_launcher)
    target_compile_options(contract_test PRIVATE ${_strict})
    add_test(NAME launcher.contract COMMAND contract_test)
    add_executable(manifest_test tests/manifest_test.cc)
    target_link_libraries(manifest_test PRIVATE confine_launcher)
    target_compile_options(manifest_test PRIVATE ${_strict})
    add_test(NAME launcher.manifest COMMAND manifest_test)
  endif()
endif()
