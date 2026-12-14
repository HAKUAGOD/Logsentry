cmake_minimum_required(VERSION 3.20)
project(logsentry VERSION 2.4.3 LANGUAGES CXX)
set(LOGSENTRY_BUILD_ID "local" CACHE STRING "Source commit")
set(LOGSENTRY_BUILD_SEQ "0" CACHE STRING "Main commit sequence")
set(LOGSENTRY_RECIPE "0" CACHE STRING "Packaging recipe generation")
if(NOT LOGSENTRY_BUILD_ID STREQUAL "local")
  string(LENGTH "${LOGSENTRY_BUILD_ID}" sha_length)
  if(NOT sha_length EQUAL 40 OR NOT LOGSENTRY_BUILD_ID MATCHES "^[a-f0-9]+$")
    message(FATAL_ERROR "LOGSENTRY_BUILD_ID must be a full lowercase commit")
  endif()
endif()
foreach(value LOGSENTRY_BUILD_SEQ LOGSENTRY_RECIPE)
  if(NOT "${${value}}" MATCHES "^(0|[1-9][0-9]*)$")
    message(FATAL_ERROR "Invalid ${value}")
  endif()
endforeach()
find_package(yaml-cpp REQUIRED)
find_package(PkgConfig REQUIRED)
find_package(ZLIB REQUIRED)
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
pkg_check_modules(RE2 REQUIRED IMPORTED_TARGET re2)
if(UNIX)
  find_package(SQLite3 REQUIRED)
  set(LOGSENTRY_SQLITE_LIB SQLite::SQLite3)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The importable starter list also supplies the fallback for pre-rules configurations.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS config/initial-rules.yaml)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/config/initial-rules.yaml" INITIAL_RULES)
file(CONFIGURE OUTPUT initial_rules.inc CONTENT [=[constexpr auto defaults = R"rules(@INITIAL_RULES@)rules";]=] @ONLY)

add_library(logsentry_core
    src/domain.cpp
    src/state.cpp
    src/prompt_registry.cpp
    src/stream.cpp
    src/preprocess.cpp
    src/detect.cpp
    src/validate.cpp
    src/config.cpp
    src/locking.cpp
    src/journal.cpp
    src/report.cpp
    src/pipeline.cpp
    src/llm.cpp
    src/profile.cpp
    src/notify.cpp
    src/notification_state.cpp
    src/baseline.cpp
    src/credential.cpp
    src/url.cpp
    src/evidence.cpp
    src/control.cpp
    src/control_daemons.cpp
)
target_include_directories(logsentry_core PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
set_property(SOURCE src/main.cpp src/control_daemons.cpp src/control_main.cpp src/agent_main.cpp
    src/approval_main.cpp src/broker_main.cpp src/gateway_main.cpp APPEND PROPERTY COMPILE_DEFINITIONS
    LOGSENTRY_VERSION="${PROJECT_VERSION}" LOGSENTRY_BUILD_ID="${LOGSENTRY_BUILD_ID}"
    LOGSENTRY_BUILD_SEQ=${LOGSENTRY_BUILD_SEQ} LOGSENTRY_RECIPE=${LOGSENTRY_RECIPE})
target_link_libraries(logsentry_core PUBLIC yaml-cpp ZLIB::ZLIB CURL::libcurl OpenSSL::Crypto OpenSSL::SSL PkgConfig::SYSTEMD PkgConfig::RE2 ${LOGSENTRY_SQLITE_LIB})
target_compile_options(logsentry_core PRIVATE -Wall -Wextra -Wpedantic -Wformat=2 -fstack-protector-strong)
target_compile_definitions(logsentry_core PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)

add_executable(logsentry src/main.cpp)
target_link_libraries(logsentry PRIVATE logsentry_core)
target_compile_options(logsentry PRIVATE -Wall -Wextra -Wpedantic -Wformat=2 -fstack-protector-strong)
target_compile_definitions(logsentry PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)

add_executable(logsentry-control src/control_main.cpp)
target_link_libraries(logsentry-control PRIVATE logsentry_core)
target_compile_options(logsentry-control PRIVATE -Wall -Wextra -Wpedantic -Wformat=2 -fstack-protector-strong)
target_compile_definitions(logsentry-control PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)

add_executable(logsentry-gatewayd src/gateway_main.cpp)
add_executable(logsentry-approvald src/approval_main.cpp)
add_executable(logsentry-control-agent src/agent_main.cpp)
add_executable(logsentry-control-broker src/broker_main.cpp)
foreach(control_target logsentry-gatewayd logsentry-approvald logsentry-control-agent logsentry-control-broker)
  target_link_libraries(${control_target} PRIVATE logsentry_core)
  target_compile_options(${control_target} PRIVATE -Wall -Wextra -Wpedantic -Wformat=2 -fstack-protector-strong)
  target_compile_definitions(${control_target} PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
endforeach()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_options(logsentry_core PRIVATE -ffunction-sections -fdata-sections)
  target_compile_options(logsentry_core PRIVATE -fPIE)
  target_compile_options(logsentry PRIVATE -fPIE)
  target_link_options(logsentry PRIVATE -pie -Wl,-z,relro,-z,now)
  foreach(control_target logsentry-control logsentry-gatewayd logsentry-approvald
                         logsentry-control-agent logsentry-control-broker)
    target_link_options(${control_target} PRIVATE -Wl,--gc-sections -Wl,-z,relro,-z,now)
  endforeach()
endif()

include(CTest)
if(BUILD_TESTING)
  add_executable(logsentry_tests tests/tests.cpp)
  target_link_libraries(logsentry_tests PRIVATE logsentry_core)
  target_compile_options(logsentry_tests PRIVATE -Wall -Wextra -Wpedantic -Wformat=2 -fstack-protector-strong)
  target_compile_definitions(logsentry_tests PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_options(logsentry_tests PRIVATE -fPIE)
    target_link_options(logsentry_tests PRIVATE -pie -Wl,-z,relro,-z,now)
  endif()
  add_test(NAME logsentry_tests COMMAND logsentry_tests)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND EXISTS "/usr/bin/python3")
    add_test(NAME update_tests COMMAND /usr/bin/python3 -I -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/update_test.py)
  endif()
endif()

install(TARGETS logsentry logsentry-control logsentry-gatewayd logsentry-approvald
                logsentry-control-agent logsentry-control-broker RUNTIME DESTINATION bin)
install(DIRECTORY prompts/ DESTINATION share/logsentry/prompts)
install(DIRECTORY config/ DESTINATION share/logsentry/config)
