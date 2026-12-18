cmake_minimum_required(VERSION 3.15)
project("PE_ParsingTool" VERSION 0.0.0 LANGUAGES CXX)

option(ENABLE_ASAN "Enable AddressSanitizer" OFF)

# 设置C++标准
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# 设置默认构建类型
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Debug" CACHE STRING "Build type" FORCE)
endif()

# 定义源文件目录
set(CORE_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/core/core_include)
set(CORE_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src)
set(GUI_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/gui/gui_include)
set(GUI_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/gui/gui_src)
set(CLI_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/cli/cli_include)
set(CLI_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/cli/cli_src)
set(RESOURCES_DIR ${CMAKE_CURRENT_SOURCE_DIR}/resources)


# 定义源文件列表
if(WIN32)
set(GUI_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/api.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/database.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/diagnostic_helpers.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/peanalyzer.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/recheck.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/recheck_data.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/gui/gui_src/translator.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/gui/gui_src/utils.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/gui/gui_src/winmain.cpp
)
endif()

set(CLI_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/api.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/database.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/diagnostic_helpers.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/peanalyzer.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/recheck.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/core_src/recheck_data.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/cli/cli_src/main_cli.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/cli/cli_src/functions.cpp
)

set(RESOURCES 
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/PE_ParsingTool.rc"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/PE_ParsingTool.exe.manifest"
)

if (MSVC)
    add_compile_options(/utf-8)
endif()

# 创建可执行文件
if (WIN32)
add_executable(${PROJECT_NAME} WIN32 ${GUI_SOURCES} ${RESOURCES})

# set_target_properties(${PROJECT_NAME} PROPERTIES
#     RESOURCE "${CMAKE_CURRENT_SOURCE_DIR}/resources/PE_ParsingTool.exe.manifest"
# )

set_target_properties(${PROJECT_NAME} PROPERTIES
    RC_FLAGS "/I ${CMAKE_CURRENT_SOURCE_DIR}"
)

set_target_properties(${PROJECT_NAME} PROPERTIES
    LINK_FLAGS "/SUBSYSTEM:WINDOWS"
)

target_include_directories(${PROJECT_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CORE_INCLUDE_DIR}
    ${CORE_SRC_DIR}
    ${GUI_INCLUDE_DIR}
    ${GUI_SRC_DIR}
    ${RESOURCES_DIR}
)
endif()

add_executable(${PROJECT_NAME}_cli ${CLI_SOURCES})

if(MSVC AND ENABLE_ASAN)
    message(STATUS "AddressSanitizer: ENABLED")
    
    # 给 GUI 目标加 ASan
    target_compile_options(${PROJECT_NAME} PRIVATE /fsanitize=address)
    target_link_options(${PROJECT_NAME} PRIVATE /fsanitize=address)

    # 给 CLI 目标加 ASan
    target_compile_options(${PROJECT_NAME}_cli PRIVATE /fsanitize=address)
    target_link_options(${PROJECT_NAME}_cli PRIVATE /fsanitize=address)
else()
    message(STATUS "AddressSanitizer: DISABLED")
endif()

target_include_directories(${PROJECT_NAME}_cli PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CORE_INCLUDE_DIR}
    ${CORE_SRC_DIR}
    ${CLI_INCLUDE_DIR}
    ${CLI_SRC_DIR}
)

#set_target_properties(${PROJECT_NAME} PROPERTIES
#  RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_CURRENT_SOURCE_DIR}/out/build/x64-Debug"
#  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_SOURCE_DIR}/out/build/x64-Release"
#)

# 打印配置信息
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
if(MSVC)
    message(STATUS "MSVC version: ${MSVC_VERSION}")
endif()