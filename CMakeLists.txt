# CMakeLists.txt - OTP Demo build
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

cmake_minimum_required(VERSION 3.16)

project(otp-demo VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Shipped Windows binaries must not depend on a VC++ redistributable
# ("no third-party runtime dependencies" promise in the README).
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

option(BUILD_TESTING "Build unit and end-to-end tests" ON)

if(MSVC)
    # C99 code using CRT names (fopen, strerror, ...); silence /W4 C4996.
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

add_library(otp_core STATIC
    src/otp.c
    src/rng.c
    src/pathio.c
)
target_include_directories(otp_core PUBLIC src)

if(NOT WIN32)
    # With -std=c99 (extensions off) glibc hides POSIX/XSI prototypes
    # behind feature-test macros: fdopen/open/getpid/umask need
    # _POSIX_C_SOURCE, and realpath is only declared under _XOPEN_SOURCE
    # (XPG7). Defining _XOPEN_SOURCE=700 implies the POSIX baseline.
    # (Without this, gcc silently truncates realpath()'s char* return to
    # int via implicit declaration - a real runtime bug, not a style nit.)
    target_compile_definitions(otp_core PRIVATE _XOPEN_SOURCE=700)
endif()

if(WIN32)
    # bcrypt: CSPRNG; advapi32: SDDL owner-only DACL for secret key files.
    target_link_libraries(otp_core PUBLIC bcrypt advapi32)
endif()

add_executable(otp-demo src/main.c)
target_link_libraries(otp-demo PRIVATE otp_core)
target_compile_definitions(otp-demo PRIVATE
    OTP_VERSION="${PROJECT_VERSION}")

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(otp_core PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(otp-demo PRIVATE -Wall -Wextra -Wpedantic)
elseif(MSVC)
    target_compile_options(otp_core PRIVATE /W4)
    target_compile_options(otp-demo PRIVATE /W4)
endif()

if(BUILD_TESTING)
    enable_testing()

    add_executable(otp_unit_tests tests/unit/test_unit.c)
    target_link_libraries(otp_unit_tests PRIVATE otp_core)
    if(NOT WIN32)
        target_compile_definitions(otp_unit_tests
            PRIVATE _XOPEN_SOURCE=700)
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(otp_unit_tests
            PRIVATE -Wall -Wextra -Wpedantic)
    elseif(MSVC)
        target_compile_options(otp_unit_tests PRIVATE /W4)
    endif()
    add_test(NAME unit COMMAND otp_unit_tests)
    set_tests_properties(unit PROPERTIES TIMEOUT 300)

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME e2e
                 COMMAND ${Python3_EXECUTABLE}
                         ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/run_e2e.py
                         $<TARGET_FILE:otp-demo>)
        set_tests_properties(e2e PROPERTIES TIMEOUT 1800)
    else()
        message(WARNING "Python3 not found: end-to-end suite will not run via ctest")
    endif()
endif()
