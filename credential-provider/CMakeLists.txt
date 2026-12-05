cmake_minimum_required(VERSION 3.20)
project(PhoneUnlockProvider LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(PhoneUnlockProvider SHARED
    Dll.cpp
    PhoneUnlockProvider.cpp
    PhoneUnlockCredential.cpp
    PhoneUnlockProvider.def
)

target_compile_definitions(PhoneUnlockProvider PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN)
target_link_libraries(PhoneUnlockProvider PRIVATE
    credui
    secur32
    shlwapi
    ole32
    advapi32
    crypt32
)
