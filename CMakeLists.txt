cmake_minimum_required(VERSION 3.16)
project(BinScope LANGUAGES CXX)
add_executable(binscope main.cpp)
target_compile_features(binscope PRIVATE cxx_std_17)

