foreach(scenario IN ITEMS node-compat ninja-compat llvm-compat ninja-toolchain cxx-toolchain cmake-toolchain)
    string(REPLACE "-" "_" toolchain_driver "${scenario}")
    nt_scenario(extra.${scenario} LABELS toolchain ${scenario} INPUTS ntemu TIMEOUT 0
        COMMAND "${Python3_EXECUTABLE}" tests/${toolchain_driver}.py)
endforeach()
unset(toolchain_driver)
