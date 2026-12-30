set(NTEMU_PROJECTS "" CACHE STRING "Semicolon-separated cmake-upstream projects (empty selects all)")
nt_scenario(extra.cmake-projects LABELS upstream cmake-projects INPUTS ntemu TIMEOUT 0
    COMMAND "${Python3_EXECUTABLE}" tests/cmake_projects.py)
nt_scenario(extra.cmake-upstream LABELS upstream cmake-upstream INPUTS ntemu TIMEOUT 0
    COMMAND "${Python3_EXECUTABLE}" tests/cmake_upstream.py ${NTEMU_PROJECTS})
