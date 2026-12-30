foreach(driver IN ITEMS net https)
    nt_scenario(extra.python-${driver} LABELS python python-${driver} INPUTS ntemu
        COMMAND "${Python3_EXECUTABLE}" tests/python_${driver}.py)
endforeach()
foreach(driver IN ITEMS threads subprocess files spawn queue pool wal shm workers manager broken)
    nt_scenario(extra.python-${driver} LABELS python python-${driver} python-concurrency INPUTS ntemu
        COMMAND "${Python3_EXECUTABLE}" tests/python_${driver}.py)
endforeach()
