nt_scenario(extra.python-soak LABELS soak python-soak INPUTS ntemu TIMEOUT 0
    COMMAND "${Python3_EXECUTABLE}" tests/python_soak.py)
nt_scenario(extra.python-soak-io LABELS soak python-soak-io INPUTS ntemu TIMEOUT 0
    ENVIRONMENT NTEMU_SOAK_SCENARIOS=io-exit
    COMMAND "${Python3_EXECUTABLE}" tests/python_soak.py --io-defaults)
nt_scenario(extra.python-soak-shared-io LABELS soak python-soak-shared-io INPUTS ntemu TIMEOUT 0
    ENVIRONMENT NTEMU_SOAK_SCENARIOS=shared-io
    COMMAND "${Python3_EXECUTABLE}" tests/python_soak.py)
nt_scenario(extra.python-soak-consumers LABELS soak python-soak-consumers INPUTS ntemu TIMEOUT 0
    ENVIRONMENT NTEMU_SOAK_SCENARIOS=consumers,batches
    COMMAND "${Python3_EXECUTABLE}" tests/python_soak.py)
