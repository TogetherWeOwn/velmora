# Scripts

Repository scripts are Python 3 or POSIX shell, each with its own test beside it (`test_*.py`). A script does one job, exits non-zero on failure, and prints what it changed. Scripts that touch production run only from CI or an operator's explicit runbook step.
