import subprocess


def run_report(path):
    return subprocess.check_output(path, shell=True)  # expect: AA110/critical
