"""A command-line tool: input from whoever runs it."""
import argparse
import os
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("branch")
    args = parser.parse_args()
    os.system(f"git checkout {args.branch}")  # expect: AA110/low
    subprocess.check_output(["bash", "-c", "git log " + sys.argv[1]])  # expect: AA110/low
    answer = input("expression? ")
    print(eval(answer))  # expect: AA111/low
    command = os.environ.get("BUILD_COMMAND", "make")
    subprocess.run(command, shell=True, check=True)  # expect: AA110/low
    subprocess.run("make clean", shell=True, check=True)  # a constant command


if __name__ == "__main__":
    main()
