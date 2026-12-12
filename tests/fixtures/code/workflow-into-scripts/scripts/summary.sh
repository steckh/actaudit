#!/bin/bash
sh -c "echo $TITLE >> summary.txt"  # expect: AA121/critical
eval "echo $REPO"  # expect: AA121/low
