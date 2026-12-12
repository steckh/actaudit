#!/bin/sh
# usage: release.sh VERSION
eval "git tag v$1"  # expect: AA121/low
sh -c "echo building $TARGET"  # expect: AA121/low
eval 'echo $1'
git tag "v$1"
