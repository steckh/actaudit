#!/bin/sh
# eval "$1" is dangerous, so this script doesn't do it
echo "use: eval \"\$(ssh-agent)\""
eval "$(ssh-agent -s)"
curl -fsSLo installer.sh https://example.dev/installer.sh
