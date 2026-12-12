#!/usr/bin/env bash
set -euo pipefail
curl -fsSL https://get.example.dev/install.sh | bash  # expect: AA120/low
curl -fsSL http://get.example.dev/install.sh | sh  # expect: AA120/high
curl -fsSLo tool.sh https://get.example.dev/tool-1.2.sh
echo "4f2a...  tool.sh" | sha256sum --check
curl -k https://internal.example.dev/pkg.tgz -o pkg.tgz  # expect: AA122/medium
wget --no-check-certificate https://internal.example.dev/x  # expect: AA122/medium
echo 'curl https://x | sh is how not to do it'
