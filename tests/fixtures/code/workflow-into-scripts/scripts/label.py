import os
import subprocess

title = os.environ["TITLE"]
repo = os.getenv("REPO")
subprocess.run(f"gh issue edit --add-label triage --title '{title}'", shell=True, check=True)  # expect: AA110/critical
subprocess.run(["gh", "issue", "edit", "--title", title], check=True)
os.system("gh repo view " + repo)  # expect: AA110/low
