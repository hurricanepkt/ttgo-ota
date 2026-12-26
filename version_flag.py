# Passes the CI build number into the firmware. Local builds are build 0.
import os

print(f"-DFW_BUILD={int(os.environ.get('FW_BUILD', '0'))}")
