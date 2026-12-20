import time
from pathlib import Path
for _ in range(3):
    if Path('ready').exists():
        break
    time.sleep(1)
