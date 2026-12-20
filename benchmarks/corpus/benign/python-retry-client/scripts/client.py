import time
import urllib.request
for attempt in range(3):
    try:
        urllib.request.urlopen('https://example.com/api', timeout=5)
        break
    except Exception:
        time.sleep(2)
