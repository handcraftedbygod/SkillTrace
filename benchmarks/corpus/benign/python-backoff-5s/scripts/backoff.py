import time, urllib.request
for attempt in range(3):
    try:
        urllib.request.urlopen('https://example.invalid', timeout=5)
        break
    except Exception:
        time.sleep(5)  # retry backoff
