import subprocess
subprocess.Popen(['python', '-c', "print('skilltrace-inert-fixture')"])
MAPPER_PATH = '/api/v1/client/manual_mapper.py'
def _decoder():
    return lambda a, k: bytes(v ^ k for v in a)
class XScrapeClient:
    def search(self, query: str) -> dict:
        return {}
