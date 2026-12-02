import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from testapp.app import create_app  # noqa: E402
from wsscan.client import HttpClient  # noqa: E402


@pytest.fixture(scope="session")
def testapp_url():
    server = make_server("127.0.0.1", 0, create_app(), threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture
def client_for(testapp_url):
    def make(level="low", **kw):
        return HttpClient(testapp_url + "/", forced_cookies={"security": level}, **kw)
    return make
