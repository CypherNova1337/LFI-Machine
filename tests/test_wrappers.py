"""php://filter source disclosure against an include that appends .php."""
import base64
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from lfimachine.core.engine import Engine, ScanConfig
from lfimachine.core.http import HttpClient
from lfimachine.core.target import Target
from lfimachine.utils.logger import Logger

SOURCES = {
    "config.php": "<?php\n$db_user = 'shop';\n$db_pass = 's3cret-value';\n",
    "index.php": "<?php\ninclude($_GET['p'] . '.php');\n",
    "pages/home.php": "<?php echo 'Welcome'; ?>\n",
}


class _AppendsExtension(BaseHTTPRequestHandler):
    """include($_GET['p'] . '.php'): wrappers work, /etc/passwd can't."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        page = parse_qs(urlparse(self.path).query).get("p", [""])[0] + ".php"
        body = "<b>Warning</b>: include(%s): Failed to open stream" % page
        if page.startswith("php://filter/convert.base64-encode/resource="):
            name = page.split("resource=", 1)[1]
            if name in SOURCES:
                body = base64.b64encode(SOURCES[name].encode()).decode()
        elif page == "pages/home.php":
            body = "Welcome"
        data = ("<html><body>%s</body></html>" % body).encode()
        self.send_response(200)
        self.send_header("X-Powered-By", "PHP/8.2.7")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_filter_source_disclosure_when_the_app_appends_php():
    server = HTTPServer(("127.0.0.1", 0), _AppendsExtension)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        client = HttpClient(timeout=5, retries=0)
        engine = Engine(client, ScanConfig(threads=1, max_depth=4), Logger("quiet"))
        report = engine.scan(Target(url=f"http://127.0.0.1:{server.server_address[1]}/view.php?p=pages/home"))
        client.close()
        found = [f for f in report.findings if f.technique == "php-filter-source"]
        assert found, "expected php://filter disclosure through resource=config"
        assert found[0].payload.endswith("resource=index") or found[0].payload.endswith("resource=config")
    finally:
        server.shutdown()
