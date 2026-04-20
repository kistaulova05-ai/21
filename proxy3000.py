import http.server
import urllib.request

class Proxy(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get('Host', 'localhost').split(':')[0]
        url = f'https://{host}:5000{self.path}'
        self.send_response(301)
        self.send_header('Location', url)
        self.end_headers()

    def do_POST(self):
        self.do_GET()

    def log_message(self, *args):
        pass

http.server.HTTPServer(('0.0.0.0', 3000), Proxy).serve_forever()
