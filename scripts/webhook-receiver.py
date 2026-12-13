#!/usr/bin/env python3
# 本地 Webhook 接收器：只用于演练环境验证"告警真的送到了"
# 用法：python3 webhook-receiver.py [端口] [保存文件]
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
OUT = sys.argv[2] if len(sys.argv) > 2 else '/tmp/alerts.jsonl'


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        body = self.rfile.read(n)
        with open(OUT, 'ab') as f:
            f.write(body + b'\n')
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *args):
        pass  # 不打印访问日志，安静点


print(f'webhook receiver listening on 0.0.0.0:{PORT}, saving to {OUT}', flush=True)
HTTPServer(('0.0.0.0', PORT), Handler).serve_forever()
