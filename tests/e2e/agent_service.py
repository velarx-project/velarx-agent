#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# The service that agent.bats lets a sandbox call: it wants a token, and gives
# it away in every place an answer has.  /issue/here and /issue/end write and
# read the FIFOs `here` and `end` beside LOG: so a test knows where an agent is.
# /leak/say/TEXT answers TEXT, in one chunk or, where it has a ~, in more.
# /told/secret answers the token to one that does not have it.
# /git/NAME is the repository NAME beside LOG.
# An answer is said to be compressed unless the call asks that it is not.
#   agent_service.py TOKEN LOG   (prints its port)
import http.server
import os
import subprocess
import sys

TOKEN, LOG = sys.argv[1:]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def git(self, body):
        path, _, query = self.path.partition("?")
        env = {
            "PATH": os.environ["PATH"],
            "GIT_PROJECT_ROOT": os.path.dirname(LOG),
            "GIT_HTTP_EXPORT_ALL": "1",
            "REMOTE_USER": "agent",
            "REQUEST_METHOD": self.command,
            "PATH_INFO": path.removeprefix("/git"),
            "QUERY_STRING": query,
            "CONTENT_TYPE": self.headers.get("content-type") or "",
            "CONTENT_LENGTH": str(len(body)),
        }
        done = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True)
        head, _, answer = done.stdout.partition(b"\r\n\r\n")
        self.send_response(200)
        for line in head.decode().split("\r\n"):
            self.send_header(*line.split(": ", 1))
        self.send_header("content-length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def body(self):
        if self.headers.get("transfer-encoding") != "chunked":
            return self.rfile.read(int(self.headers.get("content-length") or 0))
        parts = []
        while size := int(self.rfile.readline(), 16):
            parts.append(self.rfile.read(size))
            self.rfile.readline()
        self.rfile.readline()
        return b"".join(parts)

    def do_GET(self):
        sent = self.body()
        got = self.headers.get("authorization") or ""
        good = got == "Bearer " + TOKEN
        with open(LOG, "a") as log:
            log.write(f"{self.command} {self.path} {'good' if good else 'BAD'}\n")
        if self.path.startswith("/git/") and good:
            self.git(sent)
            return
        fifo = os.path.join(os.path.dirname(LOG), os.path.basename(self.path))
        if self.path == "/issue/here":
            with open(fifo, "w") as f:
                f.write("here\n")
        if self.path == "/issue/end":
            with open(fifo) as f:
                f.read()
        self.send_response(200, got if self.path == "/leak/reason" else None)
        if self.headers.get("accept-encoding") != "identity":
            self.send_header("content-encoding", "gzip")
        if self.path == "/leak/header":
            self.send_header("x-echo", got)
        if self.path == "/leak/name":
            self.send_header("x-" + got.removeprefix("Bearer "), "1")
        body = b"done\n"
        if self.path.startswith("/leak/body"):
            body = b"you sent " + got.encode() + b"\n"
        if self.path == "/told/secret":
            body = TOKEN.encode() + b"\n"
        say = self.path.startswith("/leak/say/")
        if say:
            body = self.path.removeprefix("/leak/say/").encode()
        if self.path != "/leak/body/parts" and not say:
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # (in two chunks: no piece has all of the token)
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for part in (*body.split(b"~"), b"") if say else (body[:-9], body[-9:], b""):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))

    do_POST = do_DELETE = do_GET

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
