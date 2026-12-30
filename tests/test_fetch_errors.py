import socket
import threading

import pytest

from sitesentry import fetch


def serve_once(reply):
    server = socket.create_server(("127.0.0.1", 0))

    def answer():
        with server:
            connection, _ = server.accept()
            with connection:
                connection.recv(65536)
                connection.sendall(reply)

    threading.Thread(target=answer, daemon=True).start()
    return f"http://127.0.0.1:{server.getsockname()[1]}/"


def redirect(location):
    return f"HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n".encode()


@pytest.mark.parametrize(
    "reply",
    [
        b"not http at all\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n" + b"a: b\r\n" * 200 + b"\r\n",
        redirect("http://[broken]/"),
        redirect("http://127.0.0.1:port/"),
    ],
    ids=["status line", "too many headers", "bad address", "bad port"],
)
def test_broken_reply_is_a_failed_request(monkeypatch, reply):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with pytest.raises(OSError):
        fetch.fetch(serve_once(reply))
