import socket
import threading

from kls.scanner import make_report, probe_tcp, scan_socket


def start_test_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    thread = threading.Thread(
        target=lambda: (lambda conn: (conn.sendall(b"LAB-SERVER"), conn.close()))(
            server.accept()[0]
        ),
        daemon=True,
    )
    thread.start()
    return server, port


def test_probe_tcp_finds_local_service():
    server, port = start_test_server()
    try:
        result = probe_tcp("127.0.0.1", port, 1.0, True)
        assert result is not None
        assert result["address"] == "127.0.0.1"
        assert result["port"] == port
        assert result["state"] == "open"
        assert result["banner"] == "LAB-SERVER"
    finally:
        server.close()


def test_scan_socket_returns_sorted_open_ports():
    server, port = start_test_server()
    try:
        results = scan_socket(["127.0.0.1"], [port], 1.0, 2, False)
        assert [item["port"] for item in results] == [port]
    finally:
        server.close()


def test_make_report_shape():
    report = make_report(["127.0.0.1"], [80], "socket", [], 0.1)
    assert report["scope"] == ["127.0.0.1"]
    assert report["summary"]["open_count"] == 0
