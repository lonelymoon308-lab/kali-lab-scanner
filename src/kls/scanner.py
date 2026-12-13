import socket
import shutil
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone


COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https",
    445: "smb", 465: "smtps", 587: "smtp", 993: "imaps",
    995: "pop3s", 1433: "mssql", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 27017: "mongodb",
}


def probe_tcp(address: str, port: int, timeout: float, banner: bool) -> dict | None:
    try:
        with socket.create_connection((address, port), timeout=timeout) as connection:
            service = COMMON_PORTS.get(port)
            banner_text = ""
            if banner:
                connection.settimeout(min(timeout, 1.0))
                try:
                    banner_text = connection.recv(128).decode("utf-8", "replace").strip()
                except (socket.timeout, ConnectionResetError, OSError):
                    pass
            return {
                "address": address,
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "banner": banner_text or None,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan_socket(addresses: list, ports: list[int], timeout: float,
                workers: int, banner: bool) -> list[dict]:
    results = []
    jobs = ((str(address), port) for address in addresses for port in ports)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(probe_tcp, address, port, timeout, banner): (address, port)
            for address, port in jobs
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    return sorted(results, key=lambda item: (item["address"], item["port"]))


def scan_nmap(addresses: list, ports: list[int], timeout: float,
              extra_args: list[str] | None = None) -> list[dict]:
    nmap = shutil.which("nmap")
    if not nmap:
        raise RuntimeError("Nmap mode requires nmap to be installed")

    targets = ",".join(str(address) for address in addresses)
    port_text = ",".join(str(port) for port in ports)
    command = [
        nmap, "-n", "-sT", "-T4", "-Pn", "-oX", "-",
        "--host-timeout", f"{max(1, int(timeout * 1000))}ms",
        "-p", port_text,
    ]
    command.extend(extra_args or [])
    command.append(targets)
    completed = subprocess.run(command, capture_output=True, text=True, timeout=300, check=False)
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or "Nmap failed")

    root = ET.fromstring(completed.stdout)
    results = []
    for host in root.findall("host"):
        address_element = host.find("address")
        if address_element is None:
            continue
        address = address_element.attrib.get("addr")
        for port_element in host.findall("./ports/port"):
            state_element = port_element.find("state")
            if state_element is not None and state_element.attrib.get("state") == "open":
                service_element = port_element.find("service")
                port_id = int(port_element.attrib["portid"])
                results.append({
                    "address": address,
                    "port": port_id,
                    "protocol": port_element.attrib.get("protocol", "tcp"),
                    "state": "open",
                    "service": service_element.attrib.get("name") if service_element is not None else None,
                    "banner": service_element.attrib.get("product") if service_element is not None else None,
                })
    return sorted(results, key=lambda item: (item["address"], item["port"]))


def make_report(targets: list, ports: list[int], scan_type: str,
                results: list[dict], duration: float) -> dict:
    return {
        "tool": "kali-lab-scanner",
        "version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": [str(target) for target in targets],
        "ports": ports,
        "scan_type": scan_type,
        "duration_seconds": round(duration, 3),
        "open_ports": results,
        "summary": {
            "target_count": len(targets),
            "open_count": len(results),
        },
    }
