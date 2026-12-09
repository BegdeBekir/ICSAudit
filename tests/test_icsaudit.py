import argparse
import os
import socket
import struct
import sys
import threading

from icsaudit import cli

sys.path.insert(0, os.path.dirname(__file__))
import ics_stub  # noqa: E402  (the lab stub, answering identification requests only)


def serve(handle):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def run(c=c):
                try:
                    c.settimeout(3)
                    handle(c)
                except (OSError, struct.error):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def test_modbus_device_identification():
    d = cli.modbus("127.0.0.1", serve(ics_stub.modbus), 2)
    assert d == {"vendor": "Schneider Electric", "product": "BMX P34 2020", "revision": "v2.70", "unit": 0}


def test_modbus_exception_only():
    def h(c):
        for _ in range(3):
            hdr = c.recv(7)
            tid, _, ln, unit = struct.unpack(">HHHB", hdr)
            c.recv(ln - 1)
            c.sendall(struct.pack(">HHHB", tid, 0, 3, unit) + b"\xab\x01")
            return
    port = serve(h)
    d = cli.modbus("127.0.0.1", port, 2)
    assert d["unit"] == 255 and "exception 1" in d["note"]


def test_modbus_request_bytes():
    assert cli.modbus_request(0x1A01, 1) == bytes.fromhex("1a01" "0000" "0005" "01" "2b0e0100")


def test_s7_identification():
    d = cli.s7("127.0.0.1", serve(ics_stub.s7), 2)
    assert d["order_number"] == "6ES7 214-1AG40-0XB0" and d["firmware"] == "V4.2.1"
    assert d["plant_id"] == "Plant Ankara L3" and d["system_name"] == "PLC_LINE3" and d["serial"] == "S C-J2U512345678"


def test_s7_not_iso_tsap():
    def h(c):
        c.recv(100)
        c.sendall(b"HTTP/1.0 400 Bad\r\n\r\n")
    assert cli.s7("127.0.0.1", serve(h), 2) is None


def test_enip_list_identity():
    d = cli.enip("127.0.0.1", serve(ics_stub.enip), 2)
    assert d["vendor"].startswith("Rockwell") and d["product"] == "1756-EN2T/D" and d["revision"] == "11.002"
    assert d["serial"] == "0x60c2a1b3" and d["device_ip"] == "10.77.0.50"


def test_bacnet():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    threading.Thread(target=ics_stub.bacnet, args=(u,), daemon=True).start()
    d = cli.bacnet("127.0.0.1", u.getsockname()[1], 2)
    assert d["instance"] == 260001 and d["vendor_id"] == 5
    assert d["vendor_name"] == "Johnson Controls" and d["model_name"] == "MS-NAE5510-2" and d["location"] == "HQ Roof"
    vendor, fw, names = cli.summary("bacnet", d)
    assert vendor == "Johnson Controls MS-NAE5510-2" and fw == "9.0.7" and "object_name=AHU-Floor3" in names


def test_bacnet_char_string_long_form():
    v = b"\x00" + b"x" * 40
    apdu = bytes([0x30, 1, 0x0C, 0x0C]) + struct.pack(">I", (8 << 22) | 7) + bytes([0x19, 77, 0x3E, 0x75, len(v)]) + v + b"\x3f"
    pkt = struct.pack(">BBH", 0x81, 0x0A, len(apdu) + 6) + b"\x01\x00" + apdu
    assert cli.parse_char_string(pkt) == "x" * 40
    assert cli.parse_char_string(pkt[:8] + b"\x50\x01\x0c\x02") is None          # an error PDU


def test_fox():
    d = cli.fox("127.0.0.1", serve(ics_stub.fox), 2)
    assert d["station"] == "HQ_Building" and d["host_name"] == "BMS-SRV01" and d["app_version"] == "4.4.73.24" and d["brand"] == "Tridium"


def test_iec104():
    assert cli.iec104("127.0.0.1", serve(ics_stub.iec104), 2) == {"apci": "TESTFR con"}


def test_dnp3():
    seen = []

    def h(c):
        req = c.recv(64)
        seen.append(req)
        dst, src = struct.unpack_from("<HH", req, 4)
        hdr = b"\x05\x64\x05\x0b" + struct.pack("<HH", src, dst)
        if dst == 10:
            c.sendall(hdr + cli.dnp3_crc(hdr))
    d = cli.dnp3("127.0.0.1", serve(h), 2)
    assert d == {"outstation": 10, "function": 0x0B}
    assert cli.dnp3_crc(seen[0][:8]) == seen[0][8:10]


def test_dnp3_crc_check_value():
    assert cli.dnp3_crc(b"123456789") == struct.pack("<H", 0xEA82)          # CRC-16/DNP check value


def test_fins():
    r = bytes.fromhex("c00002000000006300ef") + b"\x05\x01\x00\x00" + b"CJ2M-CPU33".ljust(20, b" ") + b"02.01".ljust(20, b"\x00")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))

    def h():
        d, a = u.recvfrom(100)
        assert d == cli.FINS_READ
        u.sendto(r, a)
    threading.Thread(target=h, daemon=True).start()
    assert cli.fins("127.0.0.1", u.getsockname()[1], 2) == {"model": "CJ2M-CPU33", "version": "02.01"}


def test_probe_only_skip_and_findings(monkeypatch):
    monkeypatch.setattr(cli, "PROTOCOLS", [
        ("modbus", 502, "tcp", lambda h, p, t: {"vendor": "Schneider Electric", "product": "M221", "revision": "1.6", "unit": 1}, "high", "Modbus/TCP"),
        ("fox", 1911, "tcp", lambda h, p, t: {"station": "S", "brand": "Tridium", "app_name": "Station", "app_version": "4.4"}, "medium", "Niagara Fox"),
        ("s7", 102, "tcp", lambda h, p, t: 1 / 0, "high", "Siemens S7comm")])
    a = argparse.Namespace(only=[], skip=["fox"], timeout=1)
    rows = cli.probe("10.0.0.5", a)
    assert [r["port"] for r in rows] == [502]                                    # fox skipped, s7 crashed quietly
    f = cli.findings(rows)
    assert f[0].check == "ics-modbus-exposed" and f[0].severity == "high" and "Schneider Electric M221" in f[0].title
    assert "firmware 1.6" in f[0].detail
    a = argparse.Namespace(only=["fox"], skip=[], timeout=1)
    assert [r["protocol"] for r in cli.probe("10.0.0.5", a)] == ["Niagara Fox"]
