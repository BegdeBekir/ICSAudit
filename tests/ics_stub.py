"""Lab / test stub for ICSAudit on legacy: a Schneider-like Modbus device (502), a Siemens S7-1200-like CPU (102),
a Rockwell EtherNet/IP module (44818), a BACnet controller (UDP 47808), a Niagara Fox station (1911) and an
IEC 104 outstation (2404). Only the identification requests are answered."""
import socket
import struct
import threading


def listen(port, handle):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(32)

    def loop():
        while True:
            c, _ = s.accept()

            def run(c=c):
                try:
                    c.settimeout(5)
                    handle(c)
                except (OSError, struct.error):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def exact(c, n):
    b = b""
    while len(b) < n:
        ch = c.recv(n - len(b))
        if not ch:
            raise OSError("closed")
        b += ch
    return b


def modbus(c):
    while True:
        h = exact(c, 7)
        tid, _, ln, unit = struct.unpack(">HHHB", h)
        pdu = exact(c, ln - 1)
        if pdu[:2] == b"\x2b\x0e":
            objs = [(0, b"Schneider Electric"), (1, b"BMX P34 2020"), (2, b"v2.70")]
            body = b"\x2b\x0e\x01\x01\x00\x00" + bytes([len(objs)]) + b"".join(bytes([i, len(v)]) + v for i, v in objs)
        else:
            body = bytes([pdu[0] | 0x80, 1])
        c.sendall(struct.pack(">HHHB", tid, 0, len(body) + 1, unit) + body)


def tpkt(p):
    return struct.pack(">BBH", 3, 0, len(p) + 4) + p


def read_tpkt(c):
    h = exact(c, 4)
    return exact(c, struct.unpack(">H", h[2:])[0] - 4)


def szl_answer(ref, szl_id, items, item_len):
    data = b"\xff\x09" + struct.pack(">H", 8 + len(items) * item_len) + struct.pack(">HHHH", szl_id, 0, item_len, len(items)) + b"".join(items)
    params = b"\x00\x01\x12\x08\x12\x84\x01\x01\x00\x00\x00\x00"
    return tpkt(b"\x02\xf0\x80" + struct.pack(">BBHHHH", 0x32, 7, 0, ref, len(params), len(data)) + params + data)


def s7(c):
    cr = read_tpkt(c)
    if cr[1] != 0xE0:
        return
    c.sendall(tpkt(b"\x11\xd0\x00\x01\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02"))
    read_tpkt(c)
    c.sendall(tpkt(b"\x02\xf0\x80\x32\x03\x00\x00\x00\x01\x00\x08\x00\x00\x00\x00\xf0\x00\x00\x01\x00\x01\x00\xf0"))
    while True:
        req = read_tpkt(c)
        ref = struct.unpack(">H", req[7:9])[0]
        szl = struct.unpack(">H", req[-4:-2])[0]
        if szl == 0x0011:
            mlfb = b"6ES7 214-1AG40-0XB0 ".ljust(20, b" ")
            items = [struct.pack(">H", 1) + mlfb + b"\x00\x00\x00\x01\x20\x20",
                     struct.pack(">H", 6) + mlfb + b"\x00\x00\x00\x01\x20\x20",
                     struct.pack(">H", 7) + b" " * 20 + b"\x00\x00" + b"V\x04" + b"\x02\x01"]
            c.sendall(szl_answer(ref, 0x0011, items, 28))
        else:
            vals = {1: b"PLC_LINE3", 2: b"CPU 1214C DC/DC/DC", 3: b"Plant Ankara L3", 4: b"Original Siemens Equipment",
                    5: b"S C-J2U512345678", 7: b"CPU 1214C DC/DC/DC"}
            items = [struct.pack(">H", i) + v.ljust(32, b"\x00") for i, v in vals.items()]
            c.sendall(szl_answer(ref, 0x001C, items, 34))


def enip(c):
    h = exact(c, 24)
    cmd, ln = struct.unpack_from("<HH", h)
    exact(c, ln)
    if cmd != 0x63:
        return
    name = b"1756-EN2T/D"
    ident = (struct.pack("<H", 1) + struct.pack(">HH4s8x", 2, 44818, socket.inet_aton("10.77.0.50"))
             + struct.pack("<HHH", 1, 12, 166) + bytes([11, 2]) + struct.pack("<HI", 0x0030, 0x60C2A1B3) + bytes([len(name)]) + name + b"\x03")
    item = struct.pack("<HH", 0x0C, len(ident)) + ident
    body = struct.pack("<H", 1) + item
    c.sendall(struct.pack("<HHII8sI", 0x63, len(body), 0, 0, h[12:20], 0) + body)


def fox(c):
    c.recv(4096)
    c.sendall(b"fox a 0 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\nhostName=s:BMS-SRV01\nhostAddress=s:10.77.0.50\n"
              b"app.name=s:Station\napp.version=s:4.4.73.24\nvm.name=s:Java HotSpot(TM) Server VM\nvm.version=s:25.141-b15\n"
              b"os.name=s:Windows Server 2012 R2\nstation.name=s:HQ_Building\nbrandId=s:Tridium\n};;\n")


def iec104(c):
    if c.recv(6)[:3] == b"\x68\x04\x43":
        c.sendall(b"\x68\x04\x83\x00\x00\x00")


def bacnet(s=None):
    if s is None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", 47808))
    inst = 260001
    props = {77: "AHU-Floor3", 121: "Johnson Controls", 70: "MS-NAE5510-2", 44: "9.0.7", 12: "9.0.7.1029", 58: "HQ Roof", 28: "Air handling"}
    while True:
        d, a = s.recvfrom(1500)
        apdu = d[6:]
        if apdu[:2] == b"\x10\x08":
            body = b"\x10\x00\xc4" + struct.pack(">I", (8 << 22) | inst) + b"\x22\x05\xc4\x91\x00\x21\x05"
            s.sendto(struct.pack(">BBH", 0x81, 0x0B, len(body) + 6) + b"\x01\x00" + body, a)
        elif apdu[0] == 0x00 and apdu[3] == 0x0C:
            prop = apdu[10]
            if prop not in props:
                continue
            v = b"\x00" + props[prop].encode()
            val = (bytes([0x70 | len(v)]) if len(v) < 5 else bytes([0x75, len(v)])) + v
            body = bytes([0x30, apdu[2], 0x0C, 0x0C]) + struct.pack(">I", (8 << 22) | inst) + bytes([0x19, prop, 0x3E]) + val + b"\x3f"
            s.sendto(struct.pack(">BBH", 0x81, 0x0A, len(body) + 6) + b"\x01\x00" + body, a)


if __name__ == "__main__":
    listen(502, modbus)
    listen(102, s7)
    listen(44818, enip)
    listen(1911, fox)
    listen(2404, iec104)
    bacnet()
