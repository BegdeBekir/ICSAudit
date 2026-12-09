"""ICSAudit — industrial and building-automation devices reachable from the IT network, identified read-only.

Industrial protocols have no authentication: whoever reaches a PLC on Modbus or S7 can write its registers or stop
it. ICSAudit finds them with the identification requests the vendors' own tools send — the same as Nmap's
modbus-discover, s7-info, enip-info, bacnet-info, fox-info and omron-info — and reports every protocol that the IT
network can reach, with vendor, model, firmware and the station / plant names the devices give out. Nothing is
written, no register or tag is read, no CPU state is changed."""
from __future__ import annotations

import asyncio
import re
import socket
import struct

from . import __version__
from . import _core as core

ENIP_VENDORS = {1: "Rockwell Automation / Allen-Bradley", 2: "Namco Controls", 5: "Rockwell Automation / Reliance", 8: "Molex",
                44: "Parker Hannifin", 47: "Omron", 50: "Siemens", 90: "HMS Industrial Networks", 283: "Hilscher",
                674: "Schneider Electric"}
BACNET_PROPS = [("object_name", 77), ("vendor_name", 121), ("model_name", 70), ("firmware", 44), ("application_version", 12),
                ("location", 58), ("description", 28)]


# --------------------------------------------------------------------------- transport helpers

def tcp(host: str, port: int, timeout: float):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    return s


def recv_some(s, n: int = 65536) -> bytes:
    try:
        return s.recv(n)
    except socket.timeout:
        return b""


def recv_exact(s, n: int) -> bytes:
    b = b""
    while len(b) < n:
        ch = s.recv(n - len(b))
        if not ch:
            raise ConnectionError("closed")
        b += ch
    return b


def udp(host: str, port: int, data: bytes, timeout: float) -> bytes:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(data, (host, port))
        return s.recvfrom(65536)[0]
    except OSError:
        return b""
    finally:
        s.close()


def clean(b: bytes) -> str:
    return b.split(b"\x00")[0].decode("latin-1", "replace").strip()


# --------------------------------------------------------------------------- Modbus

def modbus_request(tid: int, unit: int) -> bytes:
    pdu = b"\x2b\x0e\x01\x00"                                  # Read Device Identification, basic, from object 0
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def parse_modbus(resp: bytes) -> dict | None:
    if len(resp) < 9 or resp[2:4] != b"\x00\x00":
        return None
    fc = resp[7]
    if fc == 0xAB:
        return {"exception": resp[8]}
    if fc != 0x2B or resp[8] != 0x0E or len(resp) < 14:
        return None
    n, off, objs = resp[13], 14, {}
    for _ in range(n):
        if off + 2 > len(resp):
            break
        oid, ln = resp[off], resp[off + 1]
        objs[oid] = resp[off + 2:off + 2 + ln].decode("latin-1", "replace")
        off += 2 + ln
    return {"vendor": objs.get(0, ""), "product": objs.get(1, ""), "revision": objs.get(2, "")}


def modbus(host: str, port: int, timeout: float) -> dict | None:
    for unit in (0, 1, 255):
        try:
            with tcp(host, port, timeout) as s:
                s.sendall(modbus_request(0x1A00 + unit, unit))
                hdr = recv_exact(s, 7)
                ln = struct.unpack_from(">H", hdr, 4)[0]
                if not 2 <= ln <= 260:
                    return None
                r = parse_modbus(hdr + recv_exact(s, ln - 1))
        except (OSError, ConnectionError):
            return None
        if r is None:
            return None
        if "exception" not in r:
            return dict(r, unit=unit)
        last = dict(r, unit=unit)
    return {"vendor": "", "product": "", "revision": "", "unit": last["unit"],
            "note": "Modbus answers (exception %d to device identification)" % last["exception"]}


# --------------------------------------------------------------------------- Siemens S7

def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


def cotp_cr(dst_tsap: int) -> bytes:
    params = b"\xc0\x01\x0a" + b"\xc1\x02\x01\x00" + b"\xc2\x02" + struct.pack(">H", dst_tsap)
    return tpkt(bytes([6 + len(params), 0xE0, 0, 0, 0, 1, 0]) + params)


S7_SETUP = tpkt(b"\x02\xf0\x80" + b"\x32\x01\x00\x00\x00\x01\x00\x08\x00\x00" + b"\xf0\x00\x00\x01\x00\x01\x01\xe0")


def szl_request(szl_id: int, index: int = 0, ref: int = 2) -> bytes:
    params = b"\x00\x01\x12\x04\x11\x44\x01\x00"
    data = b"\xff\x09\x00\x04" + struct.pack(">HH", szl_id, index)
    return tpkt(b"\x02\xf0\x80" + struct.pack(">BBHHHH", 0x32, 7, 0, ref, len(params), len(data)) + params + data)


def tpkt_read(s) -> bytes:
    h = recv_exact(s, 4)
    if h[0] != 3:
        raise ValueError("not TPKT")
    return recv_exact(s, struct.unpack(">H", h[2:4])[0] - 4)


def parse_szl(pkt: bytes) -> list:
    """S7 userdata response (after TPKT) -> [(index, item bytes)]."""
    if len(pkt) < 3 or pkt[1] != 0xF0:
        return []
    s7 = pkt[3:]
    if len(s7) < 12 or s7[0] != 0x32 or s7[1] != 7:
        return []
    plen, dlen = struct.unpack_from(">HH", s7, 6)
    data = s7[10 + plen:10 + plen + dlen]
    if len(data) < 12 or data[0] != 0xFF:
        return []
    item_len, count = struct.unpack_from(">HH", data, 8)
    items, off = [], 12
    for _ in range(count):
        it = data[off:off + item_len]
        if len(it) < item_len or item_len < 2:
            break
        items.append((struct.unpack_from(">H", it)[0], it[2:]))
        off += item_len
    return items


def s7(host: str, port: int, timeout: float) -> dict | None:
    for tsap in (0x0102, 0x0200, 0x0101):
        try:
            with tcp(host, port, timeout) as s:
                s.sendall(cotp_cr(tsap))
                cc = tpkt_read(s)
                if len(cc) < 2 or cc[1] != 0xD0:
                    continue
                s.sendall(S7_SETUP)
                ack = tpkt_read(s)
                if len(ack) < 4 or ack[3] != 0x32:
                    continue
                out = {"tsap": "0x%04x" % tsap}
                s.sendall(szl_request(0x0011, 0, 2))
                for idx, it in parse_szl(tpkt_read(s)):
                    if idx == 1:
                        out["order_number"] = clean(it[:20])
                    elif idx == 6 and len(it) >= 26:
                        out.setdefault("hardware", clean(it[:20]))
                    elif idx == 7 and len(it) >= 26:
                        ausbg, ausbe = struct.unpack_from(">HH", it, 22)
                        if ausbg >> 8 == ord("V"):
                            out["firmware"] = "V%d.%d.%d" % (ausbg & 0xFF, ausbe >> 8, ausbe & 0xFF)
                s.sendall(szl_request(0x001C, 0, 3))
                names = {1: "system_name", 2: "module_name", 3: "plant_id", 4: "copyright", 5: "serial", 7: "module_type",
                         11: "location"}
                for idx, it in parse_szl(tpkt_read(s)):
                    if idx in names and clean(it[:32]):
                        out[names[idx]] = clean(it[:32])
                return out
        except (OSError, ConnectionError, ValueError, struct.error):
            continue
    return None


# --------------------------------------------------------------------------- EtherNet/IP

LIST_IDENTITY = struct.pack("<HHII8sI", 0x63, 0, 0, 0, b"icsaudit", 0)


def parse_list_identity(r: bytes) -> dict | None:
    if len(r) < 26 or struct.unpack_from("<H", r)[0] != 0x63:
        return None
    count = struct.unpack_from("<H", r, 24)[0]
    if not count or len(r) < 26 + 4 + 2 + 16 + 14:
        return None
    off = 26 + 4 + 2 + 16
    vendor, dtype, pcode = struct.unpack_from("<HHH", r, off)
    rmaj, rmin = r[off + 6], r[off + 7]
    serial = struct.unpack_from("<I", r, off + 10)[0]
    nlen = r[off + 14]
    name = r[off + 15:off + 15 + nlen].decode("latin-1", "replace")
    ip = socket.inet_ntoa(r[26 + 4 + 2 + 4:26 + 4 + 2 + 8])
    return {"vendor": ENIP_VENDORS.get(vendor, "vendor id %d" % vendor), "vendor_id": vendor, "device_type": dtype,
            "product_code": pcode, "revision": "%d.%03d" % (rmaj, rmin), "serial": "0x%08x" % serial, "product": name,
            "device_ip": ip}


def enip(host: str, port: int, timeout: float) -> dict | None:
    try:
        with tcp(host, port, timeout) as s:
            s.sendall(LIST_IDENTITY)
            h = recv_exact(s, 24)
            ln = struct.unpack_from("<H", h, 2)[0]
            return parse_list_identity(h + recv_exact(s, min(ln, 4096)))
    except (OSError, ConnectionError, struct.error):
        return None


# --------------------------------------------------------------------------- BACnet/IP

def bvlc(npdu_apdu: bytes) -> bytes:
    return struct.pack(">BBH", 0x81, 0x0A, len(npdu_apdu) + 4) + npdu_apdu


WHO_IS = bvlc(b"\x01\x00" + b"\x10\x08")


def apdu_of(r: bytes) -> bytes:
    """The APDU of a BACnet/IP datagram (BVLC + NPDU stripped)."""
    if len(r) < 6 or r[0] != 0x81:
        return b""
    npdu = r[4:]
    ctrl = npdu[1]
    off = 2
    if ctrl & 0x20:                                           # destination present
        off += 3 + npdu[off + 2]
    if ctrl & 0x08:                                           # source present
        off += 3 + npdu[off + 2]
    if ctrl & 0x20:
        off += 1                                              # hop count
    return npdu[off:]


def parse_i_am(r: bytes) -> dict | None:
    apdu = apdu_of(r)
    if len(apdu) < 7 or apdu[0] != 0x10 or apdu[1] != 0x00 or apdu[2] != 0xC4:
        return None
    oid = struct.unpack_from(">I", apdu, 3)[0]
    out = {"instance": oid & 0x3FFFFF}
    # max-apdu (unsigned), segmentation (enumerated), vendor id (unsigned)
    p = 7
    vals = []
    while p < len(apdu) and len(vals) < 3:
        tag = apdu[p]
        ln = tag & 0x07
        vals.append(int.from_bytes(apdu[p + 1:p + 1 + ln], "big"))
        p += 1 + ln
    if len(vals) == 3:
        out["vendor_id"] = vals[2]
    return out


def read_property(instance: int, prop: int, invoke: int) -> bytes:
    oid = (8 << 22) | instance
    apdu = bytes([0x00, 0x05, invoke, 0x0C, 0x0C]) + struct.pack(">I", oid) + bytes([0x19, prop])
    return bvlc(b"\x01\x04" + apdu)


def parse_char_string(r: bytes) -> str | None:
    """Complex-ACK of ReadProperty: 30 id 0c | 0c oid(4) | 19 prop | 3e value 3f."""
    a = apdu_of(r)
    if len(a) < 12 or a[0] >> 4 != 3 or a[2] != 0x0C or a[3] != 0x0C:
        return None
    i = 8 + (2 if a[8] == 0x19 else 3 if a[8] == 0x1A else 99)
    if i >= len(a) - 1 or a[i] != 0x3E:
        return None
    r = a
    tag = r[i + 1]
    if tag >> 4 != 7:                                         # application tag 7 = character string
        return None
    ln, p = tag & 0x07, i + 2
    if ln == 5:
        ln, p = r[p], p + 1
    return r[p + 1:p + ln].decode("utf-8", "replace") if ln > 0 else ""


def bacnet(host: str, port: int, timeout: float) -> dict | None:
    r = udp(host, port, WHO_IS, timeout)
    ia = parse_i_am(r) if r else None
    if not ia:
        return None
    out = dict(ia)
    for i, (name, pid) in enumerate(BACNET_PROPS):
        v = parse_char_string(udp(host, port, read_property(ia["instance"], pid, 10 + i), timeout))
        if v:
            out[name] = v
    return out


# --------------------------------------------------------------------------- Niagara Fox, Omron FINS, IEC 104, DNP3

FOX_HELLO = b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n"


def fox(host: str, port: int, timeout: float) -> dict | None:
    try:
        with tcp(host, port, timeout) as s:
            s.sendall(FOX_HELLO)
            data = b""
            while b"};;" not in data and len(data) < 8192:
                ch = recv_some(s, 4096)
                if not ch:
                    break
                data += ch
    except OSError:
        return None
    if not data.startswith(b"fox a"):
        return None
    kv = dict(re.findall(r"^([\w.]+)=\w:(.*)$", data.decode("latin-1", "replace"), re.M))
    return {k: kv[f] for k, f in (("station", "station.name"), ("host_name", "hostName"), ("host_address", "hostAddress"),
                                    ("app_name", "app.name"), ("app_version", "app.version"), ("vm", "vm.version"),
                                    ("os", "os.name"), ("brand", "brandId")) if kv.get(f)}


FINS_READ = bytes.fromhex("800002000000006300ef050100")


def fins(host: str, port: int, timeout: float) -> dict | None:
    r = udp(host, port, FINS_READ, timeout)
    if len(r) < 14 or r[0] & 0xC0 != 0xC0 or r[10:12] != b"\x05\x01":
        return None
    if r[12:14] != b"\x00\x00":
        return {"note": "FINS answers (end code %s)" % r[12:14].hex()}
    return {"model": clean(r[14:34]), "version": clean(r[34:54])}


def iec104(host: str, port: int, timeout: float) -> dict | None:
    try:
        with tcp(host, port, timeout) as s:
            s.sendall(b"\x68\x04\x43\x00\x00\x00")                # TESTFR act
            r = recv_some(s, 64)
    except OSError:
        return None
    if r[:2] == b"\x68\x04" and len(r) >= 6 and r[2] == 0x83:
        return {"apci": "TESTFR con"}
    if r[:1] == b"\x68":
        return {"apci": "answered 0x%02x" % r[2] if len(r) > 2 else "answered"}
    return None


def dnp3_crc(data: bytes) -> bytes:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", ~crc & 0xFFFF)


def dnp3_link_status(dst: int, src: int = 3) -> bytes:
    hdr = b"\x05\x64\x05\xc9" + struct.pack("<HH", dst, src)
    return hdr + dnp3_crc(hdr)


def dnp3(host: str, port: int, timeout: float) -> dict | None:
    for dst in (1, 10, 0, 1024):
        try:
            with tcp(host, port, timeout) as s:
                s.sendall(dnp3_link_status(dst))
                r = recv_some(s, 292)
        except OSError:
            return None
        if r[:2] == b"\x05\x64" and len(r) >= 10:
            return {"outstation": struct.unpack_from("<H", r, 6)[0], "function": r[3] & 0x0F}
    return None


# --------------------------------------------------------------------------- run

PROTOCOLS = [
    # name, port, transport, probe, severity, label
    ("modbus", 502, "tcp", modbus, "high", "Modbus/TCP"),
    ("s7", 102, "tcp", s7, "high", "Siemens S7comm"),
    ("enip", 44818, "tcp", enip, "high", "EtherNet/IP (CIP)"),
    ("bacnet", 47808, "udp", bacnet, "high", "BACnet/IP"),
    ("fins", 9600, "udp", fins, "high", "Omron FINS"),
    ("iec104", 2404, "tcp", iec104, "high", "IEC 60870-5-104"),
    ("dnp3", 20000, "tcp", dnp3, "high", "DNP3"),
    ("fox", 1911, "tcp", fox, "medium", "Niagara Fox"),
]


def summary(proto: str, d: dict) -> tuple[str, str, str]:
    """-> (vendor / product, firmware, names)"""
    if proto == "modbus":
        return " ".join(x for x in (d.get("vendor"), d.get("product")) if x) or d.get("note", ""), d.get("revision", ""), "unit %s" % d.get("unit")
    if proto == "s7":
        return " ".join(x for x in (d.get("module_type"), d.get("order_number")) if x), d.get("firmware", ""), \
            ", ".join("%s=%s" % (k, d[k]) for k in ("system_name", "module_name", "plant_id", "serial") if d.get(k))
    if proto == "enip":
        return "%s %s" % (d["vendor"], d["product"]), d["revision"], "serial %s, device ip %s" % (d["serial"], d["device_ip"])
    if proto == "bacnet":
        return " ".join(x for x in (d.get("vendor_name"), d.get("model_name")) if x) or "vendor id %s" % d.get("vendor_id"), \
            d.get("firmware") or d.get("application_version", ""), \
            ", ".join("%s=%s" % (k, d[k]) for k in ("instance", "object_name", "location") if d.get(k) not in (None, ""))
    if proto == "fins":
        return d.get("model", "") or d.get("note", ""), d.get("version", ""), ""
    if proto == "fox":
        return " ".join(x for x in (d.get("brand"), d.get("app_name")) if x), d.get("app_version", ""), \
            ", ".join("%s=%s" % (k, d[k]) for k in ("station", "host_name", "os") if d.get(k))
    if proto == "dnp3":
        return "DNP3 outstation", "", "address %s" % d.get("outstation")
    return "IEC 104 station", "", "answers TESTFR (%s)" % d.get("apci", "")


def probe(host: str, args) -> list:
    rows = []
    for name, port, transport, fn, sev, label in PROTOCOLS:
        if args.only and name not in args.only or name in args.skip:
            continue
        try:
            d = fn(host, port, args.timeout)
        except Exception as e:                                       # a broken device must not stop the scan
            core.debug("%s %s: %s" % (host, name, e))
            d = None
        if d is None:
            continue
        what, fw, names = summary(name, d)
        rows.append({"host": host, "port": port, "transport": transport, "protocol": label, "device": what, "firmware": fw,
                     "names": names, "_proto": name, "_sev": sev, "raw": d})
    return rows


def findings(rows: list) -> list[core.Finding]:
    out = []
    why = {"modbus": "Modbus has no authentication: any client can write coils and registers, i.e. change set points or switch outputs",
           "s7": "S7comm has no authentication on most CPUs (protection levels are often off): any client can read and write process data, download programs or stop the CPU",
           "enip": "CIP over EtherNet/IP has no authentication on most devices: any client can read and write tags and reset the module",
           "bacnet": "BACnet/IP has no authentication: any client can write present values and priorities (heating, access doors, ventilation)",
           "fins": "FINS has no authentication: any client can write PLC memory and change the operating mode",
           "iec104": "IEC 104 has no authentication (IEC 62351 is rarely deployed): any client that opens a session can send commands to the outstation",
           "dnp3": "DNP3 without Secure Authentication accepts control commands from any master",
           "fox": "Niagara Fox discloses the station, host and software; older Niagara versions had authentication bypasses"}
    for r in rows:
        p = r["_proto"]
        out.append(core.Finding(r["host"], r["port"], "ics-%s-exposed" % p, "%s device reachable: %s" % (r["protocol"], r["device"] or r["names"] or "identified"),
                                r["_sev"], "%s answered an identification request on %s/%d%s. %s. Reaching it from this network "
                                "means the IT / OT segmentation does not hold." % (
                                    r["protocol"], r["transport"], r["port"],
                                    " (%s)" % "; ".join(x for x in (r["device"], r["firmware"] and "firmware " + r["firmware"], r["names"]) if x)
                                    if (r["device"] or r["firmware"] or r["names"]) else "", why[p]),
                                {k: v for k, v in r["raw"].items() if v not in (None, "")},
                                "Put control devices behind an industrial firewall / DMZ (IEC 62443 zones and conduits) that "
                                "allows the protocol only from the engineering stations and SCADA servers; enable the "
                                "device's protection features (S7 access levels, CIP Security, BACnet/SC, DNP3-SA)."))
    return out


async def run(args) -> int:
    targets = core.build_targets(args, services=("modbus", "iso-tsap", "EtherNetIP-2", "bacnet", "iec-104", "dnp", "niagara-fox"),
                                 ports=(502, 102, 44818, 47808, 2404, 20000, 1911, 9600))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("icsaudit", __version__, targets=len(hosts))
    core.info("icsaudit: %d host(s)" % len(hosts), args.quiet)
    found = await core.run_all(hosts, lambda h: asyncio.to_thread(probe, h, args), args.concurrency, args.rate, not args.quiet, "hosts")
    rows = [r for rs in found if rs for r in rs]
    report.findings = findings(rows)
    for r in rows:
        for k in ("_proto", "_sev"):
            r.pop(k, None)
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("protocol", "PROTOCOL"), ("device", "DEVICE"), ("firmware", "FIRMWARE"), ("names", "NAMES")]


def parser():
    p = core.base_parser("icsaudit", "Find PLCs, RTUs and building-automation controllers reachable from the IT network and "
                         "identify them read-only: Modbus, Siemens S7, EtherNet/IP, BACnet, Omron FINS, IEC 104, DNP3, "
                         "Niagara Fox.", __version__,
                         epilog="examples:\n  icsaudit 10.20.0.0/24\n  icsaudit --from portprobe.json -o ics.json\n"
                                "  icsaudit 10.20.0.15 --only s7,modbus")
    g = p.add_argument_group("checks")
    names = ",".join(x[0] for x in PROTOCOLS)
    g.add_argument("--only", type=lambda s: [x.strip() for x in s.split(",") if x.strip()], default=[],
                   help="only these protocols (%s)" % names)
    g.add_argument("--skip", type=lambda s: [x.strip() for x in s.split(",") if x.strip()], default=[], help="leave these protocols out")
    p.set_defaults(concurrency=16, timeout=4.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
