#!/usr/bin/env python3
"""
checksum_pcap.py - Recalcula los checksums de una captura (pcap o pcapng) y cuenta
los acarreos de fin de vuelta. Solo libreria estandar.

Cubre: cabecera IPv4, UDP y TCP (IPv4/IPv6, con pseudo-cabecera), ICMP y ICMPv6.

Uso:
  python3 checksum_pcap.py captura.pcapng
  python3 checksum_pcap.py captura.pcapng --proto udp --puerto 53 --csv dns.csv
  python3 checksum_pcap.py captura.pcapng --resumen      (acarreos por protocolo)
  python3 checksum_pcap.py captura.pcapng --exportar 12 paquete12.bin
        -> guarda los bytes sobre los que se calcula el checksum (pseudo-cabecera +
           segmento con el campo checksum en cero) para alimentar la MT:
           python3 mt_tools.py cinta --archivo paquete12.bin --palabras 6

Columnas:
  almacenado / calculado : checksum que viaja en el paquete vs. el recalculado
  coincide               : si | NO | offload? (ver nota) | ck=0 (UDP/IPv4 con checksum 0)
                           | parcial (el campo trae solo la suma de la pseudo-cabecera: offload
                             tipico de loopback o de paquetes salientes)
  palabras               : palabras de 16 bits sumadas (incluida la pseudo-cabecera)
  acarreos_inm           : acarreos de fin de vuelta con suma inmediata
  marcas_dif             : acarreos acumulados en la variante diferida (RFC 1071)
  entropia               : entropia de Shannon de la carga util, en bits/byte (max 8)

Nota sobre checksum offload: en paquetes SALIENTES capturados en el mismo equipo, la
tarjeta de red calcula el checksum despues de que Wireshark lo captura, por lo que
suele verse 0 o un valor distinto. No es un error del script. Valida con paquetes
entrantes, o captura en otro equipo / en un puerto espejo.
"""
import argparse
import csv
import math
import socket
import struct
import sys
from collections import Counter


# ---------------------------------------------------------------- checksum
def palabras(datos: bytes):
    if len(datos) % 2:
        datos += b"\x00"
    return [(datos[i] << 8) | datos[i + 1] for i in range(0, len(datos), 2)]


def analizar_suma(datos: bytes):
    """Devuelve (suma plegada, acarreos inmediatos, marcas diferidas, n palabras)."""
    ws = palabras(datos)
    acc, inm = 0, 0
    for w in ws:
        acc += w
        if acc > 0xFFFF:
            acc = (acc & 0xFFFF) + 1
            inm += 1
    a16, marcas = 0, 0
    for w in ws:
        a16 += w
        if a16 > 0xFFFF:
            a16 &= 0xFFFF
            marcas += 1
    return acc, inm, marcas, len(ws)


def entropia(b: bytes):
    if not b:
        return 0.0
    n = len(b)
    return abs(-sum(c / n * math.log2(c / n) for c in Counter(b).values()))


# ---------------------------------------------------------------- lectura pcap / pcapng
def leer_capturas(ruta):
    d = open(ruta, "rb").read()
    if d[:4] == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(d)
        return
    m = d[:4]
    if m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif m in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        sys.exit("Formato no reconocido (se esperaba pcap o pcapng).")
    lt = struct.unpack(e + "I", d[20:24])[0]
    pos = 24
    while pos + 16 <= len(d):
        _, _, incl, orig = struct.unpack(e + "IIII", d[pos:pos + 16])
        pos += 16
        yield lt, d[pos:pos + incl], orig
        pos += incl


def _pcapng(d):
    e, pos, ifs = "<", 0, []
    while pos + 12 <= len(d):
        tipo = struct.unpack("<I", d[pos:pos + 4])[0]
        if d[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            e = "<" if d[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            ifs = []
        tipo = struct.unpack(e + "I", d[pos:pos + 4])[0]
        largo = struct.unpack(e + "I", d[pos + 4:pos + 8])[0]
        cuerpo = d[pos + 8:pos + largo - 4]
        if tipo == 1:
            ifs.append(struct.unpack(e + "H", cuerpo[:2])[0])
        elif tipo == 6:
            ifid, _, _, cap, orig = struct.unpack(e + "IIIII", cuerpo[:20])
            yield (ifs[ifid] if ifid < len(ifs) else 1), cuerpo[20:20 + cap], orig
        elif tipo == 3:
            orig = struct.unpack(e + "I", cuerpo[:4])[0]
            yield (ifs[0] if ifs else 1), cuerpo[4:4 + orig], orig
        pos += largo


# ---------------------------------------------------------------- disecciones
def capa3(lt, d):
    """Devuelve (version IP, bytes desde la cabecera IP) o None."""
    if lt == 1 and len(d) >= 14:
        et, off = struct.unpack("!H", d[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(d) >= off + 4:
            et, off = struct.unpack("!H", d[off + 2:off + 4])[0], off + 4
        return {0x0800: 4, 0x86DD: 6}.get(et), d[off:]
    if lt == 113 and len(d) >= 16:
        et = struct.unpack("!H", d[14:16])[0]
        return {0x0800: 4, 0x86DD: 6}.get(et), d[16:]
    if lt in (0, 108) and len(d) >= 5:
        return d[4] >> 4, d[4:]
    if lt in (101, 228, 229) and d:
        return d[0] >> 4, d
    return None, b""


def disecar(lt, d, orig):
    """Devuelve dict con los campos del paquete o None si no es IP."""
    ver, ip = capa3(lt, d)
    if ver not in (4, 6) or len(ip) < 20:
        return None
    r = {"truncado": len(d) < orig}
    if ver == 4:
        ihl = (ip[0] & 15) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        frag = struct.unpack("!H", ip[6:8])[0]
        proto = ip[9]
        src, dst = ip[12:16], ip[16:20]
        r.update(ver=4, src=socket.inet_ntoa(src), dst=socket.inet_ntoa(dst), proto_n=proto,
                 fragmento=bool(frag & 0x3FFF),
                 cab=ip[:ihl], cab_ck_pos=10)
        seg = ip[ihl:tot]
        pseudo = lambda n: src + dst + bytes([0, proto]) + struct.pack("!H", n)
    else:
        if len(ip) < 40:
            return None
        nh, plen = ip[6], struct.unpack("!H", ip[4:6])[0]
        src, dst = ip[8:24], ip[24:40]
        off, frag = 40, False
        while nh in (0, 43, 60, 44) and off + 8 <= len(ip):
            if nh == 44:
                frag = True
            nh, off = ip[off], off + 8 + (ip[off + 1] * 8 if nh != 44 else 0)
        r.update(ver=6, src=socket.inet_ntop(socket.AF_INET6, src),
                 dst=socket.inet_ntop(socket.AF_INET6, dst), proto_n=nh, fragmento=frag, cab=None)
        seg = ip[off:40 + plen]
        proto = nh
        pseudo = lambda n: src + dst + struct.pack("!I", n) + b"\x00\x00\x00" + bytes([proto])
    r["seg"], r["pseudo"] = seg, pseudo
    return r


def verificar_campo(nombre, bytes_sumados, almacenado, extra, pseudo=b""):
    suma, inm, marcas, n = analizar_suma(bytes_sumados)
    parcial = analizar_suma(pseudo)[0] if pseudo else None
    calc = (~suma) & 0xFFFF
    if nombre == "udp" and calc == 0:
        calc = 0xFFFF                          # RFC 768
    if nombre == "udp" and almacenado == 0 and extra.get("ver") == 4:
        coincide = "ck=0"                      # UDP/IPv4: sin checksum u offload
    elif calc == almacenado:
        coincide = "si"
    elif parcial is not None and almacenado in (parcial, parcial % 0xFFFF):
        coincide = "parcial"
    elif almacenado == 0:
        coincide = "offload?"
    else:
        coincide = "NO"
    return calc, coincide, inm, marcas, n


PUERTOS = {53: "DNS", 80: "HTTP", 8080: "HTTP", 443: "TLS/QUIC", 853: "DoT"}


def aplicacion(campo, sp, dp):
    """Etiqueta por puerto conocido: TCP/443 = TLS, UDP/443 = QUIC."""
    for pto in (sp, dp):
        if pto in PUERTOS:
            app = PUERTOS[pto]
            if app == "TLS/QUIC":
                app = "TLS" if campo == "tcp" else "QUIC"
            return app
    return "IP" if campo == "ip" else "otro"


def resumen_protocolos(filas):
    """Acarreos por palabra y entropia media por aplicacion (solo paquetes con carga)."""
    grupos = {}
    for f in filas:
        if f["campo"] == "ip" or f["entropia"] in ("", 0.0):
            continue
        grupos.setdefault((f["aplicacion"], f["campo"]), []).append(f)
    print("\nResumen por protocolo (paquetes con carga util):")
    print("aplicacion | transporte | paquetes | palabras | acarreos | acarreos/palabra | entropia media")
    out = []
    for (app, tr), fs in sorted(grupos.items()):
        w = sum(f["palabras"] for f in fs)
        a = sum(f["acarreos_inm"] for f in fs)
        e = sum(f["entropia"] for f in fs) / len(fs)
        out.append((app, tr, len(fs), w, a, round(a / w, 3), round(e, 3)))
        print(" | ".join(str(x) for x in out[-1]))
    return out


def procesar(args):
    filas = []
    for num, (lt, datos, orig) in enumerate(leer_capturas(args.captura), 1):
        p = disecar(lt, datos, orig)
        if not p:
            continue
        nombres = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6"}
        proto = nombres.get(p["proto_n"], str(p["proto_n"]))
        seg = p["seg"]
        sp = dp = ""
        campos = []                              # (nombre, bytes sumados, almacenado, pseudo)
        carga = b""

        if p["ver"] == 4 and p["cab"] is not None:
            cab = bytearray(p["cab"])
            alm = struct.unpack("!H", cab[10:12])[0]
            cab[10:12] = b"\x00\x00"
            campos.append(("ip", bytes(cab), alm, b""))

        ck_pos = {"tcp": 16, "udp": 6, "icmp": 2, "icmp6": 2}.get(proto)
        if ck_pos is not None and len(seg) > ck_pos + 1 and not p["fragmento"] and not p["truncado"]:
            if proto in ("tcp", "udp") and len(seg) >= 4:
                sp, dp = struct.unpack("!HH", seg[:4])
            alm = struct.unpack("!H", seg[ck_pos:ck_pos + 2])[0]
            s0 = bytearray(seg)
            s0[ck_pos:ck_pos + 2] = b"\x00\x00"
            usa_pseudo = p["ver"] == 6 or proto in ("tcp", "udp")
            ps = p["pseudo"](len(seg)) if usa_pseudo else b""
            campos.append((proto, ps + bytes(s0), alm, ps))
            if proto == "tcp" and len(seg) >= 13:
                carga = seg[(seg[12] >> 4) * 4:]
            elif proto == "udp":
                carga = seg[8:]
            else:
                carga = seg[8:] if proto.startswith("icmp") else b""

        for nombre, sumados, alm, ps in campos:
            if args.proto and nombre != args.proto:
                continue
            if args.puerto and args.puerto not in (sp, dp):
                continue
            calc, ok, inm, marcas, nw = verificar_campo(nombre, sumados, alm, p, ps)
            filas.append({
                "n": num, "campo": nombre, "ip": p["ver"], "origen": p["src"], "destino": p["dst"],
                "sport": sp, "dport": dp, "bytes_sumados": len(sumados),
                "almacenado": f"0x{alm:04X}", "calculado": f"0x{calc:04X}", "coincide": ok,
                "palabras": nw, "acarreos_inm": inm, "marcas_dif": marcas,
                "entropia": round(entropia(carga), 3) if nombre != "ip" else "",
                "aplicacion": aplicacion(nombre, sp, dp),
                "_bytes": sumados,
            })
            if args.max and len(filas) >= args.max:
                return filas
    return filas


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("captura")
    ap.add_argument("--proto", choices=["ip", "tcp", "udp", "icmp", "icmp6"])
    ap.add_argument("--puerto", type=int)
    ap.add_argument("--max", type=int, default=0)
    ap.add_argument("--csv")
    ap.add_argument("--resumen", action="store_true", help="acarreos por palabra y entropia por protocolo")
    ap.add_argument("--exportar", nargs=2, metavar=("N", "ARCHIVO"),
                    help="numero de paquete (como en Wireshark) y archivo .bin de salida")
    args = ap.parse_args()

    filas = procesar(args)
    if args.exportar:
        n = int(args.exportar[0])
        cand = [f for f in filas if f["n"] == n and f["campo"] != "ip"] or [f for f in filas if f["n"] == n]
        if not cand:
            sys.exit(f"El paquete {n} no esta entre los resultados (revisa --proto/--puerto).")
        open(args.exportar[1], "wb").write(cand[0]["_bytes"])
        print(f"Paquete {n}: {len(cand[0]['_bytes'])} bytes escritos en {args.exportar[1]}")
        return
    cols = [c for c in filas[0] if not c.startswith("_")] if filas else []
    print(" | ".join(cols))
    for f in filas:
        print(" | ".join(str(f[c]) for c in cols))
    resumen = Counter(f["coincide"] for f in filas)
    print("\nResumen:", dict(resumen), "- total:", len(filas))
    if args.resumen:
        resumen_protocolos(filas)
    if resumen.get("offload?") or resumen.get("NO") or resumen.get("ck=0") or resumen.get("parcial"):
        print("Aviso: hay desajustes; si son paquetes salientes de tu propio equipo, "
              "probablemente es checksum offload.")
    if args.csv and filas:
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(filas)
        print("CSV escrito en", args.csv)


if __name__ == "__main__":
    main()
