#!/usr/bin/env python3
"""
mt_tools.py - Maquina de Turing para el checksum de Internet (RFC 1071)

Genera los archivos .txt para morphett.info/turing, los simula en Python
(contando pasos y celdas) y los valida contra una referencia de CPU.

Uso:
  python3 mt_tools.py generar
  python3 mt_tools.py probar
  python3 mt_tools.py cinta 0xFFFF 0x0001            # cinta "A+B" para el simulador web
  python3 mt_tools.py cinta --archivo datos.bin --palabras 6
  python3 mt_tools.py experimentos --dato DNS=dns.bin --dato TLS=tls.bin [--palabras 128] [--csv tabla.csv]
  python3 mt_tools.py escalado [--csv escalado.csv]
  python3 mt_tools.py incremental --cabecera ip.bin --campo 4 --nuevo 0x3F11

Formato de la cinta:   ACC+W1,W2,...,Wn      (todo en binario, 16 bits por palabra)
  - ACC es el acumulador (16 bits). Para sumar solo dos palabras: A+B.
  - La MT consume las palabras desde la derecha (la suma es conmutativa).
  - Simbolos: 0 1 + , x y #   (x,y = bit 0/1 ya procesado; # = marca de acarreo diferido)

Variantes:
  inmediato : (ingenua) acarreo de fin de vuelta (end-around carry) tras cada palabra.
  diferido  : RFC 1071 sec. 2(B), simplificada: los acarreos se cuentan (marcas '#',
              contador unario) y se pliegan al final. Con 32 bits reales la cinta
              seria mas larga; el contador unario evita eso y es equivalente.
  local     : (mejora algoritmica) la suma se escribe sobre la palabra que se suma, asi el
              acumulador viaja pegado a los datos. Costo lineal en vez de cuadratico,
              igual con cualquier dato y sin celdas extra.
  incremental: RFC 1624 ec. 3. Cinta HC,m,m' -> nuevo checksum sin volver a sumar todo.
Todas terminan con el complemento a uno (checksum = ~suma) si complemento=True.
"""
import argparse
import csv
import random
import sys


# ---------------------------------------------------------------- referencia CPU
def palabras(datos: bytes):
    if len(datos) % 2:
        datos += b"\x00"          # RFC 1071: rellenar con un byte cero
    return [(datos[i] << 8) | datos[i + 1] for i in range(0, len(datos), 2)]


def suma_inmediata(ws):
    """Suma en complemento a uno con acarreo de fin de vuelta tras cada palabra."""
    acc, acarreos = 0, 0
    for w in ws:
        acc += w
        if acc > 0xFFFF:
            acc = (acc & 0xFFFF) + 1
            acarreos += 1
    return acc, acarreos


def suma_diferida(ws):
    """Acumula en 16 bits contando los acarreos; los pliega al final."""
    acc, marcas = 0, 0
    for w in ws:
        acc += w
        if acc > 0xFFFF:
            acc &= 0xFFFF
            marcas += 1
    s = acc + marcas
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return s, marcas


# ---------------------------------------------------------------- generador de la MT
def reglas(modo="inmediato", complemento=True):
    R = []

    def add(e, s, w, d, n):
        R.append((e, s, w, d, n))

    ret = lambda c: "0" if c == 0 else "ret1"      # estado inicial = "0" = ret con acarreo 0
    dif = modo == "diferido"
    z, u = ("1", "0") if complemento else ("0", "1")  # simbolo de salida de un 0 / de un 1

    for c in (0, 1):
        r, rd, e = ret(c), f"rd{c}", f"eac{c}"
        # ret: ir al extremo derecho de la cinta, luego leer el ultimo simbolo
        for s in "01+,xy" + ("#" if dif else ""):
            add(r, s, s, "r", r)
        add(r, "_", "_", "l", rd)
        # rd: leer y borrar el ultimo bit de B; si es ',' o '+' la palabra termino
        for b in "01":
            add(rd, b, "_", "l", f"go{c}{b}")
        add(rd, ",", "_", "l", e)
        if dif:
            add(rd, "+", "+", "l", f"dnf{c}")
        else:
            add(rd, "+", "_", "l", f"fin{c}")
        # eac: ir hasta el '+' y entrar al acumulador por su bit menos significativo
        for s in "01,":
            add(e, s, s, "l", e)
        add(e, "+", "+", "l", f"dn{c}" if dif else f"inc{c}")
        # go / fa: llevar el bit b al primer bit sin procesar del acumulador y sumar
        for b in "01":
            g, fa = f"go{c}{b}", f"fa{c}{b}"
            for s in "01,":
                add(g, s, s, "l", g)
            add(g, "+", "+", "l", fa)
            for s in "xy":
                add(fa, s, s, "l", fa)
            for a in "01":
                t = int(a) + int(b) + c
                add(fa, a, "xy"[t % 2], "r", ret(t // 2))

    if not dif:
        # incrementar el acumulador (acarreo de fin de vuelta) y normalizar x,y -> 0,1
        add("inc0", "x", "0", "l", "inc0")
        add("inc0", "y", "1", "l", "inc0")
        add("inc0", "_", "_", "r", "0")
        add("inc1", "y", "0", "l", "inc1")
        add("inc1", "x", "1", "l", "inc0")
        add("inc1", "_", "_", "r", "0")      # desbordamiento: inalcanzable (suma <= 0xFFFE)
        # ultima palabra: igual, pero escribiendo la salida final (con complemento)
        add("fin0", "x", z, "l", "fin0")
        add("fin0", "y", u, "l", "fin0")
        add("fin0", "_", "_", "r", "halt")
        add("fin1", "y", z, "l", "fin1")
        add("fin1", "x", u, "l", "fin0")
        add("fin1", "_", "_", "r", "halt")
    else:
        for c in (0, 1):
            for nom, dest in (("dn", "0"), ("dnf", "f0")):
                d = f"{nom}{c}"
                add(d, "x", "0", "l", d)
                add(d, "y", "1", "l", d)
                if c == 0:
                    add(d, "_", "_", "r", dest)
                    add(d, "#", "#", "r", dest)
                else:                          # acarreo: anadir una marca '#' a la izquierda
                    add(d, "_", "#", "r", dest)
                    add(d, "#", "#", "l", f"mk{nom}")
        for nom, dest in (("dn", "0"), ("dnf", "f0")):
            m = f"mk{nom}"
            add(m, "#", "#", "l", m)
            add(m, "_", "#", "r", dest)
        # pliegue final: por cada '#', sumar 1 al acumulador (con fin de vuelta)
        for s in "01#":
            add("f0", s, s, "l", "f0")
        add("f0", "_", "_", "r", "f1")
        add("f1", "#", "_", "r", "fr")          # consumir una marca
        add("f1", "0", z, "r", "cm")            # sin marcas: complemento y fin
        add("f1", "1", u, "r", "cm")
        add("cm", "0", z, "r", "cm")
        add("cm", "1", u, "r", "cm")
        add("cm", "+", "_", "r", "halt")
        for s in "01#":
            add("fr", s, s, "r", "fr")
        add("fr", "+", "+", "l", "fi")
        add("fi", "1", "0", "l", "fi")           # incremento en el LSB, acarreo hacia la izquierda
        add("fi", "0", "1", "l", "fb")
        add("fi", "#", "#", "r", "fw")           # 0xFFFF + 1: dio 0x0000 -> fin de vuelta
        add("fi", "_", "_", "r", "fw")
        add("fw", "0", "0", "r", "fw")
        add("fw", "+", "+", "l", "fw2")
        add("fw2", "0", "1", "l", "fb")
        for s in "01#":
            add("fb", s, s, "l", "fb")
        add("fb", "_", "_", "r", "f1")
    return R



def reglas_local(complemento=True, incremental=False):
    """Variante 'local' (suma en sitio): el acumulador siempre esta pegado a la
    palabra que se suma. La suma L+R se escribe SOBRE R y L se borra; asi el
    resultado queda junto a la palabra siguiente y la distancia que recorre el
    cabezal por cada bit es fija (17 celdas), no crece con el mensaje.
    Cinta: W1,W2,...,Wn  (tambien acepta ACC+W1,... : '+' se trata como ',').
    incremental=True: RFC 1624 ec. 3. Cinta HC,m,m' -> HC' = ~(~HC + ~m + m').
    Primero complementa HC y m, luego suma igual que la variante local."""
    R = []
    add = lambda e, s, w, d, n: R.append((e, s, w, d, n))
    z, u = ("1", "0") if complemento else ("0", "1")
    ini = "s" if incremental else "0"
    if incremental:
        for b, nb in (("0", "1"), ("1", "0")):
            add("0", b, nb, "r", "0")            # complementar HC
        add("0", ",", ",", "r", "p1")
        for b, nb in (("0", "1"), ("1", "0")):
            add("p1", b, nb, "r", "p1")          # complementar m
        add("p1", ",", ",", "l", "bk")
        for s in "01,":
            add("bk", s, s, "l", "bk")           # volver al inicio
        add("bk", "_", "_", "r", "s")
    # ini: avanzar hasta el separador entre L (acumulador) y R (palabra)
    for s in "01":
        add(ini, s, s, "r", ini)
    for s in ",+":
        add(ini, s, s, "l", "L0")
    add(ini, "_", "_", "l", "solo")              # una sola palabra
    add("solo", "0", z, "l", "solo")
    add("solo", "1", u, "l", "solo")
    add("solo", "_", "_", "r", "halt")
    for c in (0, 1):
        L, B, E, T = f"L{c}", f"B{c}", f"E{c}", f"T{c}"
        # L: buscar a la izquierda el siguiente bit sin procesar del acumulador
        add(L, "x", "x", "l", L)
        for b in "01":
            add(L, b, "x", "r", f"G{c}{b}")
        add(L, "_", "_", "r", E)                 # acumulador agotado: fin de palabra
        for b in "01":
            G, H, A = f"G{c}{b}", f"H{c}{b}", f"A{c}{b}"
            add(G, "x", "x", "r", G)             # cruzar lo ya procesado de L
            for s in ",+":
                add(G, s, s, "r", H)
            for s in "01":
                add(H, s, s, "r", H)             # cruzar bits pendientes de R
            for s in "xy,_":
                add(H, s, s, "l", A)             # el bit anterior es el que toca
            for a in "01":
                t = int(a) + int(b) + c
                add(A, a, "xy"[t % 2], "l", f"B{t // 2}")
        # B: volver al separador con el nuevo acarreo
        for s in "01":
            add(B, s, s, "l", B)
        for s in ",+":
            add(B, s, s, "l", L)
        # E: borrar el acumulador (ya consumido) y el separador
        add(E, "x", "_", "r", E)
        for s in ",+":
            add(E, s, "_", "r", T)
        # T: ir al bit menos significativo de R (que ahora es la suma)
        for s in "xy":
            add(T, s, s, "r", T)
        add(T, ",", ",", "l", f"N{c}")           # quedan palabras: normalizar
        add(T, "_", "_", "l", f"F{c}")           # era la ultima: normalizar con salida final
    # N: sumar el acarreo de fin de vuelta y pasar x,y -> 0,1 (siempre 16 celdas)
    add("N0", "x", "0", "l", "N0")
    add("N0", "y", "1", "l", "N0")
    add("N0", "_", "_", "r", ini)                # la suma es el nuevo acumulador
    add("N1", "y", "0", "l", "N1")
    add("N1", "x", "1", "l", "N0")
    add("N1", "_", "_", "r", ini)                # inalcanzable (suma <= 0xFFFE)
    add("F0", "x", z, "l", "F0")
    add("F0", "y", u, "l", "F0")
    add("F0", "_", "_", "r", "halt")
    add("F1", "y", z, "l", "F1")
    add("F1", "x", u, "l", "F0")
    add("F1", "_", "_", "r", "halt")
    return R


def reglas_modo(modo, complemento=True):
    if modo == "local":
        return reglas_local(complemento)
    if modo == "incremental":
        return reglas_local(True, incremental=True)
    return reglas(modo, complemento)


def texto(modo="inmediato", complemento=True):
    R = reglas_modo(modo, complemento)
    if modo == "incremental":
        cab = ["; Actualizacion incremental del checksum (RFC 1624, ecuacion 3)",
               "; Entrada:  HC,m,m'  (checksum viejo, palabra vieja, palabra nueva; 16 bits c/u)",
               "; Salida:   HC' = ~(~HC + ~m + m').  Estado inicial: 0", ""]
    else:
        cab = [
            f"; Checksum de Internet (RFC 1071) - variante {modo} - "
            + ("salida = complemento a uno" if complemento else "salida = suma plegada"),
            "; Entrada:  ACC+W1,W2,...  (16 bits por palabra, binario). Estado inicial: 0",
            "; Para dos palabras:  A+B",
            "",
        ]
    cuerpo, previo = [], None
    for e, s, w, d, n in R:
        if previo is not None and e != previo and not (e[:2] == previo[:2]):
            cuerpo.append("")
        cuerpo.append(f"{e} {s} {w} {d} {n}")
        previo = e
    return "\n".join(cab + cuerpo) + "\n"


# ---------------------------------------------------------------- simulador
def cargar(txt):
    tabla = {}
    for linea in txt.splitlines():
        linea = linea.split(";")[0].strip()
        if linea:
            e, s, w, d, n = linea.split()
            if (e, s) in tabla:
                raise ValueError(f"regla duplicada para ({e}, {s})")
            tabla[(e, s)] = (w, d, n)
    return tabla


def ejecutar(tabla, cinta, max_pasos=2_000_000_000):
    """Simula con la semantica de morphett.info/turing (cabezal empieza en la
    primera celda de la entrada, estado 0, para al entrar en un estado 'halt...').
    Devuelve (salida sin blancos, pasos, celdas visitadas)."""
    # compilar a enteros para que sea rapido
    estados = {e for e, _ in tabla} | {n for _, _, n in tabla.values()} | {"0"}
    ids = {e: k for k, e in enumerate(sorted(estados))}
    simbolos = sorted({s for _, s in tabla} | {w for w, _, _ in tabla.values()} | set(cinta) | {"_"})
    sid = {s: k for k, s in enumerate(simbolos)}
    ns = len(simbolos)
    T = [None] * (len(ids) * ns)
    for (e, s), (w, d, n) in tabla.items():
        T[ids[e] * ns + sid[s]] = (sid[w], 1 if d == "r" else (-1 if d == "l" else 0), ids[n] * ns)
    halts = {ids[e] * ns for e in estados if e.startswith("halt")}
    blanco = sid["_"]
    margen = len(cinta) + 64
    t = bytearray([blanco]) * (len(cinta) + 2 * margen)
    for k, ch in enumerate(cinta):
        t[margen + k] = sid[ch]
    pos = lo = hi = margen
    base = ids["0"] * ns
    pasos = 0
    while base not in halts:
        r = T[base + t[pos]]
        if r is None:
            inv = {v * ns: k for k, v in ids.items()}
            raise RuntimeError(f"sin regla para ({inv[base]}, {simbolos[t[pos]]}) en la celda {pos - margen}")
        t[pos] = r[0]
        pos += r[1]
        base = r[2]
        pasos += 1
        if pos < lo:
            lo = pos
            if pos == 0:
                raise RuntimeError("cinta agotada a la izquierda")
        elif pos > hi:
            hi = pos
            if pos == len(t) - 1:
                t.extend(bytearray([blanco]) * margen)
        if pasos > max_pasos:
            raise RuntimeError("demasiados pasos")
    salida = "".join(simbolos[c] for c in t[lo:hi + 1]).replace("_", "")
    return salida, pasos, hi - lo + 1


def cinta_de(ws, acc=0):
    return f"{acc:016b}+" + ",".join(f"{w:016b}" for w in ws)


# ---------------------------------------------------------------- comandos
MODOS = (("inmediato", True), ("inmediato", False), ("diferido", True), ("diferido", False),
         ("local", True), ("local", False))
VARIANTES = (("inmediato", "inm"), ("diferido", "dif"), ("local", "loc"))


def nombre(modo, comp):
    if modo == "incremental":
        return "mt_incremental.txt"
    return f"mt_{'checksum' if comp else 'suma'}_{modo}.txt"


def cmd_generar(_):
    for modo, comp in MODOS + (("incremental", True),):
        with open(nombre(modo, comp), "w") as f:
            f.write(texto(modo, comp))
        print("escrito", nombre(modo, comp), f"({len(reglas_modo(modo, comp))} reglas)")


def incremental_ref(hc, m, m2):
    """RFC 1624 ec. 3: HC' = ~(~HC + ~m + m')."""
    s, _ = suma_inmediata([~hc & 0xFFFF, ~m & 0xFFFF, m2])
    return ~s & 0xFFFF


def cmd_probar(_):
    rnd = random.Random(7)
    fallos = 0
    tablas = {(m, c): cargar(texto(m, c)) for m, c in MODOS}

    def verificar(ws, etiqueta, dos_palabras):
        nonlocal fallos
        esperado, _ = suma_inmediata(ws)
        assert esperado == suma_diferida(ws)[0], "las referencias discrepan"
        cinta = f"{ws[0]:016b}+{ws[1]:016b}" if dos_palabras else cinta_de(ws)
        for (m, c), tb in tablas.items():
            out, pasos, _ = ejecutar(tb, cinta)
            exp = (~esperado & 0xFFFF) if c else esperado
            ok = out == f"{exp:016b}"
            fallos += not ok
            if dos_palabras or not ok:
                print(f"{'OK ' if ok else 'FALLA'} {etiqueta:<24}{m:<10}{'~' if c else ' '} "
                      f"-> {out} (0x{int(out, 2):04X}) pasos={pasos}")

    print("== Casos de validacion (dos palabras) ==")
    for a, b in [(0, 0), (0xFFFF, 1), (0x8000, 0x8000), (0xFFFF, 0xFFFF), (0xFFFE, 1), (0x1234, 0xEDCB)]:
        verificar([a, b], f"0x{a:04X}+0x{b:04X}", True)
    print("== Aleatorios (1 a 6 palabras, sesgados a 0 y 0xFFFF) ==")
    for _ in range(150):
        n = rnd.randint(1, 6)
        ws = [rnd.choice([0, 0xFFFF, 0x8000, rnd.getrandbits(16)]) for _ in range(n)]
        verificar(ws, str(ws), False)
    print("== Actualizacion incremental (RFC 1624) contra recalculo completo ==")
    ti = cargar(texto("incremental"))
    for k in range(60):
        cab = [rnd.getrandbits(16) for _ in range(10)]
        cab[5] = 0
        cab[5] = ~suma_inmediata(cab)[0] & 0xFFFF       # checksum valido
        campo = rnd.choice([0, 1, 2, 3, 4, 6, 7, 8, 9])
        nuevo = rnd.getrandbits(16)
        hc, m = cab[5], cab[campo]
        out, pasos, _ = ejecutar(ti, f"{hc:016b},{m:016b},{nuevo:016b}")
        cab2 = list(cab)
        cab2[campo], cab2[5] = nuevo, 0
        completo = ~suma_inmediata(cab2)[0] & 0xFFFF
        ok = int(out, 2) == incremental_ref(hc, m, nuevo) == completo
        fallos += not ok
        if not ok:
            print("FALLA incremental", hex(hc), hex(m), hex(nuevo), out, hex(completo))
    print("incremental: 60 casos revisados")
    print("RESULTADO:", "todo correcto" if not fallos else f"{fallos} fallos")
    sys.exit(1 if fallos else 0)


def leer_ws(args):
    if args.archivo:
        datos = open(args.archivo, "rb").read()
        ws = palabras(datos)
        return ws[: args.palabras] if args.palabras else ws
    return [int(x, 0) for x in args.valores]


def cmd_cinta(args):
    ws = leer_ws(args)
    if len(ws) == 2 and not args.archivo:
        print(f"{ws[0]:016b}+{ws[1]:016b}")
    else:
        print(cinta_de(ws))


def entropia(b):
    import math
    from collections import Counter
    if not b:
        return 0.0
    n = len(b)
    return abs(-sum(c / n * math.log2(c / n) for c in Counter(b).values()))


def sinteticos(nw):
    nb = 2 * nw
    asc = (b"Hola mundo, esto es una prueba del checksum de Internet. " * nb)[:nb]
    return [("ceros (ref.)", bytes(nb)), ("unos (ref.)", b"\xff" * nb),
            ("alternado (ref.)", bytes([0x55, 0xAA] * nw)), ("ASCII (ref.)", asc)]


def medir(tipo, datos, variantes=VARIANTES):
    ws = palabras(datos)
    fila = {"tipo": tipo, "bytes": len(datos), "palabras": len(ws),
            "entropia": round(entropia(datos), 3)}
    esperado, ac = suma_inmediata(ws)
    cinta = cinta_de(ws)
    for m, pref in variantes:
        out, pasos, celdas = ejecutar(cargar(texto(m, True)), cinta)
        assert out == f"{(~esperado) & 0xFFFF:016b}", f"{tipo}/{m}: la MT no coincide con la referencia"
        fila[f"{pref}_pasos"], fila[f"{pref}_celdas"] = pasos, celdas
    fila["acarreos_inm"] = ac
    fila["marcas_dif"] = suma_diferida(ws)[1]
    fila["checksum"] = f"0x{(~esperado) & 0xFFFF:04X}"
    fila["sumas_cpu16"] = len(ws)
    fila["sumas_cpu32"] = (len(ws) + 1) // 2
    fila["sumas_cpu64"] = (len(ws) + 3) // 4
    return fila


def imprimir(filas, archivo_csv):
    cols = list(filas[0])
    print(" | ".join(cols))
    for f in filas:
        print(" | ".join(str(f.get(c, "")) for c in cols))
    if archivo_csv:
        with open(archivo_csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(filas)
        print("CSV escrito en", archivo_csv)


def cmd_experimentos(args):
    filas = []
    for spec in args.dato or []:
        etiqueta, ruta = spec.split("=", 1)
        datos = open(ruta, "rb").read()
        print("midiendo", etiqueta, f"({len(datos)} bytes)...", file=sys.stderr)
        filas.append(medir(etiqueta, datos))
    if args.palabras:
        for tipo, datos in sinteticos(args.palabras):
            print("midiendo", tipo, "...", file=sys.stderr)
            filas.append(medir(tipo, datos))
    imprimir(filas, args.csv)


def cmd_escalado(args):
    filas = []
    for n in (2, 4, 8, 16, 32, 64, 128, 256):
        f = medir(f"{n} palabras", bytes([0x55, 0xAA] * n))
        filas.append({k: f[k] for k in ("palabras", "inm_pasos", "inm_celdas", "dif_pasos",
                                        "dif_celdas", "loc_pasos", "loc_celdas")})
    imprimir(filas, args.csv)


def cmd_incremental(args):
    """Compara recalcular el checksum de una cabecera completa contra la
    actualizacion incremental (RFC 1624) al cambiar una palabra (p. ej. el TTL)."""
    cab = palabras(open(args.cabecera, "rb").read())
    k = args.checksum_en
    if cab[k] == 0:      # checksum_pcap.py --exportar deja el campo en cero: reconstruirlo
        cab[k] = ~suma_inmediata(cab)[0] & 0xFFFF
    hc, m, nuevo = cab[k], cab[args.campo], int(args.nuevo, 0)
    cab2 = list(cab)
    cab2[args.campo], cab2[k] = nuevo, 0
    completo = ~suma_inmediata(cab2)[0] & 0xFFFF
    out, p_inc, c_inc = ejecutar(cargar(texto("incremental")), f"{hc:016b},{m:016b},{nuevo:016b}")
    assert int(out, 2) == completo, "la MT incremental no coincide con el recalculo"
    filas = [{"metodo": "incremental (RFC 1624)", "palabras": 3, "pasos": p_inc, "celdas": c_inc,
              "checksum": f"0x{completo:04X}"}]
    for m_, pref in VARIANTES:
        o, p, c = ejecutar(cargar(texto(m_, True)), cinta_de(cab2))
        assert int(o, 2) == completo
        filas.append({"metodo": f"recalculo completo ({m_})", "palabras": len(cab2), "pasos": p,
                      "celdas": c, "checksum": f"0x{completo:04X}"})
    print(f"Checksum viejo 0x{hc:04X}; palabra {args.campo}: 0x{m:04X} -> 0x{nuevo:04X}")
    print(f"Cinta para el simulador web: {hc:016b},{m:016b},{nuevo:016b}")
    imprimir(filas, args.csv)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)
    sp.add_parser("generar").set_defaults(f=cmd_generar)
    sp.add_parser("probar").set_defaults(f=cmd_probar)
    c = sp.add_parser("cinta")
    c.add_argument("valores", nargs="*", help="palabras, p. ej. 0xFFFF 0x0001")
    c.add_argument("--archivo")
    c.add_argument("--palabras", type=int, default=0)
    c.set_defaults(f=cmd_cinta)
    e = sp.add_parser("experimentos")
    e.add_argument("--dato", action="append", metavar="ETIQUETA=ARCHIVO.bin",
                   help="datagrama real exportado con checksum_pcap.py --exportar (se puede repetir)")
    e.add_argument("--palabras", type=int, default=0,
                   help="largo de los datos sinteticos de referencia (0 = no incluirlos)")
    e.add_argument("--csv")
    e.set_defaults(f=cmd_experimentos)
    s = sp.add_parser("escalado")
    s.add_argument("--csv")
    s.set_defaults(f=cmd_escalado)
    i = sp.add_parser("incremental")
    i.add_argument("--cabecera", required=True, help=".bin con la cabecera IPv4 (checksum incluido)")
    i.add_argument("--campo", type=int, required=True, help="indice de la palabra que cambia (TTL/protocolo = 4)")
    i.add_argument("--nuevo", required=True, help="valor nuevo de esa palabra, p. ej. 0x3F11")
    i.add_argument("--checksum-en", type=int, default=5, help="indice de la palabra del checksum (IPv4 = 5)")
    i.add_argument("--csv")
    i.set_defaults(f=cmd_incremental)
    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
