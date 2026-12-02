# Checksum de Internet en una Máquina de Turing

Este paquete reúne las máquinas de Turing, los scripts de análisis y las tablas de resultados del trabajo.

## Contenido
El Checksum  en una maquina de Turing se calcula recorriendo la cita y acumulando un valor en el estado de control o en una zona de la cinta. Como la MT solo tiene cabezal, estados  cinta, todo se reduce a eso, entonces su entrada es básicamente una cadena de símbolos en la cinta (bits), acumulador que viene siendo el estado actual de la máquina que guarda el resultado parcial. Cabezal lee cada símbolo, actualiza el estado según la función de transición y se mueve a la derecha y al final al llegar al blanco es resultado se escribe en la cinta o acepta/rechaza. Además el checksum de Internet es un número de 16 bits que se agrega a los paquetes de red para detectar errores. Se calcula sumando todo el paquete de 16 bits en 16 bits, y si la suma se pasa de 16 bits, el "acarreo" que sobra se vuelve a sumar al resultado. Al final se invierten los bits, para lograr esto se implementaron diferentes métodos y estas son sus instrucciones.

 Se deben usar los links para Simular las MT en morphett.info/turing de la siguiente manera (Se aclara que también se tienen los que dan la suma plegada ósea sin el complemento):
 °Inmediato: https://morphett.info/turing/turing.html?4425beaa5e38a5f7295de4b22483354f --Cálcula el Checksum completo (con el complemento al final)
 °Diferido: https://morphett.info/turing/turing.html?f545048d8842e3de64042c1d1dcb87df --Cálcula el Checksum completo con la variante de que se pliega al final (mayor trabajo).
 °Local: https://morphett.info/turing/turing.html?b0d8c6e361e64c3d98bca1c80de43636


| Archivo | Qué es |
| mt_tools.py | Genera las MT, las simula (pasos y celdas), las valida contra una referencia de CPU y corre los experimentos. |
| checksum_pcap.py | Lee capturas pcap/pcapng, recalcula los checksums de IP, TCP, UDP e ICMP con pseudo-cabecera, cuenta acarreos, mide la entropía, detecta el offload y exporta datagramas para la MT. |
| tabla_resultados.xlsx | Tabla de resultados: experimentos, escalado, incremental, capturas y resumen por protocolo. |


## 1. Validar las máquinas


python mt_tools.py probar

Corre 6 casos fijos, 150 casos aleatorios en las seis máquinas y 60 casos de actualización incremental comparados con el recálculo completo. Al final debe decir `RESULTADO: todo correcto.

## 2. Analizar capturas de Wireshark

1. En Wireshark, captura el tráfico (DNS con `nslookup`, una página HTTPS o un video de YouTube para QUIC) y guarda el archivo como `.pcapng`.
2. Recalcula los checksums:
   ```
   python checksum_pcap.py captura.pcapng
   python checksum_pcap.py captura.pcapng --proto udp --puerto 53
   python checksum_pcap.py captura.pcapng --resumen --csv salida.csv
   ```
   La columna `coincide` puede decir:
   - `si`: el checksum recalculado es igual al del paquete.
   - `parcial`: el campo solo trae la suma de la pseudo-cabecera, porque la tarjeta de red completa el checksum después de la captura (offload). Es típico de loopback y de paquetes salientes.
   - `offload?`: el campo está en cero por la misma razón.
   - `ck=0`: es UDP/IPv4 sin checksum.
   - `NO`: es un desajuste real.
3. Exporta un datagrama (el número de paquete es el mismo que muestra Wireshark):
   ```
   python checksum_pcap.py captura.pcapng --proto udp --exportar 12 dns.bin
   ```

## 3. Experimentos con la MT

```
python mt_tools.py experimentos --dato "DNS=datagramas/dns_udp.bin" --dato "TLS=datagramas/tls_tcp.bin" --palabras 128 --csv tabla.csv
python mt_tools.py escalado --csv escalado.csv
python mt_tools.py incremental --cabecera datagramas/ip_cabecera.bin --campo 4 --nuevo 0x3F11
python mt_tools.py cinta --archivo datagramas/dns_udp.bin      # cinta para pegar en el simulador
```
`--dato` se puede repetir. `--palabras N` agrega los casos límite sintéticos (ceros, unos, alternado y ASCII) con N palabras.

## Dónde correrlo

- **PC:** instala Python desde python.org (marca "Add Python to PATH") y ejecuta los comandos en la carpeta de los archivos. En Windows el comando es `python`.
- **Google Colab:** sube los archivos con el ícono de carpeta y escribe cada comando en una celda con `!` al inicio, por ejemplo `!python mt_tools.py probar`.

## Origen de las capturas usadas en el informe

Las capturas son tráfico real tomado de colecciones públicas de pruebas: `tests/` de tcpdump (github.com/the-tcpdump-group/tcpdump) para DNS, QUIC y HTTP, y `packetbeat/tests/system/pcaps` de Elastic Beats (github.com/elastic/beats) para TLS y HTTP. Si haces capturas propias, repite los pasos 3 y 4 con tus archivos y reemplaza las filas de la tabla.
