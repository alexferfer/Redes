# Guía de Resolución y Snippets - Práctica 3 (Redes de Comunicaciones I - UAM)

Esta guía documenta los comandos utilizados en Mininet (`h1` y `h2`), los cambios temporales realizados sobre el código de la práctica para cada ejecutable de evaluación y una colección de fragmentos adicionales (*snippets*) listos para copiar y pegar ante otras posibles variantes de examen.

---

## 0. Preparación del entorno en Mininet

1. Arrancar Mininet desde el directorio donde están los archivos de la práctica y los ejecutables:
   ```bash
   sudo mn
   ```
2. Abrir las terminales independientes de los dos hosts (`h1` = `10.0.0.1`, `h2` = `10.0.0.2`):
   ```bash
   mininet> xterm h1 h2
   ```
3. **Solución al error de Gateway por defecto en ejecutables del profesor:**
   Algunos binarios del profesor ejecutan `ip r | grep default` al arrancar y fallan con `OSError: illegal IP address string passed to inet_aton` si el host de Mininet no tiene puerta de enlace. Para evitarlo, ejecuta en la terminal donde vayas a lanzar el binario (por ejemplo `h1`):
   ```bash
   route add default gw 10.0.0.254 h1-eth0
   ```
4. Dar permisos de ejecución a todos los binarios descargados:
   ```bash
   chmod +x recepcionEvilBit envioUDPFragmentado icmpServer udpServer ping_customID
   ```

---

## 1. Ejecutables de Evaluación (Paso a Paso)

### 1.1. `envioUDPFragmentado` (Contar fragmentos de un datagrama UDP)
* **Objetivo:** Contar cuántos fragmentos IP genera el ejecutable al pulsar `ENTER`, agrupando por la terna `(ipid, srcIP, protocol)`.
* **Código modificado en `ip.py`:**
  1. Añadir un diccionario global al inicio del archivo (junto a `IPID = NUM_PAREJA`):
     ```python
     fragmentos = {}
     ```
  2. Dentro de `process_IP_datagram`, justo **antes** de `if offset_bytes != 0:` (para contar tanto el primer fragmento como los siguientes antes de descartarlos):
     ```python
     clave = (ipid, srcIP, protocol)
     fragmentos[clave] = fragmentos.get(clave, 0) + 1
     print(f"[FRAGMENTOS] Terna {clave} -> Fragmentos recibidos: {fragmentos[clave]}")
     ```
* **Comandos en Mininet:**
  * **En `h2` (`10.0.0.2` - tu práctica en escucha):**
    ```bash
    python3 practica3.py --itf h2-eth0 --dstIP 10.0.0.1
    ```
  * **En `h1` (`10.0.0.1` - ejecutable del profesor):**
    ```bash
    ./envioUDPFragmentado --itf h1-eth0 --ip 10.0.0.2
    ```
    *(Pulsar `ENTER` una sola vez en `h1` y leer el contador final para `protocol == 17` en `h2`).*

---

### 1.2. `recepcionEvilBit` (Activar el *Evil Bit* en la cabecera IP)
* **Objetivo:** Enviar un paquete IP con el bit más significativo del campo `flags_offset` (bit 0 de los flags, máscara `0x8000`) puesto a `1`.
* **Código modificado en `ip.py`:**
  * En la función `sendIPDatagram`, modificar temporalmente el cálculo de `flags_offset`:
    ```python
    # Original:
    # flags_offset = (mf << 13) | offset_words

    # Modificado (activa Evil Bit = 1):
    flags_offset = 0x8000 | (mf << 13) | offset_words
    ```
* **Comandos en Mininet:**
  * **En `h1` (`10.0.0.1` - ejecutable del profesor):**
    ```bash
    ./recepcionEvilBit --itf h1-eth0
    ```
  * **En `h2` (`10.0.0.2` - tu práctica):**
    ```bash
    python3 practica3.py --itf h2-eth0 --dstIP 10.0.0.1
    ```
    *(Enviar cualquier paquete, por ejemplo opción `1` Ping, y leer el código de color impreso en `h1`).*

---

### 1.3. `icmpServer` (Enviar ICMP Echo Request con payload `"ABCDEFGHIJ"`)
* **Objetivo:** Enviar un mensaje ICMP tipo `8`, código `0` cuyos primeros 10 bytes de datos sean `b"ABCDEFGHIJ"`.
* **Código modificado en `practica3.py`:**
  * Antes del bucle `while True:` (o en el envío de ping al pulsar `1`), asegurarse de que `icmp_data` empieza por `b"ABCDEFGHIJ"` (en la plantilla ya viene `abc = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ'`, por lo que por defecto ya envía `"ABCDEFGHIJ..."` si no se altera):
    ```python
    icmp_data = b'ABCDEFGHIJ'
    ```
* **Comandos en Mininet:**
  * **En `h1` (`10.0.0.1` - ejecutable del profesor):**
    ```bash
    route add default gw 10.0.0.254 h1-eth0
    ./icmpServer --itf h1-eth0
    ```
  * **En `h2` (`10.0.0.2` - tu práctica):**
    ```bash
    python3 practica3.py --itf h2-eth0 --dstIP 10.0.0.1
    ```
    *(Pulsar `1` para enviar ping y leer el código numérico en la consola de `h1`).*

---

### 1.4. `udpServer` (Escaneo de puertos UDP y escucha de respuesta en puerto `4100`)
* **Objetivo:** Enviar datagramas UDP a puertos entre `1500` y `2500` (o a los puertos candidatos) y capturar la respuesta que devuelve el servidor al puerto destino `4100`.
* **Código modificado en `udp.py`:**
  * Dentro de `process_UDP_datagram`, tras desempaquetar la cabecera UDP (`srcPort, dstPort, length, checksum = struct.unpack('!HHHH', data[:8])`), imprimir el payload si llega al puerto `4100`:
    ```python
    if dstPort == 4100:
        print("[UDP SCAN] Respuesta recibida:", data[8:].decode('utf-8', errors='ignore'))
    ```
* **Código modificado en `practica3.py`:**
  * Justo después de `initIP(...)` y antes del `while True:`, lanzar los datagramas UDP hacia los puertos candidatos (o usando `range(1500, 2501)`):
    ```python
    import time
    for p in range(1500, 2501):
        sendUDPDatagram(b"Hola", p, struct.unpack('!I', socket.inet_aton(args.dstIP))[0])
        time.sleep(0.002)
    ```
* **Comandos en Mininet:**
  * **En `h1` (`10.0.0.1` - ejecutable del profesor):**
    ```bash
    route add default gw 10.0.0.254 h1-eth0
    ./udpServer --itf h1-eth0
    ```
  * **En `h2` (`10.0.0.2` - tu práctica):**
    ```bash
    python3 practica3.py --itf h2-eth0 --dstIP 10.0.0.1
    ```
    *(La respuesta `"UDP eco Reply Port: <puerto>"` aparecerá impresa en `h2`).*

---

### 1.5. `ping_customID` (Leer el identificador fijo ICMP en Big-Endian)
* **Objetivo:** Inspeccionar el campo `Identifier` (bytes 4 y 5 de la cabecera ICMP) de los paquetes ICMP Echo Request recibidos.
* **Código modificado en `icmp.py`:**
  * Al inicio de `process_ICMP_message` (tras comprobar `len(data) >= 8`):
    ```python
    icmp_type, icmp_code, icmp_cs, icmp_id, icmp_seq = struct.unpack('!BBHHH', data[:8])
    print(f"[ICMP ID] Tipo: {icmp_type} | ID Big-Endian: {icmp_id}")
    ```
* **Comandos en Mininet:**
  * **En `h2` (`10.0.0.2` - tu práctica en escucha):**
    ```bash
    python3 practica3.py --itf h2-eth0 --dstIP 10.0.0.1
    ```
  * **En `h1` (`10.0.0.1` - ejecutable del profesor):**
    ```bash
    ./ping_customID --itf h1-eth0 --ip 10.0.0.2
    ```
    *(Leer en `h2` el valor de `ID Big-Endian` cuando `Tipo == 8`).*

---

## 2. Snippets Extra para Posibles Variantes de Examen

### A. Forzar una MTU personalizada en `ip.py` (sin tocar la interfaz)
Si te piden comprobar cómo fragmenta tu código con una MTU específica (por ejemplo `658` bytes):
* **En `ip.py` (dentro de `initIP`, justo después de `MTU = getMTU(interface)`):**
  ```python
  MTU = 658  # Forzar MTU para pruebas de fragmentación
  ```

### B. Modificar el TTL o el ToS (Type of Service) en `ip.py`
Si te piden enviar paquetes con un TTL concreto (ej. `TTL = 1` o `TTL = 128`) o un ToS específico (ej. `0x10`):
* **En `ip.py` (constantes superiores):**
  ```python
  DEFAULT_TOS = 0x10
  DEFAULT_TTL = 128
  ```

### C. Imprimir todos los campos de la cabecera IP recibida (sin depender de `logging.debug`)
Útil si un ejecutable envía flags raros, opciones IP, `IPID` fijo o un número de protocolo concreto:
* **En `ip.py` (dentro de `process_IP_datagram`, tras desempaquetar la cabecera):**
  ```python
  print(
      f"[IP RX] Src={srcIP_str} Dst={dstIP_str} Proto={protocol} "
      f"ID={ipid} IHL={ihl_bytes}B TotalLen={total_len} "
      f"Evil={(flags_offset >> 15) & 1} DF={df} MF={mf} Offset={offset_bytes}B TTL={ttl}"
  )
  ```

### D. Enviar un datagrama IP con un número de protocolo arbitrario (ej. `protocol = 253`)
Si un binario escucha un protocolo IP experimental o personalizado distinto de ICMP (`1`) y UDP (`17`):
* **En `practica3.py`:**
  ```python
  from ip import sendIPDatagram
  sendIPDatagram(struct.unpack('!I', socket.inet_aton(args.dstIP))[0], b"PRUEBA_PROTO", 253)
  ```

### E. Escuchar cualquier puerto UDP sin necesidad de registrarlo previamente
Por si te piden recibir un datagrama UDP en un puerto desconocido enviado por un binario del profesor:
* **En `udp.py` (al principio de `process_UDP_datagram`):**
  ```python
  srcPort, dstPort, length, checksum = struct.unpack('!HHHH', data[:8])
  print(f"[UDP RX] {srcPort} -> {dstPort} | Len={length} | Payload={data[8:]}")
  ```

### F. Enviar un mensaje ICMP con Tipo y Código arbitrarios (ej. Timestamp Request `type=13, code=0`)
* **En `practica3.py`:**
  ```python
  sendICMPMessage(b"\x00" * 12, 13, 0, 1234, 1, struct.unpack('!I', socket.inet_aton(args.dstIP))[0])
  ```

### G. Añadir opciones IP manualmente en `practica3.py`
Si te piden probar el envío con opciones IP (por ejemplo, *Record Route* o relleno de 4 bytes):
* **En `practica3.py` (antes de llamar a `initIP`):**
  ```python
  # Ejemplo: opción NOP (0x01) + End of Option List (0x00) rellenada a 4 bytes
  ipOpts = b'\x01\x01\x01\x00'
  ```