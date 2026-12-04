'''
    icmp.py
    
    Funciones necesarias para implementar el nivel ICMP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''
from ip import *
from threading import Lock
import struct
import time
import logging

ICMP_PROTO = 1
ICMP_HLEN = 8

ICMP_ECHO_REQUEST_TYPE = 8
ICMP_ECHO_REPLY_TYPE = 0

timeLock = Lock()
icmp_send_times = {}


def process_ICMP_message(us, header, data, srcIp):
    '''
        Nombre: process_ICMP_message
        Descripción: Esta función procesa un mensaje ICMP. Esta función se ejecutará por cada datagrama IP que contenga
        un 1 en el campo protocolo de IP
        Argumentos:
            -us: son los datos de usuarios pasados por pcap_loop (en nuestro caso este valor será siempre None)
            -header: estructura pcap_pkthdr que contiene los campos len, caplen y ts.
            -data: array de bytes con el contenido del mensaje ICMP
            -srcIp: dirección IP que ha enviado el datagrama actual.
        Retorno: Ninguno
    '''
    # 1. Comprobar que al menos llega la cabecera ICMP completa (8 bytes)
    if len(data) < ICMP_HLEN:
        logging.debug('ICMP: Mensaje demasiado corto, descartado')
        return

    # 2. Comprobar checksum ICMP (añadiendo byte a 0 si la longitud es impar)
    recv_cs = struct.unpack('H', data[2:4])[0]
    msg_sin_cs = data[:2] + b'\x00\x00' + data[4:]
    if len(msg_sin_cs) % 2 != 0:
        msg_sin_cs += b'\x00'

    if chksum(msg_sin_cs) != recv_cs:
        logging.debug('ICMP: Checksum incorrecto, descartado')
        return

    # 3. Extraer campos de la cabecera ICMP
    icmp_type, code, _, icmp_id, icmp_seqnum = struct.unpack('!BBHHH', data[:ICMP_HLEN])

    # 4. Loggear tipo y código
    logging.debug(
        f'ICMP recibido -> Type: {icmp_type} | Code: {code} | '
        f'ID: {icmp_id} | Seq: {icmp_seqnum}'
    )

    # 5. Actuar según el tipo de mensaje ICMP
    if icmp_type == ICMP_ECHO_REQUEST_TYPE:
        # Rebotar los mismos datos, ID y número de secuencia como Echo Reply
        payload = data[ICMP_HLEN:]
        sendICMPMessage(payload, ICMP_ECHO_REPLY_TYPE, 0, icmp_id, icmp_seqnum, srcIp)

    elif icmp_type == ICMP_ECHO_REPLY_TYPE:
        # Calcular RTT usando el timestamp de recepción (pcap_pkthdr) y el guardado en icmp_send_times
        key = srcIp + icmp_id + icmp_seqnum
        rx_time = header.ts.tv_sec + (header.ts.tv_usec / 1_000_000.0)

        with timeLock:
            send_time = icmp_send_times.get(key)

        if send_time is not None:
            rtt = rx_time - send_time
            src_str = socket.inet_ntoa(struct.pack('!I', srcIp))
            print(f'ICMP Echo Reply desde {src_str} (id={icmp_id}, seq={icmp_seqnum}): RTT = {rtt * 1000:.3f} ms ({rtt:.6f} s)')

    else:
        # Otro tipo ICMP: no hacer nada
        return


def sendICMPMessage(data, type, code, icmp_id, icmp_seqnum, dstIP):
    '''
        Nombre: sendICMPMessage
        Descripción: Esta función construye un mensaje ICMP y lo envía.
        Argumentos:
            -data: array de bytes con los datos a incluir como payload en el mensaje ICMP
            -type: valor del campo tipo de ICMP
            -code: valor del campo code de ICMP
            -icmp_id: entero que contiene el valor del campo ID de ICMP a enviar
            -icmp_seqnum: entero que contiene el valor del campo Seqnum de ICMP a enviar
            -dstIP: entero de 32 bits con la IP destino del mensaje ICMP
        Retorno: True o False en función de si se ha enviado el mensaje correctamente o no
    '''
    if type != ICMP_ECHO_REQUEST_TYPE and type != ICMP_ECHO_REPLY_TYPE:
        logging.debug(f'ICMP: Tipo {type} no soportado')
        return False

    # 1. Construir cabecera ICMP (8 bytes) con checksum a 0 y añadir datos
    icmp_header_sin_cs = struct.pack('!BBHHH', type, code, 0, icmp_id, icmp_seqnum)
    msg_sin_cs = icmp_header_sin_cs + data

    # 2. Calcular checksum (si la longitud es impar, añadir un byte a 0 para el cálculo)
    msg_para_cs = msg_sin_cs + b'\x00' if (len(msg_sin_cs) % 2 != 0) else msg_sin_cs
    cs = chksum(msg_para_cs)

    # 3. Insertar checksum SIN '!' (chksum devuelve el resultado en orden de red)
    icmp_message = msg_sin_cs[:2] + struct.pack('H', cs) + msg_sin_cs[4:]

    # 4. Si es Echo Request, guardar el tiempo de envío protegido con timeLock
    if type == ICMP_ECHO_REQUEST_TYPE:
        key = dstIP + icmp_id + icmp_seqnum
        with timeLock:
            icmp_send_times[key] = time.time()

    # 5. Enviar mediante el nivel IP con protocolo 1 (ICMP_PROTO)
    return sendIPDatagram(dstIP, icmp_message, ICMP_PROTO)


def initICMP():
    '''
        Nombre: initICMP
        Descripción: Esta función inicializa el nivel ICMP
        Argumentos:
            -Ninguno
        Retorno: Ninguno
    '''
    registerIPProtocol(process_ICMP_message, ICMP_PROTO)