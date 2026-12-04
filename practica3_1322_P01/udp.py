'''
    udp.py
    
    Funciones necesarias para implementar el nivel UDP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''
from ip import *
import struct
import logging

UDP_HLEN = 8
UDP_PROTO = 17


def getUDPSourcePort():
    '''
        Nombre: getUDPSourcePort
        Descripción: Esta función obtiene un puerto origen libre en la máquina actual.
        Argumentos:
            -Ninguno
        Retorno: Entero de 16 bits con el número de puerto origen disponible
    '''
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('', 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    portNum = s.getsockname()[1]
    s.close()
    return portNum


def process_UDP_datagram(us, header, data, srcIP):
    '''
        Nombre: process_UDP_datagram
        Descripción: Esta función procesa un datagrama UDP. Esta función se ejecutará por cada datagrama IP que contenga
        un 17 en el campo protocolo de IP
        Argumentos:
            -us: son los datos de usuarios pasados por pcap_loop (en nuestro caso este valor será siempre None)
            -header: estructura pcap_pkthdr que contiene los campos len, caplen y ts.
            -data: array de bytes con el contenido del datagrama UDP
            -srcIP: dirección IP que ha enviado el datagrama actual.
        Retorno: Ninguno
    '''
    # 1. Comprobar que al menos llega la cabecera UDP completa (8 bytes)
    if len(data) < UDP_HLEN:
        logging.debug('UDP: Datagrama demasiado corto, descartado')
        return

    # 2. Extraer los 4 campos de la cabecera UDP (2 bytes cada uno en orden de red)
    srcPort, dstPort, length, checksum = struct.unpack('!HHHH', data[:UDP_HLEN])

    # 3. Extraer los datos útiles (si vino fragmentado con MF=1, Python recorta sin error)
    payload = data[UDP_HLEN:length]

    # 4. Loggear puerto origen, puerto destino y datos
    logging.debug(
        f'UDP recibido -> SrcPort: {srcPort} | DstPort: {dstPort} | '
        f'Length: {length} | Datos: {payload}'
    )


def sendUDPDatagram(data, dstPort, dstIP):
    '''
        Nombre: sendUDPDatagram
        Descripción: Esta función construye un datagrama UDP y lo envía
        Argumentos:
            -data: array de bytes con los datos a incluir como payload en el datagrama UDP
            -dstPort: entero de 16 bits que indica el número de puerto destino a usar
            -dstIP: entero de 32 bits con la IP destino del datagrama UDP
        Retorno: True o False en función de si se ha enviado el datagrama correctamente o no
    '''
    # 1. Obtener puerto origen libre y calcular longitud total (cabecera 8 B + datos)
    srcPort = getUDPSourcePort()
    length = UDP_HLEN + len(data)
    checksum = 0  # En la práctica se fija siempre a 0

    # 2. Construir cabecera UDP en orden de red y añadir los datos
    udp_header = struct.pack('!HHHH', srcPort, dstPort, length, checksum)
    udp_datagram = udp_header + data

    # 3. Enviar mediante el nivel IP indicando protocolo 17 (UDP_PROTO)
    return sendIPDatagram(dstIP, udp_datagram, UDP_PROTO)


def initUDP():
    '''
        Nombre: initUDP
        Descripción: Esta función inicializa el nivel UDP
        Argumentos:
            -Ninguno
        Retorno: Ninguno
    '''
    registerIPProtocol(process_UDP_datagram, UDP_PROTO)