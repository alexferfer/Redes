'''
    ip.py
    
    Funciones necesarias para implementar el nivel IP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''
from ethernet import *
from arp import *
from fcntl import ioctl
import fcntl
import subprocess
import math
import socket
import struct
import logging

SIOCGIFMTU = 0x8921
SIOCGIFNETMASK = 0x891b

# Diccionario de protocolos. Las claves son los valores numéricos de protocolos de nivel superior a IP
# por ejemplo (1, 6 o 17) y los valores son los nombres de las funciones de callback a ejecutar.
protocols = {}

# Tamaño mínimo de la cabecera IP
IP_MIN_HLEN = 20
# Tamaño máximo de la cabecera IP
IP_MAX_HLEN = 60

# Constantes del protocolo IP para la práctica
IP_ETHERTYPE = 0x0800
IP_VERSION = 4
DEFAULT_TOS = 1
DEFAULT_TTL = 40
NUM_PAREJA = 1

# Variables globales del nivel IP
myIP = None
MTU = None
netmask = None
defaultGW = None
ipOpts = None
IPID = NUM_PAREJA


def chksum(msg):
    '''
        Nombre: chksum
        Descripción: Esta función calcula el checksum IP sobre unos datos de entrada dados (msg)
        Argumentos:
            -msg: array de bytes con el contenido sobre el que se calculará el checksum
        Retorno: Entero de 16 bits con el resultado del checksum en ORDEN DE RED
    '''
    s = 0
    y = 0xa29f
    for i in range(0, len(msg), 2):
        if (i + 1) < len(msg):
            a = msg[i]
            b = msg[i + 1]
            s = s + (a + (b << 8))
        elif (i + 1) == len(msg):
            s += msg[i]
        else:
            raise 'Error calculando el checksum'
    y = y & 0x00ff
    s = s + (s >> 16)
    s = ~s & 0xffff

    return s


def getMTU(interface):
    '''
        Nombre: getMTU
        Descripción: Esta función obteiene la MTU para un interfaz dada
        Argumentos:
            -interface: cadena con el nombre la interfaz sobre la que consultar la MTU
        Retorno: Entero con el valor de la MTU para la interfaz especificada
    '''
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    ifr = struct.pack('16sH', interface.encode("utf-8"), 0)
    mtu = struct.unpack('16sH', ioctl(s, SIOCGIFMTU, ifr))[1]

    s.close()

    return mtu


def getNetmask(interface):
    '''
        Nombre: getNetmask
        Descripción: Esta función obteiene la máscara de red asignada a una interfaz 
        Argumentos:
            -interface: cadena con el nombre la interfaz sobre la que consultar la máscara
        Retorno: Entero de 32 bits con el valor de la máscara de red
    '''
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ip = fcntl.ioctl(
        s.fileno(),
        SIOCGIFNETMASK,
        struct.pack('256s', (interface[:15].encode('utf-8')))
    )[20:24]
    s.close()
    return struct.unpack('!I', ip)[0]


def getDefaultGW(interface):
    '''
        Nombre: getDefaultGW
        Descripción: Esta función obteiene el gateway por defecto para una interfaz dada
        Argumentos:
            -interface: cadena con el nombre la interfaz sobre la que consultar el gateway
        Retorno: Entero de 32 bits con la IP del gateway
    '''
    p = subprocess.Popen(['ip r | grep default | awk \'{print $3}\''], stdout=subprocess.PIPE, shell=True)
    dfw = p.stdout.read().decode('utf-8').strip()
    print(dfw)
    if not dfw:
        return None
    return struct.unpack('!I', socket.inet_aton(dfw))[0]


def process_IP_datagram(us, header, data, srcMac):
    '''
        Nombre: process_IP_datagram
        Descripción: Esta función procesa datagramas IP recibidos.
            Se ejecuta una vez por cada trama Ethernet recibida con Ethertype 0x0800
        Argumentos:
            -us: Datos de usuario pasados desde la llamada de pcap_loop. En nuestro caso será None
            -header: cabecera pcap_pktheader
            -data: array de bytes con el contenido del datagrama IP
            -srcMac: MAC origen de la trama Ethernet que se ha recibido
        Retorno: Ninguno
    '''
    # 1. Comprobar longitud mínima de cabecera IP (20 bytes)
    if len(data) < IP_MIN_HLEN:
        logging.debug('IP: Datagrama demasiado corto, descartado')
        return

    # 2. Extraer IHL (4 bits inferiores del byte 0) y pasar a bytes (* 4)
    ihl_bytes = (data[0] & 0x0F) * 4
    if ihl_bytes < IP_MIN_HLEN or ihl_bytes > IP_MAX_HLEN or len(data) < ihl_bytes:
        logging.debug('IP: Longitud de cabecera (IHL) inválida, descartado')
        return

    # 3. Verificar checksum de la cabecera IP (incluyendo opciones si las hay)
    recv_cs = struct.unpack('H', data[10:12])[0]
    header_sin_cs = data[:10] + b'\x00\x00' + data[12:ihl_bytes]
    if chksum(header_sin_cs) != recv_cs:
        logging.debug('IP: Checksum incorrecto, descartado')
        return

    # 4. Extraer el resto de campos de la cabecera IP (primeros 20 bytes)
    ver_ihl, tos, total_len, ipid, flags_offset, ttl, protocol, _, srcIP, dstIP = struct.unpack(
        '!BBHHHBBHII', data[:IP_MIN_HLEN]
    )

    df = (flags_offset & 0x4000) >> 14
    mf = (flags_offset & 0x2000) >> 13
    offset_bytes = (flags_offset & 0x1FFF) * 8

    srcIP_str = socket.inet_ntoa(struct.pack('!I', srcIP))
    dstIP_str = socket.inet_ntoa(struct.pack('!I', dstIP))

    # 5. Loggear todos los campos pedidos en el enunciado
    logging.debug(
        f'IP recibido -> IHL: {ihl_bytes} B | ToS: {tos} | IPID: {ipid} | '
        f'DF: {df} | MF: {mf} | Offset: {offset_bytes} B | TTL: {ttl} | '
        f'Protocolo: {protocol} | SrcIP: {srcIP_str} | DstIP: {dstIP_str}'
    )

    # 6. Si el offset es distinto de 0, descartamos (no se reensambla)
    if offset_bytes != 0:
        logging.debug('IP: Fragmento con offset != 0 descartado')
        return

    # 7. Si hay un protocolo superior registrado, pasarle el payload limpio
    if protocol in protocols:
        payload = data[ihl_bytes:total_len]
        protocols[protocol](us, header, payload, srcIP)


def registerIPProtocol(callback, protocol):
    '''
        Nombre: registerIPProtocol
        Descripción: Esta función recibirá el nombre de una función y su valor de protocolo IP asociado
            y añadirá en la tabla (diccionario) de protocolos de nivel superior dicha asociación.
        Argumentos:
            -callback: función de callback a ejecutar cuando se reciba el protocolo especificado.
            -protocol: valor del campo protocolo de IP para el cuál se quiere registrar una función de callback.
        Retorno: Ninguno
    '''
    global protocols
    protocols[protocol] = callback


def initIP(interface, opts=None):
    '''
        Nombre: initIP
        Descripción: Esta función inicializará el nivel IP.
        Argumentos:
            -interface: cadena de texto con el nombre de la interfaz sobre la que inicializar ip
            -opts: array de bytes con las opciones a nivel IP a incluir en los datagramas o None si no hay opciones a añadir
        Retorno: True o False en función de si se ha inicializado el nivel o no
    '''
    global myIP, MTU, netmask, defaultGW, ipOpts, IPID

    # 1. Inicializar el nivel ARP
    if initARP(interface) == -1:
        logging.error('initIP: Error inicializando el nivel ARP')
        return False

    # 2. Obtener y guardar los parámetros de red de la interfaz
    myIP = getIP(interface)
    MTU = getMTU(interface)
    netmask = getNetmask(interface)
    defaultGW = getDefaultGW(interface)

    # 3. Validar y guardar las opciones IP (máximo 40 bytes y múltiplo de 4)
    if opts is not None:
        if len(opts) > (IP_MAX_HLEN - IP_MIN_HLEN):
            logging.error('initIP: Las opciones IP exceden los 40 bytes máximos')
            return False
        if len(opts) % 4 != 0:
            opts = opts + bytes(4 - (len(opts) % 4))
    ipOpts = opts

    # 4. Inicializar IPID con el número de pareja
    IPID = NUM_PAREJA

    # 5. Registrar process_IP_datagram en Ethernet con Ethertype 0x0800
    registerEthCallback(process_IP_datagram, IP_ETHERTYPE)

    return True


def sendIPDatagram(dstIP, data, protocol):
    '''
        Nombre: sendIPDatagram
        Descripción: Esta función construye un datagrama IP y lo envía. En caso de que los datos a enviar sean muy grandes la función
        debe generar y enviar el número de fragmentos IP que sean necesarios.
        Argumentos:
            -dstIP: entero de 32 bits con la IP destino del datagrama 
            -data: array de bytes con los datos a incluir como payload en el datagrama
            -protocol: valor numérico del campo IP protocolo que indica el protocolo de nivel superior de los datos
            contenidos en el payload. Por ejemplo 1, 6 o 17.
        Retorno: True o False en función de si se ha enviado el datagrama correctamente o no
    '''
    global IPID

    # 1. Decidir si dstIP está en nuestra subred o hay que enviar al gateway por defecto
    if (dstIP & netmask) == (myIP & netmask):
        next_hop = dstIP
    else:
        next_hop = defaultGW

    if next_hop is None:
        logging.error('sendIPDatagram: Destino fuera de subred y sin gateway por defecto')
        return False

    # 2. Resolver la MAC del siguiente salto mediante ARP
    dstMAC = ARPResolution(next_hop)
    if dstMAC is None:
        logging.error('sendIPDatagram: No se pudo resolver la MAC destino con ARP')
        return False

    # 3. Calcular longitud de cabecera (con opciones si hay) y tamaño máximo de payload por fragmento
    opts_bytes = ipOpts if ipOpts is not None else b''
    header_len = IP_MIN_HLEN + len(opts_bytes)
    ihl = header_len // 4  # En palabras de 4 bytes

    # El tamaño útil por fragmento debe ser múltiplo de 8 bytes
    max_payload = ((MTU - header_len) // 8) * 8
    if max_payload <= 0:
        logging.error('sendIPDatagram: MTU insuficiente para la cabecera IP')
        return False

    # Calcular cuántos fragmentos necesitamos (mínimo 1 aunque data esté vacío)
    num_fragments = 1 if len(data) == 0 else math.ceil(len(data) / max_payload)

    # 4. Construir y enviar cada fragmento
    for i in range(num_fragments):
        byte_offset = i * max_payload
        chunk = data[byte_offset : byte_offset + max_payload]
        total_len = header_len + len(chunk)

        # MF=1 en todos salvo el último fragmento; DF=0 siempre
        mf = 1 if i < (num_fragments - 1) else 0
        offset_words = byte_offset // 8  # En palabras de 8 bytes

        ver_ihl = (IP_VERSION << 4) | ihl
        flags_offset = (mf << 13) | offset_words

        # Montar cabecera con checksum a 0
        ip_header_sin_cs = struct.pack(
            '!BBHHHBBHII',
            ver_ihl,
            DEFAULT_TOS,
            total_len,
            IPID,
            flags_offset,
            DEFAULT_TTL,
            protocol,
            0,
            myIP,
            dstIP
        ) + opts_bytes

        # Calcular checksum e insertarlo SIN '!' (chksum ya devuelve orden de red)
        cs = chksum(ip_header_sin_cs)
        ip_header = ip_header_sin_cs[:10] + struct.pack('H', cs) + ip_header_sin_cs[12:]

        datagram = ip_header + chunk
        if sendEthernetFrame(datagram, len(datagram), IP_ETHERTYPE, dstMAC) == -1:
            logging.error('sendIPDatagram: Error enviando la trama Ethernet')
            return False

    # 5. Incrementar IPID una sola vez por datagrama (no por cada fragmento)
    IPID = (IPID + 1) & 0xFFFF
    return True