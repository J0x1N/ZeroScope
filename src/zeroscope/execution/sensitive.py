"""Services that automatic reconnaissance leaves alone.

The same rule applies to version detection and to every follow-up query: a line sent to a raw
printing port is printed, and industrial controllers can stop on unexpected input. Such a port is
still discovered and listed; querying it is left to an explicit command by the operator.
"""

from collections.abc import Mapping

PRINTING = "raw printing port: anything sent to it may be printed"
INDUSTRIAL = "industrial control protocol: unexpected input can disturb a controller"
BROKER = "message broker: a client can receive other users' messages"

PORTS: Mapping[int, str] = {
    102: INDUSTRIAL,  # ISO-TSAP / S7
    502: INDUSTRIAL,  # Modbus
    1883: BROKER,  # MQTT
    8883: BROKER,
    **{number: PRINTING for number in range(9100, 9108)},
    20000: INDUSTRIAL,  # DNP3
    44818: INDUSTRIAL,  # EtherNet/IP
}
# Names Nmap reports only from an actual answer, on whatever port it was.
SERVICES: Mapping[str, str] = {
    "jetdirect": PRINTING,
    "hp-pjl": PRINTING,
    "iso-tsap": INDUSTRIAL,
    "s7comm": INDUSTRIAL,
    "modbus": INDUSTRIAL,
    "mbap": INDUSTRIAL,
    "enip": INDUSTRIAL,
    "dnp3": INDUSTRIAL,
    "bacnet": INDUSTRIAL,
    "mqtt": BROKER,
    "secure-mqtt": BROKER,
}


def reason(number: int, identified: str | None = None) -> str | None:
    """Why this TCP port gets no automatic query, or ``None`` when it may be queried.

    ``identified`` must be what answered (a probe or a greeting), never a port-table label: the
    labels of unrelated numbers would hide ordinary services.
    """
    if number in PORTS:
        return PORTS[number]
    name = (identified or "").lower().removeprefix("ssl/")
    return SERVICES.get(name)
