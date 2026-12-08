"""Why an open port has no identified service, and what its evidence only suggests.

Nothing here confirms anything. A *tentative* name is read from bytes the server sent that no
reviewed signature accepted, or from a list another service published; it is always shown apart
from identifications. Pure reading: the bytes are the ones Nmap wrote into its own XML
(``servicefp``) and the greetings already stored.
"""

import re
from dataclasses import dataclass

from zeroscope.execution import sensitive
from zeroscope.overview import banner as banners

# Causes, from "nothing was asked" to "the answer is not recognised".
EXCLUDED = "left alone on purpose"
NOT_PROBED = "not probed"
CLOSED_ON_CONNECT = "closes without data"
UNMATCHED = "answered, no signature"
UNNAMED_GREETING = "greeting names no protocol"
SILENT = "no answer to any query"
UDP = "UDP, no version detection"

# One entry of a service fingerprint: %r(ProbeName,LengthInHex,"escaped data")
ENTRY = re.compile(r'%r\(([A-Za-z0-9_-]+),([0-9A-F]+),"((?:\\.|[^"\\])*)"\)', re.DOTALL)
ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{2}|.)", re.DOTALL)
SIMPLE = {"r": "\r", "n": "\n", "t": "\t", "0": "\0"}
HTTP_STATUS = re.compile(rb"HTTP/\d\.\d \d{3}")


@dataclass(frozen=True)
class Diagnosis:
    port: int
    protocol: str
    cause: str
    explanation: str
    tentative: str | None = None
    basis: str = ""  # what the tentative name rests on


def fingerprint_answers(text: str) -> list[tuple[str, bytes]]:
    """(probe name, bytes received) pairs of an Nmap ``servicefp`` value."""
    joined = re.sub(r"\r?\nSF:", "", text or "")

    def plain(match: re.Match) -> str:
        code = match[1]
        if code.startswith("x") and len(code) == 3:
            return chr(int(code[1:], 16))
        return SIMPLE.get(code, code)

    return [
        (name, ESCAPE.sub(plain, data).encode("latin-1", errors="replace"))
        for name, _, data in ENTRY.findall(joined)
    ]


def _is_text(data: bytes) -> bool:
    printable = sum(32 <= value < 127 or value in (9, 10, 13) for value in data)
    return bool(data) and printable >= 0.9 * len(data)


def _from_answers(number: int, answers: list[tuple[str, bytes]]) -> Diagnosis:
    probes = ", ".join(dict.fromkeys(name for name, _ in answers))
    first = answers[0][1]
    same = len(answers) > 2 and len({data for _, data in answers}) == 1
    if same:
        what = "sends the same bytes whatever it is asked"
    else:
        kind = "text" if _is_text(first) else "binary data"
        what = f"answered with {kind} that no reviewed signature matches"
    tentative, basis = None, ""
    web = next((name for name, data in answers if HTTP_STATUS.match(data)), None)
    if web:
        tentative, basis = "http", f"an HTTP status line in the answer to Nmap's {web} probe"
    elif read := banners.interpret(first):
        if read.protocol:
            tentative, basis = read.protocol.lower(), "the wording of the first answer"
    listed = probes if len(probes) <= 90 else probes[:87] + "..."
    return Diagnosis(
        number, "tcp", UNMATCHED, f"{what} (probes answered: {listed})", tentative, basis
    )


def diagnose_tcp(
    number: int,
    *,
    nmap_name: str = "",
    probed: bool = False,
    fingerprint: str = "",
    greeting: bytes = b"",
    detection_ran: bool = False,
) -> Diagnosis:
    """``probed`` says that version detection covered this port."""
    if number in sensitive.PORTS:
        return Diagnosis(number, "tcp", EXCLUDED, sensitive.PORTS[number])
    answers = fingerprint_answers(fingerprint)
    if answers:
        return _from_answers(number, answers)
    if greeting:
        shown = "text" if _is_text(greeting) else "binary data"
        return Diagnosis(
            number,
            "tcp",
            UNNAMED_GREETING,
            f"speaks first with {shown} that does not say which protocol it is",
        )
    if probed and nmap_name == "tcpwrapped":
        return Diagnosis(
            number,
            "tcp",
            CLOSED_ON_CONNECT,
            "accepts the connection and closes it without sending anything: access control, or "
            "a service that only talks to expected clients",
        )
    if not probed:
        why = (
            "version detection did not cover this port"
            if detection_ran
            else "no version detection is recorded (--ports-only, --no-service-detection, "
            "tcp-basic, or the run did not get that far)"
        )
        return Diagnosis(number, "tcp", NOT_PROBED, why)
    return Diagnosis(
        number,
        "tcp",
        SILENT,
        "no reviewed probe got data: it may wait for a request only unreviewed probes send, "
        "require TLS with a name, or answer too slowly",
    )


def diagnose_udp(number: int, rpc_programs: list[str]) -> Diagnosis:
    registered = [text.split(" ", 1)[0] for text in rpc_programs if text.endswith(f" udp/{number}")]
    names = ", ".join(dict.fromkeys(registered))
    return Diagnosis(
        number,
        "udp",
        UDP,
        "UDP ports are discovered with reviewed payloads and are not version-probed",
        names or None,
        "the portmapper's own list of registered programs" if names else "",
    )
