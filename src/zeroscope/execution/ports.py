"""TCP port ranges as ``((first, last), ...)``: sorted, inclusive and never overlapping."""

from collections.abc import Iterable

Ranges = tuple[tuple[int, int], ...]
ALL: Ranges = ((1, 65535),)


def check(ranges: Ranges) -> Ranges:
    """Accept only a non-empty, ordered list of real port ranges."""
    previous = 0
    if not ranges:
        raise ValueError("no ports")
    for first, last in ranges:
        if type(first) is not int or type(last) is not int or not previous < first <= last <= 65535:
            raise ValueError(f"invalid port range {first}-{last}")
        previous = last
    return tuple(ranges)


def from_ports(numbers: Iterable[int]) -> Ranges:
    ranges: list[list[int]] = []
    for number in sorted(set(numbers)):
        if ranges and number == ranges[-1][1] + 1:
            ranges[-1][1] = number
        else:
            ranges.append([number, number])
    return tuple((first, last) for first, last in ranges)


def merge(ranges: Iterable[tuple[int, int]]) -> Ranges:
    """Join ranges that touch or overlap."""
    joined: list[list[int]] = []
    for first, last in sorted(ranges):
        if joined and first <= joined[-1][1] + 1:
            joined[-1][1] = max(joined[-1][1], last)
        else:
            joined.append([first, last])
    return tuple((first, last) for first, last in joined)


def subtract(ranges: Iterable[tuple[int, int]], removed: Iterable[tuple[int, int]]) -> Ranges:
    """The ports of ``ranges`` that are not in ``removed``."""
    cuts = merge(removed)
    left: list[tuple[int, int]] = []
    for first, last in merge(ranges):
        low = first
        for cut_first, cut_last in cuts:
            if cut_last < low or cut_first > last:
                continue
            if cut_first > low:
                left.append((low, cut_first - 1))
            low = cut_last + 1
        if low <= last:
            left.append((low, last))
    return tuple(left)


def count(ranges: Iterable[tuple[int, int]]) -> int:
    return sum(last - first + 1 for first, last in ranges)


def expand(ranges: Iterable[tuple[int, int]]) -> set[int]:
    return {number for first, last in ranges for number in range(first, last + 1)}


def spell(ranges: Iterable[tuple[int, int]], limit: int | None = None) -> str:
    """``1-8192,9000`` as Nmap writes it; with ``limit``, the tail is only counted."""
    items = [str(first) if first == last else f"{first}-{last}" for first, last in ranges]
    if limit is not None and len(items) > limit:
        return ",".join(items[:limit]) + f",+{len(items) - limit} more ranges"
    return ",".join(items)


def parse(text: str) -> Ranges:
    """Read back what ``spell`` wrote without a limit; empty text is no port."""
    items = []
    for item in filter(None, text.split(",")):
        first, _, last = item.partition("-")
        items.append((int(first), int(last or first)))
    return check(tuple(items)) if items else ()


MAX_LISTED = 256


def parse_list(text: str) -> Ranges:
    """Ports as an operator writes them: ``53,161,1000-2000`` or ``all``, in any order."""
    if text.strip().lower() == "all":
        return ALL
    items = [item.strip() for item in text.split(",")]
    if not 1 <= len(items) <= MAX_LISTED:
        raise ValueError(f"give between 1 and {MAX_LISTED} ports or ranges")
    ranges = []
    for item in items:
        bounds = item.split("-")
        if len(bounds) not in (1, 2) or not all(
            part.isascii() and part.isdigit() and len(part) <= 5 for part in bounds
        ):
            raise ValueError(f"{item!r} is not a port or a range of ports")
        first, last = int(bounds[0]), int(bounds[-1])
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"{item!r} is outside 1-65535")
        ranges.append((first, last))
    return merge(ranges)


def split(ranges: Ranges, size: int) -> list[Ranges]:
    """Cut one range list into blocks of at most ``size`` ports each."""
    blocks: list[Ranges] = []
    for first, last in ranges:
        blocks.extend(((low, min(low + size - 1, last)),) for low in range(first, last + 1, size))
    return blocks
