"""Which record of a port is the current one."""


def latest_ports(rows: list[dict]) -> list[dict]:
    """The newest record of every (target, protocol, port), by import order."""
    latest = {}
    for row in rows:
        key = (row["target"], row["protocol"], row["number"])
        if key not in latest or (row["import_id"], row["id"]) > (
            latest[key]["import_id"],
            latest[key]["id"],
        ):
            latest[key] = row
    return sorted(latest.values(), key=lambda row: (row["target"], row["protocol"], row["number"]))
