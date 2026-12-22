"""Builds database/inventory.db from everything in the raw folder.

Run:  press Run in PyCharm, or: python build_database.py     (nothing to install)

raw/<device name>/ holds what a collector saved for one device. Each one is matched to a
translator, which turns it into the shared tables in schema.py. The database is rebuilt
from nothing every time, so it is always a snapshot of the latest collection.
"""
import importlib
import os
import sqlite3
from pathlib import Path
from schema import NUMBERS, REQUIRED, TABLES, VIEWS

HERE = Path(__file__).resolve().parent
DATABASE = HERE / "database" / "inventory.db"


def translators():
    files = sorted((HERE / "translators").glob("*.py"))
    return {f.stem: importlib.import_module(f"translators.{f.stem}") for f in files if f.stem not in ("__init__", "common")}


def checked(name, tables):
    """Stop a translator from inventing tables or columns, so every device stays in the same format."""
    for table, rows in tables.items():
        if table not in TABLES:
            raise ValueError(f"translators/{name}.py uses a table that is not in schema.py: {table}")
        for row in rows:
            if extra := set(row) - set(TABLES[table]):
                raise ValueError(f"translators/{name}.py uses columns that are not in schema.py: {table}.{', '.join(sorted(extra))}")
    return tables


def tidy(column, value):
    """Blank becomes NULL, and numbers are stored as numbers."""
    value = value.strip() if isinstance(value, str) else value
    if value in ("", None):
        return None
    return int(value) if column in NUMBERS and str(value).isdigit() else value


def main():
    known, inventory, problems = translators(), {}, []
    for folder in sorted(p for p in (HERE / "raw").iterdir() if p.is_dir()):
        files = folder / "raw" if (folder / "raw").is_dir() else folder
        source = next((n for n, t in known.items() if t.recognizes(files)), None)
        if source is None:
            problems.append(f"{folder.name}: no translator recognizes these files, so it was left out")
            continue
        try:
            missing, tables = known[source].translate(files)
            tables = checked(source, tables)
        except Exception as e:
            problems.append(f"{folder.name}: {source} translator failed, so it was left out: {type(e).__name__}: {e}")
            continue
        problems += [f"{folder.name}: {what}: {why}" for what, why in missing.items()]
        tables["devices"][0]["source"] = source
        inventory[folder.name] = tables

    ids = {}
    for device, tables in inventory.items():               # the same hardware under two names
        if hardware := tables["devices"][0].get("hardware_id"):
            if hardware in ids:
                problems.append(f"{device} and {ids[hardware]} have the same hardware ID. Is one an old name, or a cloned VM?")
            ids[hardware] = device

    DATABASE.parent.mkdir(exist_ok=True)
    new = DATABASE.with_name("~inventory.tmp")
    new.unlink(missing_ok=True)
    db = sqlite3.connect(new)
    for table, columns in TABLES.items():
        db.execute(f"CREATE TABLE {table} (" + ", ".join(
            f"{c} {'INTEGER' if c in NUMBERS else 'TEXT'}{' NOT NULL' if c in REQUIRED else ''}" for c in columns)
            + (", PRIMARY KEY (device))" if table == "devices" else ", FOREIGN KEY (device) REFERENCES devices(device))"))
        rows = [[tidy(c, device if c == "device" else row.get(c)) for c in columns] for device, t in inventory.items() for row in t.get(table, [])]
        db.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(columns))})", rows)
    for name, query in VIEWS.items():
        db.execute(f"CREATE VIEW {name} AS {query}")
    db.commit()
    print(f"{'Device':<22}{'Type':<17}{'System':<32}{'Rows':>6}")
    for device, t in inventory.items():
        d = t["devices"][0]
        print(f"{device[:21]:<22}{d['device_type']:<17}{(d.get('os_name') or '')[:31]:<32}{sum(map(len, t.values())):>6}")
    db.close()
    if problems:
        print("\nWorth knowing:\n  " + "\n  ".join(problems))
    try:
        os.replace(new, DATABASE)
    except PermissionError:
        new.unlink()
        raise SystemExit("\ninventory.db is open in another program, so it was not updated. Close it and run this again.")
    print(f"\nSaved {DATABASE}: {len(inventory)} device(s)")


if __name__ == "__main__":
    main()
