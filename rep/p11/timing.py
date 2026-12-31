"""Shared CSV helpers for the phone replays."""
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

def read(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))

def save(name, rows, dest=HERE/'results'):
    dest.mkdir(exist_ok=True)
    with (dest/name).open('w',newline='') as stream:
        w=csv.DictWriter(stream,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
