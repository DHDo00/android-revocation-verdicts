"""Write derived native results separately from capture files."""
import csv
from pathlib import Path


def dump(name, rows):
    if not rows:
        raise ValueError(name)
    dest = Path(__file__).resolve().parent / 'data'
    dest.mkdir(exist_ok=True)
    with (dest / name).open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
