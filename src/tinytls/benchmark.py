"""Mesures reproductibles des échanges TinyTLS sur loopback."""

from __future__ import annotations

import argparse
import csv
import math
import statistics
import time
from pathlib import Path

from tinytls.demo import run_client, start_server

PAYLOAD_SIZES = (64, 1024, 16384)


def _write_svg(path: Path, medians: dict[int, float]) -> None:
    width, height, margin = 720, 420, 72
    points = list(medians.items())
    max_value = max(medians.values()) or 1.0
    coordinates = [
        (
            margin + index * (width - 2 * margin) / max(1, len(points) - 1),
            height - margin - value / max_value * (height - 2 * margin),
        )
        for index, (_, value) in enumerate(points)
    ]
    path_data = " ".join(
        ("M" if index == 0 else "L") + f" {x:.1f} {y:.1f}"
        for index, (x, y) in enumerate(coordinates)
    )
    labels = "".join(
        f'<text x="{x:.1f}" y="{height - margin + 24}" text-anchor="middle">{size} B</text>'
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5"/>'
        for (size, _), (x, y) in zip(points, coordinates, strict=True)
    )
    grid = "".join(
        f'<line x1="{margin}" y1="{height - margin - fraction * (height - 2 * margin):.1f}" '
        f'x2="{width - margin}" y2="{height - margin - fraction * (height - 2 * margin):.1f}" '
        f'stroke="#ddd"/><text x="{margin - 8}" '
        f'y="{height - margin - fraction * (height - 2 * margin) + 5:.1f}" '
        f'text-anchor="end">{max_value * fraction:.1f}</text>'
        for fraction in (0, 0.25, 0.5, 0.75, 1)
    )
    path.write_text(
        f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<style>text {{ font: 14px sans-serif; }} .axis {{ stroke: #333; }} .series {{ fill: none; stroke: #1565c0; stroke-width: 3; }} circle {{ fill: #1565c0; }}</style>
<text x="{width // 2}" y="28" text-anchor="middle">TinyTLS loopback — RTT médiane</text>
<text x="20" y="{height // 2}" transform="rotate(-90 20 {height // 2})" text-anchor="middle">millisecondes</text>
{grid}
<line class="axis" x1="{margin}" y1="{height - margin}" x2="{width - margin}" y2="{height - margin}"/>
<line class="axis" x1="{margin}" y1="{margin}" x2="{margin}" y2="{height - margin}"/>
<path class="series" d="{path_data}"/>{labels}
</svg>
""",
        encoding="utf-8",
    )


def measure(iterations: int, output: Path) -> None:
    if iterations < 1:
        raise ValueError("Le nombre d'itérations doit être positif")
    output.parent.mkdir(parents=True, exist_ok=True)
    observations: list[dict[str, str | int | float]] = []
    medians: dict[int, float] = {}
    for size in PAYLOAD_SIZES:
        samples: list[float] = []
        server = start_server(response=b"r" * size, requests=iterations)
        for sample in range(1, iterations + 1):
            started = time.perf_counter()
            response = run_client(server, message=b"x" * size)
            elapsed_ms = (time.perf_counter() - started) * 1000
            if response != b"r" * size:
                raise RuntimeError(f"Réponse incorrecte pour la charge utile de {size} octets")
            samples.append(elapsed_ms)
            observations.append(
                {
                    "payload_bytes": size,
                    "sample": sample,
                    "round_trip_ms": f"{elapsed_ms:.6f}",
                    "success": 1,
                }
            )
        server.thread.join(timeout=5)
        if server.thread.is_alive():
            raise RuntimeError("Le serveur de mesure n'a pas terminé")
        if server.errors:
            raise RuntimeError("Échec du serveur pendant la mesure") from server.errors[0]
        medians[size] = statistics.median(samples)
        p95 = sorted(samples)[math.ceil(0.95 * len(samples)) - 1]
        print(
            f"{size:>5} octets | {len(samples):>3} essais | "
            f"succès 100 % | médiane {medians[size]:.3f} ms | p95 {p95:.3f} ms"
        )

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file, fieldnames=("payload_bytes", "sample", "round_trip_ms", "success")
        )
        writer.writeheader()
        writer.writerows(observations)
    svg_path = output.with_suffix(".svg")
    _write_svg(svg_path, medians)
    print(f"Données : {output.resolve()}")
    print(f"Graphique : {svg_path.resolve()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mesurer des échanges TinyTLS locaux")
    parser.add_argument("--iterations", type=int, default=25)
    parser.add_argument("--output", type=Path, default=Path("mesures.csv"))
    args = parser.parse_args()
    measure(args.iterations, args.output)


if __name__ == "__main__":
    main()
