"""Plot individual loopback timings and medians from independent timing_stand.py runs."""
import argparse
import json
from pathlib import Path
import random
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path, help="JSON result(s) in run order")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    runs = [json.loads(path.read_text()) for path in args.inputs]
    if len({(r["binary_sha256"], r["batch"], r["parallel_clients"], r["ttl_s"]) for r in runs}) != 1:
        parser.error("The runs must use the same binary and workload")
    labels = ["Первый\nзапрос", "Кэш\n1 клиент", f"Кэш\n{runs[0]['parallel_clients']} клиента"]
    fig, axes = plt.subplots(1, 2, figsize=(8.5, 3.9), sharey=True, layout="constrained")
    offsets = [(i-(len(runs)-1)/2)*0.54/len(runs) for i in range(len(runs))]
    colors = ["#146a55", "#9b451a", "#345caf", "#81427e"]
    jitter = random.Random(3)
    for ax, transport in zip(axes, ("UDP", "TCP")):
        for i, (run, offset) in enumerate(zip(runs, offsets)):
            color = colors[i % len(colors)]
            for group, phase in enumerate(("cold", "warm", "warm_parallel")):
                values = [s["elapsed_us"]/1000 for s in run["samples"]
                          if s["phase"] == phase and s["transport"] == transport]
                x = group + offset
                ax.scatter([x+jitter.uniform(-0.04, 0.04) for _ in values], values, color=color,
                           s=7, alpha=0.34, linewidths=0, zorder=2)
                ax.hlines(median(values), x-0.076, x+0.076, colors=color, linewidth=2.2, zorder=3,
                          label=f"Запуск {i+1}" if group == 0 else None)
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}".replace(".", ",")))
        ax.set_title(transport, loc="left", fontweight="bold")
        ax.set_xticks(range(3), labels)
        ax.set_xlim(-0.45, 2.45)
        ax.grid(axis="y", alpha=.24)
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("Время ответа, мс")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="outside lower center",
               ncols=min(4, len(runs)), frameon=False)
    fig.savefig(args.out, dpi=220)


if __name__ == "__main__":
    main()
