"""Member 2 RSA operation costs (2048-bit, medians measured on the dev machine).

Regenerate with:  python m2_costs.py     (writes m2_costs.pdf and m2_costs.png)
"""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

labels = ["Keypair generation\n(mean of 5)", "OAEP unwrap\n(private op)",
          "PSS sign\n(private op)", "OAEP wrap\n(public op)",
          "PSS verify\n(public op)"]
values_ms = [229, 13.2, 13.1, 0.20, 0.19]
kinds = ["once", "private", "private", "public", "public"]
colors = ["#444444", "#8b1a1a", "#8b1a1a", "#1a5c2e", "#1a5c2e"]

fig, ax = plt.subplots(figsize=(7.2, 3.1))
bars = ax.barh(labels[::-1], values_ms[::-1], color=colors[::-1], edgecolor="black", linewidth=0.6)
ax.set_xscale("log")
ax.set_xlim(0.08, 900)
ax.set_xlabel("milliseconds per operation (log scale)")
ax.set_title("RSA-2048 operation costs: the private-key asymmetry", fontsize=11)
for bar, v in zip(bars, values_ms[::-1]):
    ax.text(bar.get_width() * 1.15, bar.get_y() + bar.get_height() / 2,
            f"{v:g} ms", va="center", fontsize=10)
ax.grid(axis="x", which="major", alpha=0.35)
ax.set_axisbelow(True)
for spine in ("top", "right"):
    ax.spines[spine].set_visible(False)
fig.tight_layout()
fig.savefig("m2_costs.pdf", bbox_inches="tight")
fig.savefig("m2_costs.png", dpi=300, bbox_inches="tight")
print("wrote m2_costs.pdf and m2_costs.png")
