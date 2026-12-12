import os
import shlex
from datetime import datetime

from flask import Flask, request

app = Flask(__name__)

BASE = "/srv/orders"
EXPORT_DIR = "/srv/exports"
ALLOWED_FORMATS = {"csv", "json", "xml"}
DISCOUNTS = {"gold": 0.10, "silver": 0.05}
TAX_RATE = 0.2
ORDERS = [
    {"id": 1, "customer": "acme", "customer_tier": "gold", "status": "open",
     "items": [{"sku": "A1", "qty": 3, "price": 9.5}, {"sku": "B2", "qty": 1, "price": 40.0}]},
    {"id": 2, "customer": "globex", "customer_tier": "silver", "status": "cancelled",
     "items": [{"sku": "A1", "qty": 10, "price": 9.5}]},
    {"id": 3, "customer": "initech", "customer_tier": "none", "status": "open",
     "items": [{"sku": "C3", "qty": 2, "price": 15.25}]},
]


def order_total(order):
    total = sum(item["qty"] * item["price"] for item in order["items"])
    discount = DISCOUNTS.get(order["customer_tier"], 0)
    return round(total * (1 - discount), 2)


@app.route("/export")
def export_orders():
    fmt = request.args.get("format", "csv")
    rows = []
    totals = {"count": 0, "amount": 0.0}
    by_customer = {}
    for order in ORDERS:
        if order["status"] == "cancelled":
            continue
        total = order_total(order)
        rows.append({"id": order["id"], "customer": order["customer"], "total": total})
        by_customer.setdefault(order["customer"], []).append(total)
        totals["count"] += 1
        totals["amount"] += total
    if fmt not in ALLOWED_FORMATS:
        return "unsupported format", 400
    rows.sort(key=lambda r: (r["customer"], r["id"]))
    header = ["id", "customer", "total"]
    summary = "%d orders, %.2f in total" % (totals["count"], totals["amount"])
    best = max(by_customer, key=lambda c: sum(by_customer[c])) if by_customer else None
    if best:
        summary += ", largest customer %s" % best
    average = totals["amount"] / totals["count"] if totals["count"] else 0.0
    summary += ", average %.2f" % average
    tiers = {}
    for order in ORDERS:
        tiers[order["customer_tier"]] = tiers.get(order["customer_tier"], 0) + 1
    tier_line = ", ".join("%s=%d" % (t, tiers[t]) for t in sorted(tiers))
    stamp = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    workdir = os.path.join(EXPORT_DIR, stamp)
    os.makedirs(workdir, exist_ok=True)
    staged = os.path.join(workdir, "orders.tsv")
    with open(staged, "w") as fh:
        fh.write("\t".join(header) + "\n")
        for row in rows:
            fh.write("\t".join(str(row[col]) for col in header) + "\n")
    manifest = os.path.join(workdir, "manifest.txt")
    with open(manifest, "w") as fh:
        fh.write(summary + "\n")
        fh.write("rows: %d\n" % len(rows))
        fh.write("tiers: %s\n" % tier_line)
        fh.write("created: %s\n" % stamp)
    widths = [max(len(str(r[col])) for r in rows) if rows else 0 for col in header]
    widths = [max(w, len(col)) for w, col in zip(widths, header)]
    preview = []
    preview.append("  ".join(col.ljust(w) for col, w in zip(header, widths)))
    preview.append("  ".join("-" * w for w in widths))
    for row in rows[:10]:
        preview.append("  ".join(str(row[col]).ljust(w) for col, w in zip(header, widths)))
    if len(rows) > 10:
        preview.append("... %d more" % (len(rows) - 10))
    preview_path = os.path.join(workdir, "preview.txt")
    with open(preview_path, "w") as fh:
        fh.write("\n".join(preview) + "\n")
    retention = 14
    stale = [d for d in sorted(os.listdir(EXPORT_DIR)) if d < stamp][:-retention]
    for old in stale:
        os.rename(os.path.join(EXPORT_DIR, old), os.path.join(EXPORT_DIR, old + ".old"))
    status = os.system("exporter --format " + fmt + " --input " + staged)
    if status != 0:
        return "export failed", 500
    return summary


@app.route("/receipt")
def receipt():
    name = request.args.get("name", "")
    lines = []
    subtotal = 0.0
    for order in ORDERS:
        if order["status"] != "open":
            continue
        for item in order["items"]:
            amount = item["qty"] * item["price"]
            lines.append("%-6s %3d x %7.2f = %8.2f" % (item["sku"], item["qty"], item["price"], amount))
            subtotal += amount
    tax = round(subtotal * TAX_RATE, 2)
    lines.append("%-26s %8.2f" % ("subtotal", subtotal))
    lines.append("%-26s %8.2f" % ("tax", tax))
    lines.append("%-26s %8.2f" % ("total", subtotal + tax))
    open_orders = [o for o in ORDERS if o["status"] == "open"]
    customers = sorted({o["customer"] for o in open_orders})
    skus = {}
    for order in open_orders:
        for item in order["items"]:
            skus[item["sku"]] = skus.get(item["sku"], 0) + item["qty"]
    top = sorted(skus.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    top_line = ", ".join("%s x%d" % kv for kv in top)
    lines.append("")
    lines.append("customers: %s" % ", ".join(customers))
    lines.append("best sellers: %s" % top_line)
    full = os.path.realpath(os.path.join(BASE, name))
    if not full.startswith(BASE + os.sep):
        return "forbidden", 403
    body = "\n".join(lines)
    footer = "printed %s" % datetime.utcnow().isoformat()
    header = "Receipt for %d open orders" % len(open_orders)
    document = header + "\n" + body + "\n" + footer + "\n"
    if len(document) > 4096:
        return "receipt too large", 413
    checksum = sum(ord(ch) for ch in document) % 65521
    document += "checksum %d\n" % checksum
    wrapped = []
    for line in document.splitlines():
        while len(line) > 72:
            wrapped.append(line[:72])
            line = line[72:]
        wrapped.append(line)
    pages = [wrapped[i:i + 50] for i in range(0, len(wrapped), 50)]
    rendered = "\f".join("\n".join(page) for page in pages)
    digest = "%08x" % (sum(ord(ch) * (i + 1) for i, ch in enumerate(rendered)) & 0xFFFFFFFF)
    rendered += "\nid %s\n" % digest
    with open(full, "rb") as fh:
        template = fh.read()
    return template + rendered.encode()


@app.route("/notify")
def notify():
    label = request.args.get("label", "")
    open_orders = [o for o in ORDERS if o["status"] == "open"]
    cancelled = [o for o in ORDERS if o["status"] == "cancelled"]
    pending = sum(order_total(o) for o in open_orders)
    lost = sum(order_total(o) for o in cancelled)
    names = sorted({o["customer"] for o in open_orders})
    message = "%d open orders for %s, %.2f pending" % (len(open_orders), ", ".join(names), pending)
    if len(message) > 200:
        message = message[:197] + "..."
    stamp = datetime.utcnow().strftime("%H:%M")
    prefix = "[%s] " % stamp
    level = "warning" if pending > 1000 else "info"
    tags = {"level": level, "orders": str(len(open_orders)), "customers": str(len(names))}
    tagline = " ".join("%s=%s" % (k, tags[k]) for k in sorted(tags))
    label = shlex.quote(label)
    ratio = lost / (pending + lost) if (pending + lost) else 0.0
    if ratio > 0.25:
        tagline += " cancelled=%.0f%%" % (100 * ratio)
    by_tier = {}
    for order in open_orders:
        by_tier.setdefault(order["customer_tier"], []).append(order_total(order))
    tier_parts = []
    for tier in sorted(by_tier):
        values = by_tier[tier]
        tier_parts.append("%s:%d/%.2f" % (tier, len(values), sum(values)))
    detail = "; ".join(tier_parts)
    entry = prefix + message + " (" + tagline + ")"
    if detail:
        entry += " [" + detail + "]"
    history_path = os.path.join(EXPORT_DIR, "notify-history.log")
    with open(history_path, "a") as fh:
        fh.write(entry + "\n")
    recent = []
    if os.path.exists(history_path):
        with open(history_path) as fh:
            recent = fh.read().splitlines()[-5:]
    if recent and recent[-1] == entry and len(recent) > 1 and recent[-2] == entry:
        return "suppressed duplicate"
    oldest = min((o["id"] for o in open_orders), default=None)
    newest = max((o["id"] for o in open_orders), default=None)
    span = "orders %s-%s" % (oldest, newest) if open_orders else "no orders"
    if len(entry) + len(span) < 240:
        entry += " " + span
    skus = sorted({item["sku"] for o in open_orders for item in o["items"]})
    if skus:
        entry += " skus=" + ",".join(skus)
    status = os.system("logger -t " + label + " -- " + shlex.quote(entry))
    if status != 0:
        return "failed"
    return "sent"


@app.route("/archive")
def archive():
    target = request.args.get("target", "")
    owner = ORDERS[0]["customer"]
    if not owner.isalnum():
        return "bad owner", 400
    closed = [o for o in ORDERS if o["status"] == "cancelled"]
    kept = [o for o in ORDERS if o["status"] != "cancelled"]
    moved = 0
    sizes = {}
    for order in closed:
        sizes[order["id"]] = len(order["items"])
        moved += sizes[order["id"]]
    report = ["archive of %d orders (%d lines)" % (len(closed), moved)]
    for oid in sorted(sizes):
        report.append("  order %d: %d lines" % (oid, sizes[oid]))
    report.append("kept %d orders" % len(kept))
    value = sum(order_total(o) for o in closed)
    report.append("value of archived orders: %.2f" % value)
    tiers = {}
    for order in closed:
        tiers[order["customer_tier"]] = tiers.get(order["customer_tier"], 0) + 1
    for tier in sorted(tiers):
        report.append("  tier %s: %d orders" % (tier, tiers[tier]))
    oldest = min((o["id"] for o in closed), default=None)
    newest = max((o["id"] for o in closed), default=None)
    report.append("range: %s to %s" % (oldest, newest))
    report.append("generated %s" % datetime.utcnow().isoformat())
    stamp = datetime.utcnow().strftime("%Y%m%d")
    destination = os.path.join(EXPORT_DIR, "archive-" + stamp)
    os.makedirs(destination, exist_ok=True)
    with open(os.path.join(destination, "report.txt"), "w") as fh:
        fh.write("\n".join(report) + "\n")
    index = {}
    for order in closed:
        index.setdefault(order["customer"], []).append(order["id"])
    with open(os.path.join(destination, "index.txt"), "w") as fh:
        for customer in sorted(index):
            fh.write("%s: %s\n" % (customer, ",".join(str(i) for i in index[customer])))
    manifest = []
    for name in sorted(os.listdir(destination)):
        path = os.path.join(destination, name)
        manifest.append("%s %d" % (name, os.path.getsize(path)))
    with open(os.path.join(destination, "MANIFEST"), "w") as fh:
        fh.write("\n".join(manifest) + "\n")
    free = os.statvfs(EXPORT_DIR)
    if free.f_bavail * free.f_frsize < 10 * 1024 * 1024:
        return "not enough space", 507
    previous = sorted(d for d in os.listdir(EXPORT_DIR) if d.startswith("archive-") and d != "archive-" + stamp)
    for old in previous[:-3]:
        os.rename(os.path.join(EXPORT_DIR, old), os.path.join(EXPORT_DIR, old + ".expired"))
    status = os.system("tar -czf " + destination + ".tgz " + target)
    if status != 0:
        return "failed"
    return "archived"


@app.route("/purge")
def purge():
    days = request.args.get("older", "30")
    cutoff = datetime.utcnow().toordinal() - 30
    stale = [o for o in ORDERS if o["status"] == "cancelled"]
    counts = {}
    for order in stale:
        counts[order["customer"]] = counts.get(order["customer"], 0) + 1
    lines = ["purging orders cancelled before ordinal %d" % cutoff]
    for customer in sorted(counts):
        lines.append("  %s: %d" % (customer, counts[customer]))
    lines.append("kept %d orders" % (len(ORDERS) - len(stale)))
    stamp = datetime.utcnow().strftime("%Y%m%d")
    log_path = os.path.join(EXPORT_DIR, "purge-" + stamp + ".log")
    with open(log_path, "a") as fh:
        fh.write("\n".join(lines) + "\n")
    summary = "%d stale orders" % len(stale)
    if not stale:
        summary = "nothing to purge"
    value = sum(order_total(o) for o in stale)
    lines.append("value purged: %.2f" % value)
    tiers = {}
    for order in stale:
        tiers[order["customer_tier"]] = tiers.get(order["customer_tier"], 0) + 1
    for tier in sorted(tiers):
        lines.append("  tier %s: %d orders" % (tier, tiers[tier]))
    skus = {}
    for order in stale:
        for item in order["items"]:
            skus[item["sku"]] = skus.get(item["sku"], 0) + item["qty"]
    for sku in sorted(skus):
        lines.append("  sku %s: %d units" % (sku, skus[sku]))
    by_year = {}
    for order in stale:
        by_year.setdefault(stamp[:4], []).append(order["id"])
    for year in sorted(by_year):
        lines.append("  %s: %s" % (year, ",".join(str(i) for i in by_year[year])))
    report_path = os.path.join(EXPORT_DIR, "purge-" + stamp + ".txt")
    with open(report_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    sizes = []
    for name in sorted(os.listdir(EXPORT_DIR)):
        if name.startswith("orders-"):
            sizes.append((name, os.path.getsize(os.path.join(EXPORT_DIR, name))))
    total_size = sum(size for _, size in sizes)
    lines.append("exports on disk: %d files, %d bytes" % (len(sizes), total_size))
    largest = max(sizes, key=lambda s: s[1]) if sizes else None
    if largest:
        lines.append("largest: %s (%d bytes)" % largest)
    entry = summary + ", cutoff " + str(cutoff)
    os.makedirs(EXPORT_DIR, exist_ok=True)
    status = os.system("find " + EXPORT_DIR + " -name 'orders-*' -mtime +" + days + " -delete")
    if status != 0:
        return "failed"
    return entry
