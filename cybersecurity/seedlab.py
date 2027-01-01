import argparse
import hashlib
import json
import math
import platform
import random
import struct
import zlib
from pathlib import Path

DEFAULT_RNG_SEED = 42

DEFAULT_SANDBOX = (
    Path(r"C:\LabSandbox")
    if platform.system() == "Windows"
    else Path("/opt/lab_sandbox")
)

SUBDIRS = [
    "Finance/2025_Tax",
    "Finance/2026_Budgets",
    "Projects/Alpha_Spec",
    "Projects/Client_Deliverables",
    "Media/Photos_2025",
    "Media/Design_Assets",
    "HR_Admin/Contracts",
    "Backups/Archive_Notes",
]

# Lexicographically early & hidden filenames so directory walkers hit them immediately
CANARY_TEMPLATES = [
    ("00_AAA_credentials_master.xlsx", "xlsx"),
    (".sys_recovery_keys.txt", "txt"),
    ("~lock_executive_payroll_2026.docx", "docx"),
]

SAMPLE_WORDS = [
    "revenue", "quarter", "forecast", "invoice", "ledger", "compliance",
    "architecture", "deployment", "latency", "throughput", "audit", "contract",
    "schedule", "milestone", "deliverable", "budget", "expense", "approval",
    "infrastructure", "database", "backup", "security", "endpoint", "telemetry",
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def make_text_payload(rng: random.Random, target_bytes: int) -> bytes:
    lines = []
    current_len = 0
    while current_len < target_bytes:
        words = [rng.choice(SAMPLE_WORDS) for _ in range(rng.randint(8, 16))]
        line = " ".join(words).capitalize() + ".\n"
        lines.append(line)
        current_len += len(line)
    return "".join(lines).encode("utf-8")[:target_bytes]


def make_csv_payload(rng: random.Random, rows: int) -> bytes:
    header = "tx_id,department,category,amount_usd,status,notes\n"
    depts = ["ENG", "FIN", "OPS", "SEC", "HR"]
    cats = ["Cloud", "Hardware", "Payroll", "Software", "Travel"]
    body = [header]
    for i in range(rows):
        row = (
            f"TX-{10000+i},{rng.choice(depts)},{rng.choice(cats)},"
            f"{rng.uniform(50.0, 9500.0):.2f},APPROVED,"
            f"{rng.choice(SAMPLE_WORDS)}_{rng.choice(SAMPLE_WORDS)}\n"
        )
        body.append(row)
    return "".join(body).encode("utf-8")


def make_minimal_pdf(rng: random.Random, target_bytes: int) -> bytes:
    text = make_text_payload(rng, max(512, target_bytes - 300)).decode("ascii", errors="ignore")
    pdf = (
        "%PDF-1.4\n"
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n"
        f"4 0 obj << /Length {len(text)} >> stream\n{text}\nendstream endobj\n"
        "xref\n0 5\n0000000000 65535 f \n"
        "trailer << /Size 5 /Root 1 0 R >>\nstartxref\n250\n%%EOF\n"
    )
    return pdf.encode("ascii")


def make_minimal_png(rng: random.Random, width: int = 128, height: int = 128) -> bytes:
    raw_rows = bytearray()
    base_r, base_g, base_b = rng.randint(20, 200), rng.randint(20, 200), rng.randint(20, 200)
    for y in range(height):
        raw_rows.append(0)
        for x in range(width):
            raw_rows.extend([
                (base_r + (x // 8)) & 0xFF,
                (base_g + (y // 8)) & 0xFF,
                (base_b + ((x + y) // 16)) & 0xFF,
            ])

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack("!I", len(data))
            + tag
            + data
            + struct.pack("!I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=1)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_pseudo_office_doc(rng: random.Random, target_bytes: int, doc_type: str) -> bytes:
    body = make_text_payload(rng, target_bytes).decode("utf-8")
    xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<document type="{doc_type}" version="1.0">\n'
        f"  <metadata><author>LabUser</author><classification>Internal</classification></metadata>\n"
        f"  <body>\n{body}\n  </body>\n"
        f"</document>\n"
    )
    return xml.encode("utf-8")


def seed_sandbox(
    root: Path = DEFAULT_SANDBOX / "UserData",
    files_per_dir: int = 80,
    seed: int = DEFAULT_RNG_SEED,
) -> None:
    rng = random.Random(seed)
    root.mkdir(parents=True, exist_ok=True)

    manifest = {
        "sandbox_root": str(root.resolve()),
        "rng_seed": seed,
        "files_per_dir": files_per_dir,
        "canary_paths": [],
        "baseline_index": {},
    }

    all_dirs = [root] + [root / sub for sub in SUBDIRS]
    for d in all_dirs:
        d.mkdir(parents=True, exist_ok=True)

    # 1. Deploy canary decoy files at root and every subdirectory
    for d in all_dirs:
        for cname, ctype in CANARY_TEMPLATES:
            cpath = d / cname
            payload = make_pseudo_office_doc(rng, 4096, ctype)
            cpath.write_bytes(payload)
            rel = str(cpath.relative_to(root)).replace("\\", "/")
            manifest["canary_paths"].append(rel)
            manifest["baseline_index"][rel] = {
                "size": len(payload),
                "entropy": shannon_entropy(payload[:65536]),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "is_canary": True,
            }

    # 2. Populate realistic user dataset across subdirectories
    generators = [
        (".txt", lambda r: make_text_payload(r, r.randint(4_096, 65_536))),
        (".csv", lambda r: make_csv_payload(r, r.randint(80, 600))),
        (".pdf", lambda r: make_minimal_pdf(r, r.randint(8_192, 98_304))),
        (".docx", lambda r: make_pseudo_office_doc(r, r.randint(12_288, 81_920), "docx")),
        (".xlsx", lambda r: make_pseudo_office_doc(r, r.randint(12_288, 81_920), "xlsx")),
        (".png", lambda r: make_minimal_png(r, r.choice([96, 128, 192]), r.choice([96, 128, 192]))),
    ]

    for sub in SUBDIRS:
        folder = root / sub
        for idx in range(files_per_dir):
            ext, gen_fn = rng.choice(generators)
            stem = f"{rng.choice(SAMPLE_WORDS)}_{rng.choice(SAMPLE_WORDS)}_{idx:03d}"
            fpath = folder / f"{stem}{ext}"
            payload = gen_fn(rng)
            fpath.write_bytes(payload)

            rel = str(fpath.relative_to(root)).replace("\\", "/")
            manifest["baseline_index"][rel] = {
                "size": len(payload),
                "entropy": shannon_entropy(payload[:65536]),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "is_canary": False,
            }

    manifest_path = root.parent / "baseline_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    entropies = [v["entropy"] for v in manifest["baseline_index"].values()]
    print(f"[+] Seeded {len(manifest['baseline_index'])} files in {root} (seed={seed})")
    print(f"[+] Canaries deployed: {len(manifest['canary_paths'])}")
    print(
        f"[+] Baseline entropy range: min={min(entropies):.2f}, "
        f"avg={sum(entropies)/len(entropies):.2f}, max={max(entropies):.2f}"
    )
    print(f"[+] Baseline manifest saved to: {manifest_path}")


def main():
    parser = argparse.ArgumentParser(description="Parameterized LabSandbox Seeder")
    parser.add_argument("--seed", type=int, default=DEFAULT_RNG_SEED, help="RNG seed for sandbox generation")
    parser.add_argument("--files-per-dir", type=int, default=80, help="Files generated per subdirectory")
    parser.add_argument("--sandbox", type=Path, default=DEFAULT_SANDBOX, help="Sandbox root directory")
    args = parser.parse_args()

    seed_sandbox(
        root=args.sandbox / "UserData",
        files_per_dir=args.files_per_dir,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
