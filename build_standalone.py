"""Builds dashboard/standalone.html: the dashboard with two recorded runs embedded.
Opens offline by double-click — the ultimate stage fallback."""
import json, sys
from pathlib import Path
root = Path(__file__).parent
def load(p): return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]
chaos = sys.argv[1] if len(sys.argv) > 1 else root / "runs/backup-chaos-scripted.jsonl"
gov = sys.argv[2] if len(sys.argv) > 2 else root / "runs/backup-governed-scripted.jsonl"
data = json.dumps({"chaos": load(chaos), "governed": load(gov)}).replace("</", "<\\/")
html = (root / "dashboard/index.html").read_text().replace(
    '<script id="embedded" type="application/json">null</script>',
    f'<script id="embedded" type="application/json">{data}</script>')
(root / "dashboard/standalone.html").write_text(html)
print("wrote dashboard/standalone.html")
