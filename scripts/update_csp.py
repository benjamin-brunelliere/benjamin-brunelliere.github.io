"""Recalcule les empreintes SHA-256 des scripts en ligne de chaque page HTML et met à jour la CSP.
À relancer après chaque modification d'un <script> : python3 scripts/update_csp.py"""
import re, hashlib, base64, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
for p in sorted(root.rglob("*.html")):
  h = p.read_text(encoding="utf-8")
  h = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>\n?', "", h)
  hashes = []
  for m in re.finditer(r'<script(?![^>]*type="application/ld\+json")[^>]*>(.*?)</script>', h, re.S):
      d = base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode()
      hashes.append(f"'sha256-{d}'")
  csp = ("default-src 'self'; "
         f"script-src {' '.join(hashes)}; "
         "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
         "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'none'; "
         "object-src 'none'; base-uri 'self'; form-action 'none'; upgrade-insecure-requests")
  h = h.replace('<meta charset="utf-8">', f'<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="{csp}">', 1)
  p.write_text(h, encoding="utf-8")
  print(p.relative_to(root), len(hashes), "scripts hachés")
