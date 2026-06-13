from pathlib import Path
from typing import List

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


REPORT_DIR = Path(__file__).resolve().parent.parent / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def generate_login_report(attempts: List[dict], filename: str = "login_report.pdf") -> Path:
    out = REPORT_DIR / filename
    c = canvas.Canvas(str(out), pagesize=A4)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, 800, "Multi-Factor Auth Login Report")
    y = 770
    c.setFont("Helvetica", 10)
    for row in attempts[:55]:
        line = (
            f"#{row['id']} | user={row['username']} | success={row['success']} | "
            f"reason={row['reason']} | at={row['created_at']}"
        )
        c.drawString(40, y, line[:120])
        y -= 12
        if y < 60:
            c.showPage()
            y = 800
    c.save()
    return out
