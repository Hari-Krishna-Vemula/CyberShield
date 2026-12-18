from pathlib import Path
from docx import Document
from reportlab.pdfgen import canvas

folder = Path("datasets/dlp_test")
text = """CyberShield DLP Test Document

Email: student@example.com
Phone: 9876543210
Password: DemoPassword123
"""

# Create DOCX
doc = Document()
doc.add_heading("CyberShield DLP Test Document", 0)
for line in text.splitlines():
    doc.add_paragraph(line)
doc.save(folder / "test_document.docx")

# Create PDF
pdf = canvas.Canvas(str(folder / "test_document.pdf"))
y = 800
for line in text.splitlines():
    pdf.drawString(60, y, line)
    y -= 25
pdf.save()

print("All four DLP test files created successfully!")
