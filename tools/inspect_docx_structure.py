from pathlib import Path
import sys

from docx import Document


path = Path(sys.argv[1])
start = int(sys.argv[2]) if len(sys.argv) > 2 else 0
end = int(sys.argv[3]) if len(sys.argv) > 3 else 10**9
doc = Document(path)

for index, paragraph in enumerate(doc.paragraphs):
    if not (start <= index <= end):
        continue
    xml = paragraph._p.xml
    has_drawing = "<w:drawing" in xml or "<w:pict" in xml
    print(
        f"{index:04d}\t{paragraph.style.name}\tdraw={int(has_drawing)}\t"
        f"{paragraph.text!r}"
    )
