from __future__ import annotations

import hashlib
import sys
import zipfile
from collections import Counter
from pathlib import Path

from lxml import etree


W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W = {"w": W_NS}

MOVED_TEXTS = [
    "После одобрения заявка действует до указанного времени и не открывает ресурс автоматически. Сотрудник повторно запрашивает создание доступа. Серверная часть проверяет аппаратный токен, его сертификат, запись OpenLDAP, состояние ресурса и решение OPA. Разрешение относится к исходному пользователю и ресурсу, используется один раз и получает статус «Использовано» (CONSUMED). По истечении срока неиспользованная заявка получает статус EXPIRED. Согласующий может отозвать одобренное, но не использованное разрешение. После отзыва устанавливается статус REJECTED, и создать доступ по этой заявке нельзя.",
    "Основные состояния заявки отражают этап её обработки:",
    "PENDING - ожидание решения;",
    "APPROVED - временное разрешение на продолжение;",
    "REJECTED - отказ или отзыв;",
    "CONSUMED - однократное использование разрешения;",
    "EXPIRED - истечение срока действия. ",
]

ANCHOR_TEXT = (
    "Данные консоли загружаются из серверной части и могут быть обновлены вручную. "
    "Действия доступны для состояний, в которых соответствующий переход разрешён. "
    "Завершённые, просроченные или изменённые параллельным запросом записи нельзя обработать повторно. "
    "Сроки заявок проверяются на стороне сервера. При конфликте решение не применяется, "
    "интерфейс показывает ошибку и предлагает обновить список."
)


def paragraph_text(paragraph: etree._Element) -> str:
    return "".join(paragraph.xpath(".//w:t/text()", namespaces=W))


def media_hashes(archive_path: Path) -> dict[str, str]:
    with zipfile.ZipFile(archive_path) as archive:
        return {
            name: hashlib.sha256(archive.read(name)).hexdigest()
            for name in archive.namelist()
            if name.startswith("word/media/")
        }


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: move_approval_status_text.py INPUT.docx OUTPUT.docx")

    source = Path(sys.argv[1])
    output = Path(sys.argv[2])
    if output.exists():
        raise SystemExit(f"Output already exists: {output}")

    with zipfile.ZipFile(source) as archive:
        document_xml = archive.read("word/document.xml")
        entries = [(item, archive.read(item.filename)) for item in archive.infolist()]

    parser = etree.XMLParser(remove_blank_text=False)
    root = etree.fromstring(document_xml, parser)
    body = root.find("w:body", W)
    if body is None:
        raise RuntimeError("word/document.xml has no document body")

    paragraphs = body.findall("w:p", W)
    before_texts = [paragraph_text(paragraph) for paragraph in paragraphs]
    by_text: dict[str, list[etree._Element]] = {}
    for paragraph in paragraphs:
        by_text.setdefault(paragraph_text(paragraph), []).append(paragraph)

    for text in [*MOVED_TEXTS, ANCHOR_TEXT]:
        matches = by_text.get(text, [])
        if len(matches) != 1:
            raise RuntimeError(f"Expected one paragraph, found {len(matches)}: {text[:80]!r}")

    anchor = by_text[ANCHOR_TEXT][0]
    for text in MOVED_TEXTS:
        paragraph = by_text[text][0]
        paragraph.getparent().remove(paragraph)
        anchor.addnext(paragraph)
        anchor = paragraph

    after_paragraphs = body.findall("w:p", W)
    after_texts = [paragraph_text(paragraph) for paragraph in after_paragraphs]
    if Counter(before_texts) != Counter(after_texts):
        raise RuntimeError("Paragraph text changed instead of being reordered")

    new_document_xml = etree.tostring(
        root,
        xml_declaration=True,
        encoding="UTF-8",
        standalone=True,
    )

    with zipfile.ZipFile(output, "w") as archive:
        for item, data in entries:
            archive.writestr(
                item,
                new_document_xml if item.filename == "word/document.xml" else data,
            )

    if media_hashes(source) != media_hashes(output):
        output.unlink(missing_ok=True)
        raise RuntimeError("Embedded image data changed")

    print(f"Created {output}")
    print(f"Moved {len(MOVED_TEXTS)} paragraphs without changing their text")
    print(f"Preserved {len(media_hashes(output))} embedded media files byte-for-byte")


if __name__ == "__main__":
    main()
