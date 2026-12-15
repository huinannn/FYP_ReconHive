"""Small, dependency-free XLSX writer for ReconHive's report tables."""
import io
import math
import re
from xml.etree.ElementTree import Element, SubElement, tostring
from zipfile import ZIP_DEFLATED, ZipFile

_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_INVALID_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _column(index):
    result = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        result = chr(65 + remainder) + result
    return result


def _xml(element):
    return tostring(element, encoding="utf-8", xml_declaration=True)


def _styles():
    root = Element("styleSheet", xmlns=_NS)
    fonts = SubElement(root, "fonts", count="7")
    for size, color, bold in ((11, "27364B", False), (11, "FFFFFF", True),
                              (20, "19365B", True), (11, "60728A", False),
                              (11, "AD3442", True), (11, "925D0C", True), (11, "247761", True)):
        font = SubElement(fonts, "font")
        SubElement(font, "sz", val=str(size))
        SubElement(font, "name", val="Calibri")
        SubElement(font, "color", rgb="FF" + color)
        if bold:
            SubElement(font, "b")
    fills = SubElement(root, "fills", count="7")
    for pattern, color in (("none", None), ("gray125", None), ("solid", "19365B"),
                           ("solid", "F3F6FA"), ("solid", "FCECEE"),
                           ("solid", "FFF3DC"), ("solid", "E8F5F1")):
        fill = SubElement(SubElement(fills, "fill"), "patternFill", patternType=pattern)
        if color:
            SubElement(fill, "fgColor", rgb="FF" + color)
            SubElement(fill, "bgColor", indexed="64")
    border = SubElement(SubElement(root, "borders", count="1"), "border")
    for side in ("left", "right", "top", "bottom", "diagonal"):
        SubElement(border, side)
    SubElement(SubElement(root, "cellStyleXfs", count="1"), "xf", numFmtId="0", fontId="0", fillId="0", borderId="0")
    formats = SubElement(root, "cellXfs", count="9")
    for font, fill in ((0, 0), (1, 2), (2, 0), (3, 0), (0, 3), (0, 0), (4, 4), (5, 5), (6, 6)):
        style = SubElement(formats, "xf", numFmtId="0", fontId=str(font), fillId=str(fill),
                           borderId="0", xfId="0", applyAlignment="1")
        SubElement(style, "alignment", vertical="top", wrapText="1")
    SubElement(SubElement(root, "cellStyles", count="1"), "cellStyle", name="Normal", xfId="0", builtinId="0")
    return root


def workbook_bytes(title, period, generated, head, rows):
    """Generate a real XLSX workbook with literal text cells, widths and filters."""
    last_col = _column(len(head))
    sheet = Element("worksheet", xmlns=_NS)
    properties = SubElement(sheet, "sheetPr")
    SubElement(properties, "pageSetUpPr", fitToPage="1")
    view = SubElement(SubElement(sheet, "sheetViews"), "sheetView", workbookViewId="0", showGridLines="0")
    SubElement(view, "pane", ySplit="5", topLeftCell="A6", activePane="bottomLeft", state="frozen")
    SubElement(view, "selection", pane="bottomLeft", activeCell="A6", sqref="A6")
    SubElement(sheet, "sheetFormatPr", defaultRowHeight="24")
    widths = [min(110, max(16, len(name) + 3, *(len(line) + 3 for row in rows
                                              for line in str(row[i]).splitlines())))
              for i, name in enumerate(head)]
    columns = SubElement(sheet, "cols")
    for index, width in enumerate(widths, 1):
        SubElement(columns, "col", min=str(index), max=str(index), width=str(width), customWidth="1")
    table = SubElement(sheet, "sheetData")

    def cell(row, column, value, style):
        attrs = {"r": f"{_column(column)}{row.attrib['r']}", "s": str(style)}
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
            SubElement(SubElement(row, "c", attrs), "v").text = str(value)
        else:
            attrs["t"] = "inlineStr"   # never interpret attacker input as an Excel formula
            value = _INVALID_XML.sub("\ufffd", str(value))
            if len(value) > 32767:
                raise ValueError("An Excel cell exceeds 32,767 characters. Export as CSV to preserve this record.")
            text = SubElement(SubElement(SubElement(row, "c", attrs), "is"), "t")
            text.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            text.text = value

    for number, text, style, height in ((1, f"ReconHive | {title}", 2, 32),
                                       (2, f"Reporting period: {period}", 3, 22),
                                       (3, f"Generated: {generated} | {len(rows)} records", 3, 22)):
        row = SubElement(table, "row", r=str(number), ht=str(height), customHeight="1")
        cell(row, 1, text, style)
    header = SubElement(table, "row", r="5", ht="26", customHeight="1")
    for column, name in enumerate(head, 1):
        cell(header, column, name, 1)

    number = 6
    for index, values in enumerate(rows):
        # Split long lists into continuation rows rather than hiding their final lines.
        lines = str(values[-1]).splitlines() or [""]
        groups, group, visual_lines = [], [], 0
        for line in lines:
            needed = max(1, math.ceil(len(line) / (widths[-1] - 3)))
            if group and (visual_lines + needed > 20 or len("\n".join(group + [line])) > 30000):
                groups.append(group)
                group, visual_lines = [], 0
            group.append(line)
            visual_lines += needed
        groups.append(group)
        for group in groups:
            record = values[:-1] + ["\n".join(group)]
            line_count = max(sum(max(1, math.ceil(len(line) / (width - 3)))
                                 for line in str(value).splitlines()) for value, width in zip(record, widths))
            row = SubElement(table, "row", r=str(number), ht=str(min(409, max(24, line_count * 16 + 8))), customHeight="1")
            for column, value in enumerate(record, 1):
                style = 4 if index % 2 == 0 else 5
                if head[column - 1] == "Risk":
                    style = {"HIGH": 6, "MEDIUM": 7, "LOW": 8}.get(str(value), style)
                cell(row, column, value, style)
            number += 1

    SubElement(sheet, "autoFilter", ref=f"A5:{last_col}{max(5, number - 1)}")
    merges = SubElement(sheet, "mergeCells", count="3")
    for row in (1, 2, 3):
        SubElement(merges, "mergeCell", ref=f"A{row}:{last_col}{row}")
    SubElement(sheet, "pageMargins", left="0.4", right="0.4", top="0.5", bottom="0.5", header="0.2", footer="0.2")
    SubElement(sheet, "pageSetup", fitToWidth="1", fitToHeight="0")

    workbook = Element("workbook", xmlns=_NS, attrib={"xmlns:r": _REL})
    SubElement(SubElement(workbook, "sheets"), "sheet", name=title, sheetId="1", attrib={"r:id": "rId1"})
    SubElement(SubElement(workbook, "definedNames"), "definedName", name="_xlnm.Print_Titles", localSheetId="0").text = f"'{title}'!$1:$5"
    relationships = Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
    SubElement(relationships, "Relationship", Id="rId1", Type=_REL + "/worksheet", Target="worksheets/sheet1.xml")
    SubElement(relationships, "Relationship", Id="rId2", Type=_REL + "/styles", Target="styles.xml")
    root_rels = Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
    SubElement(root_rels, "Relationship", Id="rId1", Type=_REL + "/officeDocument", Target="xl/workbook.xml")
    types = Element("Types", xmlns="http://schemas.openxmlformats.org/package/2006/content-types")
    SubElement(types, "Default", Extension="rels", ContentType="application/vnd.openxmlformats-package.relationships+xml")
    SubElement(types, "Default", Extension="xml", ContentType="application/xml")
    for part, content_type in (("/xl/workbook.xml", "sheet.main"), ("/xl/worksheets/sheet1.xml", "worksheet"), ("/xl/styles.xml", "styles")):
        SubElement(types, "Override", PartName=part, ContentType=f"application/vnd.openxmlformats-officedocument.spreadsheetml.{content_type}+xml")
    result = io.BytesIO()
    with ZipFile(result, "w", ZIP_DEFLATED) as archive:
        for name, element in (("[Content_Types].xml", types), ("_rels/.rels", root_rels),
                              ("xl/workbook.xml", workbook), ("xl/_rels/workbook.xml.rels", relationships),
                              ("xl/styles.xml", _styles()), ("xl/worksheets/sheet1.xml", sheet)):
            archive.writestr(name, _xml(element))
    return result.getvalue()
