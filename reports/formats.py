"""Use the same ordered report sections for document and tabular exports."""
import csv
import re
from html import escape, unescape
from io import StringIO
from zipfile import ZipFile, ZIP_DEFLATED
from reports.report_generator import build_story, story_text


def blocks(report):
    for part in build_story(report):
        if hasattr(part, "_cellvalues"):
            for row in part._cellvalues:
                yield "row", [unescape(story_text(x) if not isinstance(x, str) else x) for x in row]
        elif hasattr(part, "text"):
            size = part.style.fontSize
            yield "h1" if size >= 13 else "h2" if size >= 11 else "p", [unescape(story_text(part))]


def safe_cell(text):
    return "'" + text if text.lstrip().startswith(("=", "-", "+", "@")) else text


def write_document(report, fmt, stream):
    if fmt == "csv":
        out = StringIO(newline="")
        writer = csv.writer(out)
        for kind, cells in blocks(report):
            writer.writerow([kind, *map(safe_cell, cells)])
        stream.write(out.getvalue().encode("utf-8-sig"))
    elif fmt == "html":
        body = ["<!doctype html><html lang=en><meta charset=utf-8><title>NetCause report</title>",
                "<style>body{font:15px/1.5 system-ui;color:#18334a;max-width:1050px;margin:3% auto}"
                "table{border-collapse:collapse;width:100%}td{border:1px solid #bccbd7;padding:6px;"
                "overflow-wrap:anywhere}tr:first-child{background:#e8f1fa}h1{font-size:22px}</style><body>"]
        table = False
        for kind, cells in blocks(report):
            if (kind == "row") != table:
                table = not table
                body.append("<table>" if table else "</table>")
            if table:
                body.append("<tr>" + "".join(f"<td>{escape(v)}</td>" for v in cells) + "</tr>")
            else:
                body.append(f"<{kind}>{escape(cells[0])}</{kind}>")
        stream.write(("".join(body) + ("</table>" if table else "") + "</body></html>").encode())
    elif fmt == "docx":
        body = []
        for kind, cells in blocks(report):
            text = escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", "  |  ".join(cells)))
            props = '<w:b/><w:color w:val="153B55"/><w:sz w:val="28"/>' if kind.startswith("h") else '<w:sz w:val="20"/>'
            body.append(f'<w:p><w:r><w:rPr>{props}</w:rPr><w:t xml:space="preserve">{text}</w:t></w:r></w:p>')
        ns = "http://schemas.openxmlformats.org"
        with ZipFile(stream, "w", ZIP_DEFLATED) as doc:
            doc.writestr("[Content_Types].xml", f'<Types xmlns="{ns}/package/2006/content-types">'
                         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
            doc.writestr("_rels/.rels", f'<Relationships xmlns="{ns}/package/2006/relationships">'
                         f'<Relationship Id="rId1" Type="{ns}/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
            doc.writestr("word/document.xml", f'<w:document xmlns:w="{ns}/wordprocessingml/2006/main"><w:body>'
                         + "".join(body) + '</w:body></w:document>')
    else:
        raise ValueError("Unknown format")
