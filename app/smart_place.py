# -*- coding: utf-8 -*-
"""Smart signature placement analyzer for Ecuadorian PDF documents."""
import os
import re
import unicodedata
import fitz  # PyMuPDF


def _norm(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(c for c in nfkd if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", stripped).strip().upper()


# Default signature box in PDF points (~170 x 54 pt fits FirmaEC QR stamp cleanly)
DEFAULT_W_PT = 175.0
DEFAULT_H_PT = 54.0

# Los datos del firmante se leen del entorno para no guardarlos en el código.
NAME_PATTERNS = []
_NOMBRE = _norm(os.environ.get("FIRMA_NOMBRE", "")).split()
_APELLIDOS = _norm(os.environ.get("FIRMA_APELLIDOS", "")).split()
_CEDULA = os.environ.get("FIRMA_CEDULA", "").strip()
if len(_NOMBRE) >= 2:
    _first, _last = re.escape(_NOMBRE[0]), re.escape(_NOMBRE[-1])
    NAME_PATTERNS.append((re.compile(rf"\b{_first}\b.*\b{_last}\b"), 100, "Tu nombre"))
    NAME_PATTERNS.append((re.compile(rf"\b{_first[0]}\.?\s*{_last}\b"), 96, "Tu nombre (inicial y apellido)"))
if _APELLIDOS:
    NAME_PATTERNS.append((re.compile(r"\b" + r"\s+".join(map(re.escape, _APELLIDOS)) + r"\b"), 98, "Tus apellidos"))
if _CEDULA:
    NAME_PATTERNS.append((re.compile(rf"\b{re.escape(_CEDULA)}\b"), 95, "Tu cédula/RUC"))

KEYWORD_PATTERNS = [
    (re.compile(r"\bFIRMA\b"), 82, "Etiqueta 'Firma'"),
    (re.compile(r"\bF\.\s*\)"), 80, "Marca 'f.)'"),
    (re.compile(r"\bATENTAMENTE\b"), 78, "Cierre 'Atentamente'"),
    (re.compile(r"\bRECIBI\s+CONFORME\b"), 76, "'Recibí conforme'"),
    (re.compile(r"\bDOCENTE\b"), 72, "Rol 'Docente'"),
    (re.compile(r"\bCOORDINADOR\b"), 70, "Rol 'Coordinador'"),
    (re.compile(r"\bCONTRATISTA\b"), 70, "Rol 'Contratista'"),
    (re.compile(r"\bELABORADO\s+POR\b"), 68, "'Elaborado por'"),
    (re.compile(r"\bAPROBADO\s+POR\b"), 68, "'Aprobado por'"),
    (re.compile(r"\bREVISADO\s+POR\b"), 66, "'Revisado por'"),
    (re.compile(r"\bSOLICITANTE\b"), 66, "'Solicitante'"),
    (re.compile(r"_{6,}"), 64, "Línea de firma (_____)"),
]


# Estas palabras también aparecen en frases corridas ("la persona que firma…").
# Solo cuentan cuando la línea parece una etiqueta.
AMBIGUOUS_PATTERNS = {rf"\b{w}\b" for w in ("FIRMA", "DOCENTE", "COORDINADOR", "CONTRATISTA", "SOLICITANTE")}


def _is_label(raw: str) -> bool:
    """True si la línea parece una etiqueta de firma y no parte de un párrafo."""
    text = raw.strip()
    if re.search(r"_{3,}|\.{4,}", text) or text.endswith(":"):
        return True
    first_letter = next((c for c in text if c.isalpha()), "")
    if not first_letter.isupper() or text.endswith((".", ",", ";")):
        return False
    if re.search(r"\b(QUE|QUIEN|SE)\s+FIRMA\b", _norm(text)):
        return False
    return len(text.split()) <= 6


def _clamp_box(x: float, y: float, w: float, h: float, pw: float, ph: float):
    margin = 18.0
    w = min(w, pw - 2 * margin)
    h = min(h, ph - 2 * margin)
    x = max(margin, min(x, pw - w - margin))
    y = max(margin, min(y, ph - h - margin))
    return x, y, w, h


def analyze_pdf(pdf_bytes: bytes) -> dict:
    """Analyze a PDF and return page metadata + ranked smart signature placements."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    num_pages = len(doc)
    pages_meta = []
    candidates = []

    for idx in range(num_pages):
        page = doc[idx]
        pw, ph = float(page.rect.width), float(page.rect.height)
        pages_meta.append({"page": idx + 1, "width": round(pw, 2), "height": round(ph, 2)})

        # Slight priority boost for the last page (where signatures usually live)
        page_boost = 12 if idx == num_pages - 1 else (5 if idx == num_pages - 2 else 0)

        # Extract text lines with bounding boxes
        text_dict = page.get_text("dict")
        max_text_y = 0.0
        for block in text_dict.get("blocks", []):
            if block.get("type") != 0:
                continue
            for line in block.get("lines", []):
                bbox = line.get("bbox", [0, 0, 0, 0])
                x0, y0, x1, y1 = [float(v) for v in bbox]
                if y1 > max_text_y:
                    max_text_y = y1
                raw_text = "".join(s.get("text", "") for s in line.get("spans", []))
                norm = _norm(raw_text)
                if not norm:
                    continue

                # 1. Check direct name / ID matches
                for pat, base_score, label in NAME_PATTERNS:
                    if pat.search(norm):
                        cx = (x0 + x1) / 2.0
                        # Place directly above the printed name
                        sx = cx - DEFAULT_W_PT / 2.0
                        sy = y0 - DEFAULT_H_PT - 6.0
                        if sy < 24.0:
                            sy = y1 + 8.0
                        sx, sy, sw, sh = _clamp_box(sx, sy, DEFAULT_W_PT, DEFAULT_H_PT, pw, ph)
                        candidates.append({
                            "score": base_score + page_boost + (4 if y0 > ph * 0.45 else 0),
                            "page": idx + 1,
                            "x": round(sx / pw, 4),
                            "y": round(sy / ph, 4),
                            "w": round(sw / pw, 4),
                            "h": round(sh / ph, 4),
                            "reason": f"{label} en página {idx + 1}",
                        })

                # 2. Check signature keywords
                for pat, base_score, label in KEYWORD_PATTERNS:
                    if pat.search(norm):
                        if pat.pattern in AMBIGUOUS_PATTERNS and not _is_label(raw_text):
                            continue
                        cx = (x0 + x1) / 2.0
                        if "ATENTAMENTE" in norm:
                            # Place below "Atentamente"
                            sx = x0
                            sy = y1 + 10.0
                        else:
                            # Place above "Firma" / "_____" / role
                            sx = cx - DEFAULT_W_PT / 2.0
                            sy = y0 - DEFAULT_H_PT - 6.0
                            if sy < 24.0:
                                sy = y1 + 8.0
                        sx, sy, sw, sh = _clamp_box(sx, sy, DEFAULT_W_PT, DEFAULT_H_PT, pw, ph)
                        candidates.append({
                            "score": base_score + page_boost + (5 if y0 > ph * 0.50 else 0),
                            "page": idx + 1,
                            "x": round(sx / pw, 4),
                            "y": round(sy / ph, 4),
                            "w": round(sw / pw, 4),
                            "h": round(sh / ph, 4),
                            "reason": f"{label} en página {idx + 1}",
                        })

        # 3. Check vector horizontal signature lines in the lower 55% of the page
        for d in page.get_drawings():
            rect = d.get("rect")
            if not rect:
                continue
            rw = float(rect.width)
            rh = float(rect.height)
            if 70.0 <= rw <= pw * 0.55 and rh <= 3.0 and rect.y0 >= ph * 0.45 and rect.y0 <= ph * 0.92:
                cx = (float(rect.x0) + float(rect.x1)) / 2.0
                sx = cx - DEFAULT_W_PT / 2.0
                sy = float(rect.y0) - DEFAULT_H_PT - 4.0
                sx, sy, sw, sh = _clamp_box(sx, sy, DEFAULT_W_PT, DEFAULT_H_PT, pw, ph)
                candidates.append({
                    "score": 65 + page_boost,
                    "page": idx + 1,
                    "x": round(sx / pw, 4),
                    "y": round(sy / ph, 4),
                    "w": round(sw / pw, 4),
                    "h": round(sh / ph, 4),
                    "reason": f"Línea horizontal de firma en página {idx + 1}",
                })

        # 4. Smart whitespace fallback on the last page
        if idx == num_pages - 1:
            if max_text_y > 0 and (ph - max_text_y) >= (DEFAULT_H_PT + 36.0):
                sx = 54.0
                sy = max_text_y + 18.0
                reason = f"Espacio libre al final de la página {idx + 1}"
            else:
                sx = pw - DEFAULT_W_PT - 36.0
                sy = ph - DEFAULT_H_PT - 36.0
                reason = f"Esquina inferior derecha de la página {idx + 1}"
            sx, sy, sw, sh = _clamp_box(sx, sy, DEFAULT_W_PT, DEFAULT_H_PT, pw, ph)
            candidates.append({
                "score": 40,
                "page": idx + 1,
                "x": round(sx / pw, 4),
                "y": round(sy / ph, 4),
                "w": round(sw / pw, 4),
                "h": round(sh / ph, 4),
                "reason": reason,
            })

    doc.close()

    # Sort descending by score and deduplicate nearby candidates on the same page
    candidates.sort(key=lambda c: c["score"], reverse=True)
    deduped = []
    for c in candidates:
        too_close = False
        for existing in deduped:
            if existing["page"] == c["page"]:
                if abs(existing["x"] - c["x"]) < 0.08 and abs(existing["y"] - c["y"]) < 0.05:
                    too_close = True
                    break
        if not too_close:
            deduped.append(c)
        if len(deduped) >= 5:
            break

    return {
        "num_pages": num_pages,
        "pages": pages_meta,
        "suggested": deduped[0] if deduped else {
            "page": num_pages,
            "x": 0.55,
            "y": 0.82,
            "w": 0.28,
            "h": 0.07,
            "reason": "Posición predeterminada",
        },
        "alternatives": deduped,
    }
