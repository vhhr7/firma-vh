# -*- coding: utf-8 -*-
"""Ecuadorian PAdES-B PDF signer with exact official FirmaEC 100% vector stamp."""
import datetime
import io
import os
from pathlib import Path
from zoneinfo import ZoneInfo

import fitz
import qrcode
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.serialization import pkcs12
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.content import PdfContent
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils import layout
from pyhanko.pdf_utils.layout import BoxConstraints
from pyhanko.sign import fields as sig_fields
from pyhanko.sign import signers
from pyhanko.stamp import StaticStampStyle

EC_TZ = ZoneInfo("America/Guayaquil")
DATA_DIR = Path(os.environ.get("FIRMA_DATA_DIR", "/data"))
CERT_FILE = DATA_DIR / "cert.p12"
PASS_FILE = DATA_DIR / "cert_pass.enc"
DEFAULT_LOCATION = os.environ.get("FIRMA_UBICACION", "").strip() or "Ecuador"


def _get_fernet() -> Fernet:
    key = os.environ.get("FIRMA_SECRET_KEY", "").strip()
    if not key:
        raise RuntimeError("FIRMA_SECRET_KEY is not configured")
    return Fernet(key.encode("utf-8"))


def save_certificate(p12_bytes: bytes | None, password: str) -> dict:
    """Validate .p12 + password, then persist cert (if provided) and encrypted password."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if p12_bytes is not None:
        raw = p12_bytes
    elif CERT_FILE.exists():
        raw = CERT_FILE.read_bytes()
    else:
        raise ValueError("No se ha cargado ningún archivo .p12 todavía.")

    try:
        private_key, cert, _chain = pkcs12.load_key_and_certificates(
            raw, password.encode("utf-8")
        )
    except Exception as exc:
        raise ValueError(f"Contraseña incorrecta o archivo .p12 inválido: {exc}") from exc

    if private_key is None or cert is None:
        raise ValueError("El archivo .p12 no contiene llave privada y certificado válidos.")

    if p12_bytes is not None:
        CERT_FILE.write_bytes(raw)
        os.chmod(CERT_FILE, 0o600)

    enc = _get_fernet().encrypt(password.encode("utf-8"))
    PASS_FILE.write_bytes(enc)
    os.chmod(PASS_FILE, 0o600)

    return get_certificate_status()


def _load_password() -> str:
    if not PASS_FILE.exists():
        raise ValueError("La contraseña del certificado .p12 aún no está configurada.")
    return _get_fernet().decrypt(PASS_FILE.read_bytes()).decode("utf-8")


def _extract_cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return attrs[0].value if attrs else name.rfc4514_string()


def get_certificate_status() -> dict:
    has_file = CERT_FILE.exists()
    has_pass = PASS_FILE.exists()
    if not has_file:
        return {"configured": False, "has_file": False, "has_pass": False}
    if not has_pass:
        return {
            "configured": False,
            "has_file": True,
            "has_pass": False,
            "filename": CERT_FILE.name,
        }
    try:
        pwd = _load_password()
        _pk, cert, _chain = pkcs12.load_key_and_certificates(
            CERT_FILE.read_bytes(), pwd.encode("utf-8")
        )
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        days_left = (not_after - now).days
        return {
            "configured": True,
            "has_file": True,
            "has_pass": True,
            "subject_cn": _extract_cn(cert.subject),
            "issuer_cn": _extract_cn(cert.issuer),
            "valid_from": not_before.astimezone(EC_TZ).strftime("%d/%m/%Y"),
            "valid_until": not_after.astimezone(EC_TZ).strftime("%d/%m/%Y"),
            "days_left": days_left,
            "expired": days_left < 0,
        }
    except Exception as exc:
        return {
            "configured": False,
            "has_file": True,
            "has_pass": False,
            "error": str(exc),
        }


def _pdf_hex_str(text: str) -> str:
    """Encode Spanish text in WinAnsiEncoding as a PDF hex string."""
    return "<" + text.encode("cp1252", errors="replace").hex().upper() + ">"


def _split_name_two_lines(full_name: str) -> tuple[str, str]:
    parts = full_name.strip().split()
    if len(parts) <= 2:
        return full_name.strip(), ""
    mid = len(parts) // 2
    return " ".join(parts[:mid]), " ".join(parts[mid:])


class FirmaECVectorStamp(PdfContent):
    """Exact official FirmaEC stamp rendered as 100% pure PDF vectors (Helvetica + QR)."""

    def __init__(self, signer_name: str, qr_payload: str, width: float, height: float):
        super().__init__(box=BoxConstraints(width=width, height=height))
        self.signer_name = signer_name
        self.qr_payload = qr_payload

    def render(self) -> bytes:
        w = self.box.width
        h = self.box.height

        # Standard PDF Type1 fonts used by native FirmaEC (Courier + Courier-Bold)
        f_reg = generic.DictionaryObject({
            generic.NameObject("/Type"): generic.NameObject("/Font"),
            generic.NameObject("/Subtype"): generic.NameObject("/Type1"),
            generic.NameObject("/BaseFont"): generic.NameObject("/Courier"),
            generic.NameObject("/Encoding"): generic.NameObject("/WinAnsiEncoding"),
        })
        f_bold = generic.DictionaryObject({
            generic.NameObject("/Type"): generic.NameObject("/Font"),
            generic.NameObject("/Subtype"): generic.NameObject("/Type1"),
            generic.NameObject("/BaseFont"): generic.NameObject("/Courier-Bold"),
            generic.NameObject("/Encoding"): generic.NameObject("/WinAnsiEncoding"),
        })
        self.resources.font[generic.NameObject("/F1")] = f_reg
        self.resources.font[generic.NameObject("/F2")] = f_bold

        ops: list[str] = ["q", "0 0 0 rg"]

        # 1. Pure vector QR code on the left (clean chunky modules, ERROR_CORRECT_L like FirmaEC)
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=1,
            border=0,
        )
        qr.add_data(self.qr_payload)
        qr.make(fit=True)
        matrix = qr.get_matrix()
        n = len(matrix)

        pad = 2.0
        qr_size = min(h - 2 * pad, w * 0.34)
        qr_x0 = pad
        qr_y0 = (h - qr_size) / 2.0
        cell = qr_size / n

        # Single path: merge each row's dark modules into horizontal runs and
        # fill everything ONCE. Filling each module separately makes viewers
        # (Acrobat, Chrome/pdf.js, Foxit) anti-alias every edge, leaving faint
        # white seams that make the QR look blurry / grey.
        for r_idx, row in enumerate(matrix):
            ry = qr_y0 + (n - 1 - r_idx) * cell
            c = 0
            while c < n:
                if row[c]:
                    start = c
                    while c < n and row[c]:
                        c += 1
                    ops.append(f"{qr_x0 + start * cell:.4f} {ry:.4f} {(c - start) * cell:.4f} {cell:.4f} re")
                else:
                    c += 1
        ops.append("f")

        # 2. Native FirmaEC layout: Courier text glued to the right of the QR,
        #    block vertically centred on it, name in Courier-Bold word-wrapped.
        cw = 0.6  # Courier glyph advance (em), identical for every glyph
        tx = qr_x0 + qr_size + 1.0
        avail_w = max(30.0, w - tx - 1.0)
        line1 = "Validar únicamente en FirmaEC."
        line2 = "Firmado electrónicamente por:"
        words = self.signer_name.split() or [self.signer_name]

        fs_s = min(qr_size * 0.089, avail_w / (len(line1) * cw))
        fs_n = min(qr_size * 0.173, fs_s * 1.95)

        def wrap(fs: float) -> list[str]:
            maxc = max(1, int(avail_w / (fs * cw)))
            lines: list[str] = []
            cur = ""
            for wd in words:
                cand = f"{cur} {wd}".strip()
                if len(cand) <= maxc or not cur:
                    cur = cand
                else:
                    lines.append(cur)
                    cur = wd
            if cur:
                lines.append(cur)
            return lines

        while True:
            name_lines = wrap(fs_n)
            longest = max(len(l) for l in name_lines)
            block = 0.62 * fs_s + 1.31 * fs_s + 0.94 * fs_n + (len(name_lines) - 1) * 0.78 * fs_n
            if (longest * fs_n * cw <= avail_w and len(name_lines) <= 3 and block <= h) or fs_n < 3:
                break
            fs_n *= 0.95

        y = qr_y0 + qr_size / 2.0 + block / 2.0 - 0.62 * fs_s
        ops.append(f"BT /F1 {fs_s:.2f} Tf {tx:.2f} {y:.2f} Td {_pdf_hex_str(line1)} Tj ET")
        y -= 1.31 * fs_s
        ops.append(f"BT /F1 {fs_s:.2f} Tf {tx:.2f} {y:.2f} Td {_pdf_hex_str(line2)} Tj ET")
        y -= 0.94 * fs_n
        for i, ln in enumerate(name_lines):
            if i:
                y -= 0.78 * fs_n
            ops.append(f"BT /F2 {fs_n:.2f} Tf {tx:.2f} {y:.2f} Td {_pdf_hex_str(ln)} Tj ET")

        ops.append("Q")
        return "\n".join(ops).encode("ascii")


def sign_pdf_pades(
    pdf_bytes: bytes,
    page: int,
    x: float,
    y: float,
    w: float,
    h: float,
    reason: str = "",
    location: str = DEFAULT_LOCATION,
    invisible: bool = False,
) -> bytes:
    """Sign PDF using PAdES-B (pyHanko) with exact official FirmaEC vector stamp."""
    status = get_certificate_status()
    if not status.get("configured"):
        raise ValueError("El certificado .p12 no está configurado todavía.")

    password = _load_password()
    signer = signers.SimpleSigner.load_pkcs12(
        pfx_file=str(CERT_FILE),
        passphrase=password.encode("utf-8"),
    )

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    num_pages = len(doc)
    page_idx = max(0, min(page - 1, num_pages - 1))
    pw = float(doc[page_idx].rect.width)
    ph = float(doc[page_idx].rect.height)
    doc.close()

    x1 = max(0.0, min(x * pw, pw))
    x2 = max(x1 + 40.0, min((x + w) * pw, pw))
    y_top = max(0.0, min(y * ph, ph))
    y_bot = max(y_top + 20.0, min((y + h) * ph, ph))
    pdf_y1 = ph - y_bot
    pdf_y2 = ph - y_top
    box_w = x2 - x1
    box_h = pdf_y2 - pdf_y1

    now_ec = datetime.datetime.now(EC_TZ)
    signer_cn = status["subject_cn"]
    field_name = f"FirmaVH_{now_ec.strftime('%Y%m%d%H%M%S')}"

    in_buf = io.BytesIO(pdf_bytes)
    writer = IncrementalPdfFileWriter(in_buf, strict=False)

    meta = signers.PdfSignatureMetadata(
        field_name=field_name,
        reason=reason or "Firma electrónica",
        location=location or DEFAULT_LOCATION,
        name=signer_cn,
        # pyHanko usa adbe.pkcs7.detached si no se indica otro formato.
        subfilter=sig_fields.SigSeedSubFilter.PADES,
    )

    if invisible:
        sig_fields.append_signature_field(
            writer,
            sig_field_spec=sig_fields.SigFieldSpec(sig_field_name=field_name),
        )
        pdf_signer = signers.PdfSigner(meta, signer=signer)
    else:
        iso_ts = now_ec.strftime("%Y-%m-%dT%H:%M:%S.000-05:00")
        # Same QR content as native FirmaEC. Set FIRMA_QR_TEXT to use a short
        # custom text instead (fewer, larger modules = crisper on screen).
        qr_payload = os.environ.get("FIRMA_QR_TEXT", "").strip() or "\n".join([
            f"FIRMADO POR: {signer_cn}",
            f"RAZON: {reason}" if reason else "RAZON:",
            f"LOCALIZACION: {location}" if location else "LOCALIZACION:",
            f"FECHA: {iso_ts}",
            "VALIDAR CON: www.firmadigital.gob.ec",
        ])
        vector_stamp = FirmaECVectorStamp(
            signer_name=signer_cn,
            qr_payload=qr_payload,
            width=box_w,
            height=box_h,
        )
        stamp_style = StaticStampStyle(
            background=vector_stamp,
            background_opacity=1.0,
            border_width=0,
            # pyHanko defaults to 5pt margins, which shrinks the whole stamp
            # (~88%) by a non-integer factor; render it 1:1 instead.
            background_layout=layout.SimpleBoxLayoutRule(
                x_align=layout.AxisAlignment.ALIGN_MIN,
                y_align=layout.AxisAlignment.ALIGN_MIN,
                margins=layout.Margins.uniform(0),
                inner_content_scaling=layout.InnerScaling.NO_SCALING,
            ),
        )
        sig_fields.append_signature_field(
            writer,
            sig_field_spec=sig_fields.SigFieldSpec(
                sig_field_name=field_name,
                on_page=page_idx,
                box=(x1, pdf_y1, x2, pdf_y2),
            ),
        )
        pdf_signer = signers.PdfSigner(
            meta,
            signer=signer,
            stamp_style=stamp_style,
        )

    out_buf = io.BytesIO()
    pdf_signer.sign_pdf(writer, output=out_buf)
    return out_buf.getvalue()
