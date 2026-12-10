# -*- coding: utf-8 -*-
"""
Análise do código-fonte (original / .eml) de um email reportado como phishing.

Extrai o que o colaborador não consegue copiar à mão: links escondidos no HTML,
anexos (só o SHA-256 — o ficheiro nunca sai do SOCHAI), o IP de origem na cadeia
Received e os resultados SPF/DKIM/DMARC. Só usa a biblioteca padrão.

O HTML do email nunca é renderizado: é apenas lido como texto.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

MAX_EMAIL_BYTES = 5 * 1024 * 1024   # 5 MB
MAX_URLS = 30
MAX_BODY_CHARS = 5000

_URL_RE = re.compile(r"""https?://[^\s<>"'()\[\]{}]+""", re.I)
_IP_RE = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3})\]?")
_AUTH_RE = {k: re.compile(rf"\b{k}\s*=\s*([a-z]+)", re.I) for k in ("spf", "dkim", "dmarc")}
_DOMAINISH_RE = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]|$)", re.I)


class EmailParseError(ValueError):
    """O conteúdo recebido não parece o original de um email."""


# ------------------------------------------------------------------ #
# HTML: links (href + texto visível) e texto simples
# ------------------------------------------------------------------ #

class _HtmlScan(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[Tuple[str, str]] = []   # (href, texto visível)
        self.text: List[str] = []
        self._href: Optional[str] = None
        self._anchor_text: List[str] = []
        self._skip = 0                            # dentro de <script>/<style>

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor_text = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._anchor_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor_text.append(data)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _clean_url(u: str) -> str:
    return u.strip().rstrip(".,;:!?")


# ------------------------------------------------------------------ #
# Cabeçalhos
# ------------------------------------------------------------------ #

def _addr_domain(value: str) -> Optional[str]:
    addr = parseaddr(value or "")[1]
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else None


def _origin_ip(msg: EmailMessage) -> Optional[str]:
    """
    IP público mais antigo da cadeia Received (o primeiro servidor externo por onde
    o email passou). X-Originating-IP, se existir, tem prioridade.
    """
    xoip = msg.get("X-Originating-IP")
    if xoip:
        m = _IP_RE.search(str(xoip))
        if m and _is_public(m.group(1)):
            return m.group(1)
    # Os Received são acrescentados no topo: o último da lista é o mais antigo.
    for hdr in reversed(msg.get_all("Received") or []):
        hdr = str(hdr)
        # Só a parte "from ..." (antes de "by"): é aí que está quem entregou o email
        part = re.split(r"\bby\b", hdr, maxsplit=1, flags=re.I)[0]
        for ip in _IP_RE.findall(part):
            if _is_public(ip):
                return ip
    return None


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _auth_results(msg: EmailMessage) -> Dict[str, Optional[str]]:
    """SPF/DKIM/DMARC do Authentication-Results mais recente (o do servidor que recebeu)."""
    out: Dict[str, Optional[str]] = {"spf": None, "dkim": None, "dmarc": None}
    headers = [str(h) for h in (msg.get_all("Authentication-Results") or [])]
    for h in headers:
        for k, rx in _AUTH_RE.items():
            if out[k] is None:
                m = rx.search(h)
                if m:
                    out[k] = m.group(1).lower()
    if out["spf"] is None and msg.get("Received-SPF"):
        out["spf"] = str(msg["Received-SPF"]).split()[0].lower()
    return out


# ------------------------------------------------------------------ #
# Análise principal
# ------------------------------------------------------------------ #

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"   # assinatura dos ficheiros .msg (OLE2)


def _msg_to_mime(raw: bytes) -> Tuple[bytes, bool]:
    """
    Converte um .msg do Outlook de secretária em MIME (.eml), para seguir a mesma análise.
    Devolve (bytes MIME, True se o .msg só reencaminhava outro email como anexo e foi
    esse o convertido). O extract-msg (licença GPL) só é importado aqui: sem ele, o
    resto continua a funcionar.
    """
    try:
        import extract_msg
    except ImportError:
        raise EmailParseError(
            "Os ficheiros .msg do Outlook não são suportados neste servidor (falta o pacote "
            "extract-msg). No Outlook na Web use ⋯ → Ver → Ver origem da mensagem e cole o texto."
        )
    try:
        m = extract_msg.openMsg(raw)
    except Exception as e:  # noqa: BLE001 — ficheiro corrompido ou outro tipo OLE (.doc, .xls…)
        raise EmailParseError(f"Não foi possível abrir o ficheiro .msg ({type(e).__name__}).")
    try:
        if not isinstance(m, extract_msg.Message):
            raise EmailParseError(
                "Este ficheiro .msg não é um email (pode ser um convite, contacto ou tarefa)."
            )
        # «Reencaminhar como anexo» no Outlook: o email suspeito vem como .msg dentro
        # do .msg. O asEmailMessage() fundia-o no externo e perdia o remetente original.
        try:
            inner = [a.data for a in m.attachments
                     if isinstance(getattr(a, "data", None), extract_msg.Message)]
            target = inner[0] if len(inner) == 1 else m
            return target.asEmailMessage().as_bytes(policy=policy.default), target is not m
        except Exception as e:  # noqa: BLE001
            raise EmailParseError(f"Não foi possível converter o ficheiro .msg ({type(e).__name__}).")
    finally:
        close = getattr(m, "close", None)
        if callable(close):
            close()


def _forwarded_inner(msg: EmailMessage) -> Optional[EmailMessage]:
    """Se o email só reencaminha outro como anexo (.eml dentro do .eml), devolve o interno."""
    inner = [p for p in msg.walk() if p.get_content_type() == "message/rfc822"]
    if len(inner) == 1:
        payload = inner[0].get_payload()
        if isinstance(payload, list) and payload:
            return payload[0]
    return None


def parse_email(raw: bytes) -> Dict[str, Any]:
    """
    Analisa o código-fonte de um email e devolve os campos do reporte e os indicadores.
    Levanta EmailParseError se o conteúdo não parecer um email (ex.: só o texto do corpo).
    """
    if not raw or not raw.strip():
        raise EmailParseError("O conteúdo está vazio.")
    if len(raw) > MAX_EMAIL_BYTES:
        raise EmailParseError("O email é demasiado grande (máximo 5 MB).")
    from_msg = raw[:8] == _OLE_MAGIC
    msg_unwrapped = False
    if from_msg:
        raw, msg_unwrapped = _msg_to_mime(raw)

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    # Um .msg de um email interno pode não ter cabeçalhos de transporte: basta o From
    has_trace = from_msg or msg.get("Received") or msg.get("Date") or msg.get("Message-ID")
    if not msg.get("From") or not has_trace:
        raise EmailParseError(
            "Isto não parece o original do email: faltam os cabeçalhos (De:, Received:, …). "
            "Copie o email completo com «Mostrar original» / «Ver origem da mensagem»."
        )

    unwrapped = msg_unwrapped
    inner = _forwarded_inner(msg)
    if inner is not None and inner.get("From"):
        msg, unwrapped = inner, True

    plain: List[str] = []
    html_scan = _HtmlScan()
    attachments: List[Dict[str, Any]] = []

    for part in msg.walk():
        if part.is_multipart() or part.get_content_type() == "message/rfc822":
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        if part.is_attachment() or (filename and not ctype.startswith("text/")):
            data = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename or "(sem nome)",
                "content_type": ctype,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                # Imagens embutidas no corpo (logótipos, assinaturas) — pouco interesse para o VT
                "inline": not part.is_attachment(),
            })
            continue
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except (LookupError, UnicodeDecodeError):
                content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            if ctype == "text/plain":
                plain.append(content)
            else:
                try:
                    html_scan.feed(content)
                except Exception:  # HTML mal formado: fica o que já foi lido
                    pass

    # ---- URLs: href do HTML primeiro, depois os que aparecem no texto ----
    urls: List[str] = []
    seen = set()

    def _add(u: str) -> None:
        u = _clean_url(u)
        if u.lower().startswith(("http://", "https://")) and u.lower() not in seen and len(urls) < MAX_URLS:
            seen.add(u.lower())
            urls.append(u)

    mismatched: List[Dict[str, str]] = []
    for href, text in html_scan.links:
        _add(href)
        # O texto do link mostra um domínio, mas o href leva a outro
        m = _DOMAINISH_RE.match(text or "")
        h = _host(href)
        if m and h:
            shown = m.group(1).lower().removeprefix("www.")
            if shown != h and not h.endswith("." + shown) and len(mismatched) < 10:
                mismatched.append({"text": text[:120], "href": href[:300]})
    html_text = "".join(html_scan.text)
    for chunk in plain + [html_text]:
        for u in _URL_RE.findall(chunk):
            _add(u)

    body = "\n".join(p.strip() for p in plain if p.strip()) or html_text
    body = body.replace("\x00", "")   # o corpo dos .msg vem por vezes com enchimento a zeros
    body = re.sub(r"\n\s*\n+", "\n\n", body).strip()[:MAX_BODY_CHARS]

    from_hdr = str(msg.get("From", ""))
    from_addr = parseaddr(from_hdr)[1] or from_hdr
    from_dom = _addr_domain(from_hdr)
    reply_to = str(msg.get("Reply-To", "") or "")
    return_path = str(msg.get("Return-Path", "") or "")
    reply_doms = {d for _, a in getaddresses([reply_to]) if "@" in a for d in [a.rsplit("@", 1)[-1].lower()]}
    rp_dom = _addr_domain(return_path)
    auth = _auth_results(msg)

    # ---- Sinais técnicos para a triagem ----
    signals: List[str] = []
    if auth["dmarc"] in ("fail", "reject", "quarantine"):
        signals.append("DMARC falhou — o remetente pode estar falsificado")
    if auth["spf"] in ("fail", "softfail"):
        signals.append(f"SPF {auth['spf']} — o servidor de envio não está autorizado pelo domínio")
    if auth["dkim"] == "fail":
        signals.append("Assinatura DKIM inválida")
    if from_dom and reply_doms and from_dom not in reply_doms:
        signals.append(f"Responder-para ({', '.join(sorted(reply_doms))}) diferente do remetente ({from_dom})")
    if from_dom and rp_dom and rp_dom != from_dom and not rp_dom.endswith("." + from_dom):
        signals.append(f"Return-Path ({rp_dom}) diferente do remetente ({from_dom})")
    if mismatched:
        signals.append(f"{len(mismatched)} link(s) mostram um endereço mas levam a outro")

    return {
        "sender": from_addr,
        "sender_display": from_hdr[:300],
        "subject": str(msg.get("Subject", "") or "")[:500],
        "body": body,
        "urls": urls,
        "attachments": attachments,
        "headers": {
            "from": from_hdr[:300],
            "reply_to": reply_to[:300] or None,
            "return_path": return_path[:300] or None,
            "date": str(msg.get("Date", "") or "") or None,
            "message_id": str(msg.get("Message-ID", "") or "") or None,
            "origin_ip": _origin_ip(msg),
            "auth": auth,
            "received_hops": len(msg.get_all("Received") or []),
        },
        "mismatched_links": mismatched,
        "signals": signals,
        "unwrapped_forward": unwrapped,
        "source_format": "msg" if from_msg else "eml",
    }


def analysis_summary(a: Dict[str, Any]) -> Dict[str, Any]:
    """O que fica guardado no reporte: tudo menos o corpo (já vai em body_snippet)."""
    return {k: v for k, v in a.items() if k not in ("body",)}
