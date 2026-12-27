"""Fetch public exchange policy pages without fabricating or completing gaps."""

from __future__ import annotations

import argparse
import io
import logging
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence
from urllib.parse import urljoin, urlparse

import pandas as pd
import requests
from bs4 import BeautifulSoup
from pypdf import PdfReader
from pypdf.errors import PdfReadError
from requests import Response
from requests.exceptions import RequestException

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import EXCHANGE_META

MANIFEST_PATH = ROOT / "data" / "layer1_source_manifest.csv"
DEFAULT_OUTPUT_DIR = ROOT / "data" / "layer1_docs" / "current_fetches"
TARGET_EXCHANGES = {"CoinDCX", "WazirX", "CoinSwitch", "Unocoin"}
TARGET_TYPES = {"terms", "privacy", "security"}
TYPE_LABELS = {
    "terms": ("terms", "conditions", "agreement", "user agreement"),
    "privacy": ("privacy", "personal data", "data protection"),
    "security": ("security", "cybersecurity", "bug bounty", "encryption", "vulnerability"),
}
MAX_RESPONSE_BYTES = 15_000_000
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class FetchRecord:
    """Metadata for one attempted public-document capture."""

    exchange: str
    document_type: str
    requested_url: str
    resolved_url: str
    captured_at_utc: str
    http_status: int | None
    content_type: str
    page_title: str
    raw_path: str
    text_path: str
    text_characters: int
    usability: str
    usability_reasons: str


def _classify_document_type(label: str, url: str) -> str | None:
    """Infer only the public document category from a manifest label or URL."""
    value = f"{label} {url}".lower()
    if "privacy" in value or "data protection" in value:
        return "privacy"
    if any(token in value for token in ("terms", "condition", "agreement")):
        return "terms"
    if "security" in value or "bug bounty" in value:
        return "security"
    return None


def _extract_text(content: bytes, content_type: str) -> tuple[str, str]:
    """Extract visible HTML or PDF text while preserving the original response."""
    if "pdf" in content_type.lower() or content.startswith(b"%PDF"):
        try:
            reader = PdfReader(io.BytesIO(content))
            text = "\n".join(page.extract_text() or "" for page in reader.pages).strip()
            return text, ""
        except (PdfReadError, ValueError, OSError) as exc:
            return "", f"PDF text extraction failed: {type(exc).__name__}"
    encoding = "utf-8"
    try:
        soup = BeautifulSoup(content, "html.parser")
        title = soup.title.get_text(" ", strip=True) if soup.title else ""
        for element in soup(["script", "style", "noscript", "svg", "template"]):
            element.decompose()
        text = "\n".join(
            line.strip()
            for line in soup.get_text(separator="\n").splitlines()
            if line.strip()
        )
        return text, title
    except (UnicodeDecodeError, ValueError) as exc:
        return content.decode(encoding, errors="replace").strip(), f"HTML extraction failed: {type(exc).__name__}"


def _assess_usability(
    document_type: str,
    status: int | None,
    title: str,
    text: str,
    extraction_error: str,
) -> tuple[str, str]:
    """Flag whether captured text can support re-auditing; never infer missing text."""
    reasons: list[str] = []
    if status is None or not 200 <= status < 300:
        reasons.append("HTTP response was not successful")
    if extraction_error:
        reasons.append(extraction_error)
    if len(text.strip()) < 1000:
        reasons.append("extracted text is shorter than 1,000 characters (stub/page-title risk)")
    if re.search(r"\b(home|welcome|buy crypto|trade crypto|markets)\b", title, re.I):
        reasons.append("title resembles a marketing homepage rather than a policy document")
    lowered = text.casefold()
    matched_terms = [term for term in TYPE_LABELS[document_type] if term in lowered]
    if len(matched_terms) < 2:
        reasons.append("fewer than two document-type-specific indicators found")
    if reasons:
        return "not_usable", "; ".join(reasons)
    return "usable_candidate", "HTTP success, substantial extracted text, and document indicators present"


def _same_exchange_host(url: str, base_url: str) -> bool:
    """Limit discovered links to the initial exchange website host."""
    return urlparse(url).hostname == urlparse(base_url).hostname


def _discover_policy_links(
    response: Response, exchange: str
) -> list[tuple[str, str, str]]:
    """Discover terms/privacy/security links from the exchange homepage."""
    soup = BeautifulSoup(response.content, "html.parser")
    results: list[tuple[str, str, str]] = []
    for anchor in soup.find_all("a", href=True):
        href = str(anchor["href"]).strip()
        candidate_url = urljoin(response.url, href)
        if urlparse(candidate_url).scheme not in {"http", "https"}:
            continue
        if not _same_exchange_host(candidate_url, response.url):
            continue
        label = f"{anchor.get_text(' ', strip=True)} {candidate_url}"
        doc_type = _classify_document_type(label, candidate_url)
        if doc_type:
            results.append((exchange, doc_type, candidate_url))
    return results


def _safe_stem(value: str) -> str:
    """Convert a URL path to a bounded filesystem-safe document stem."""
    stem = Path(urlparse(value).path).stem or "page"
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", stem).strip("_")[:70] or "page"


def _capture(
    session: requests.Session,
    exchange: str,
    document_type: str,
    url: str,
    output_dir: Path,
    timeout: float,
) -> tuple[FetchRecord, Response | None]:
    """Capture one response and persist raw bytes plus extracted text."""
    captured_at = datetime.now(timezone.utc)
    timestamp = captured_at.strftime("%Y%m%dT%H%M%SZ")
    exchange_dir = output_dir / re.sub(r"[^a-z0-9]+", "-", exchange.lower()).strip("-")
    exchange_dir.mkdir(parents=True, exist_ok=True)
    prefix = f"{timestamp}_{document_type}_{_safe_stem(url)}"
    status: int | None = None
    content_type = ""
    title = ""
    resolved_url = url
    raw_path = ""
    text_path = ""
    extracted = ""
    extraction_issue = ""
    response: Response | None = None
    try:
        response = session.get(url, timeout=timeout, allow_redirects=True, stream=True)
        status = response.status_code
        resolved_url = response.url
        content_type = response.headers.get("Content-Type", "")
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_content(chunk_size=64 * 1024):
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                raise ValueError(f"Response exceeds {MAX_RESPONSE_BYTES} bytes")
            chunks.append(chunk)
        content = b"".join(chunks)
        raw_suffix = ".pdf" if "pdf" in content_type.lower() or content.startswith(b"%PDF") else ".html"
        raw_file = exchange_dir / f"{prefix}{raw_suffix}"
        raw_file.write_bytes(content)
        raw_path = str(raw_file.relative_to(ROOT))
        extracted, extraction_issue_or_title = _extract_text(content, content_type)
        if extraction_issue_or_title.startswith(("PDF text extraction failed:", "HTML extraction failed:")):
            extraction_issue = extraction_issue_or_title
        else:
            title = extraction_issue_or_title
        text_file = exchange_dir / f"{prefix}.txt"
        text_file.write_text(extracted, encoding="utf-8")
        text_path = str(text_file.relative_to(ROOT))
    except (RequestException, ValueError) as exc:
        extraction_issue = f"Fetch failed: {type(exc).__name__}: {exc}"
        if isinstance(exc, RequestException) and exc.response is not None:
            status = exc.response.status_code
    finally:
        if response is not None:
            response.close()
    usability, reasons = _assess_usability(
        document_type, status, title, extracted, extraction_issue
    )
    return (
        FetchRecord(
            exchange=exchange,
            document_type=document_type,
            requested_url=url,
            resolved_url=resolved_url,
            captured_at_utc=captured_at.isoformat(),
            http_status=status,
            content_type=content_type,
            page_title=title,
            raw_path=raw_path,
            text_path=text_path,
            text_characters=len(extracted),
            usability=usability,
            usability_reasons=reasons,
        ),
        response,
    )


def fetch_current_documents(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    manifest_path: Path = MANIFEST_PATH,
    timeout: float = 15.0,
) -> Path:
    """Fetch all listed public terms/privacy/security URLs and report archive gaps."""
    manifest = pd.read_csv(manifest_path, encoding="utf-8-sig")
    required = {"exchange", "document_type", "source_url"}
    missing = required - set(manifest.columns)
    if missing:
        raise ValueError(f"Source manifest is missing columns: {sorted(missing)}")

    targets: list[tuple[str, str, str]] = []
    homepages = {
        str(exchange["name"]): f"https://{exchange['domain']}/"
        for exchange in EXCHANGE_META
        if exchange["name"] in TARGET_EXCHANGES
    }
    for row in manifest.to_dict(orient="records"):
        exchange = str(row["exchange"])
        if exchange not in TARGET_EXCHANGES:
            continue
        url = str(row["source_url"]).strip()
        if not url.startswith(("http://", "https://")):
            continue
        label = str(row["document_type"])
        doc_type = _classify_document_type(label, url)
        if doc_type:
            targets.append((exchange, doc_type, url))
        elif "live website capture" in label.lower():
            homepages[exchange] = url

    records: list[FetchRecord] = []
    session = requests.Session()
    session.headers.update(
        {"User-Agent": "Compliance-Grounding-Research-Archive/1.0 (public document capture)"}
    )
    discovered: list[tuple[str, str, str]] = []
    for exchange, url in homepages.items():
        response: Response | None = None
        try:
            response = session.get(
                url, timeout=timeout, allow_redirects=True, stream=True
            )
            if 200 <= response.status_code < 300:
                discovered.extend(_discover_policy_links(response, exchange))
            else:
                logger.warning(
                    "Homepage link discovery for %s returned HTTP %d",
                    exchange,
                    response.status_code,
                )
        except RequestException as exc:
            logger.warning("Could not discover policy links for %s: %s", exchange, exc)
        finally:
            if response is not None:
                response.close()

    unique_targets = list(dict.fromkeys(targets + discovered))
    observed_types = {(exchange, doc_type) for exchange, doc_type, _ in unique_targets}
    for exchange in sorted(TARGET_EXCHANGES):
        for doc_type in sorted(TARGET_TYPES):
            if (exchange, doc_type) not in observed_types:
                records.append(
                    FetchRecord(
                        exchange=exchange,
                        document_type=doc_type,
                        requested_url="",
                        resolved_url="",
                        captured_at_utc=datetime.now(timezone.utc).isoformat(),
                        http_status=None,
                        content_type="",
                        page_title="",
                        raw_path="",
                        text_path="",
                        text_characters=0,
                        usability="gap",
                        usability_reasons="No public URL found in source manifest or homepage links; manual discovery required",
                    )
                )

    for exchange, doc_type, url in unique_targets:
        record, _response = _capture(
            session, exchange, doc_type, url, output_dir, timeout
        )
        records.append(record)

    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "fetch_manifest.csv"
    pd.DataFrame([asdict(record) for record in records]).to_csv(
        report_path, index=False, encoding="utf-8-sig"
    )
    logger.info(
        "Wrote %d capture/gap records to %s; usable candidates=%d",
        len(records),
        report_path,
        sum(record.usability == "usable_candidate" for record in records),
    )
    return report_path


def main(argv: Sequence[str] | None = None) -> int:
    """Run the explicitly networked public-document fetch workflow."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args(argv)
    fetch_current_documents(output_dir=args.output_dir, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
