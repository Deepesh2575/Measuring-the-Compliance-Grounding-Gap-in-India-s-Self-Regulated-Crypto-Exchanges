"""Layer 1: Automated 85-Criteria MiCA/DORA T&C & Policy Analyzer.

Combines curated legal/regulatory regex patterns with TF-IDF semantic similarity
(scikit-learn) mapped to the 85 Ordekian et al. (2025) MiCA/DORA criteria
across 4 pillars:
  - Institutional Legitimacy (9)
  - Operational Risk Management (23)
  - Exchange Liability (11)
  - Incident Management & Disclosure (42)
Extracts red-flag clauses (e.g., force majeure breach disclaimers, omnibus
wallet pooling, unilateral freezes) and outputs normalized S_comp (0-100).
"""

from __future__ import annotations

import re
import socket
import ipaddress
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import numpy as np
import requests
from bs4 import BeautifulSoup
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.config import PILLARS
import logging

logger = logging.getLogger(__name__)
MAX_POLICY_RESPONSE_BYTES = 2_000_000

# Regex patterns per criterion ID (matched case-insensitively on policy text)
CRITERION_PATTERNS: Dict[str, List[str]] = {
    "ORD-01": [r"pvt\.?\s*ltd", r"private\s+limited", r"\bllp\b", r"incorporated", r"cin\s*[:#]"],
    "ORD-02": [r"unidentifiable\s+entity", r"offshore\s+shell", r"anonymous\s+operator"],
    "ORD-03": [r"registered\s+office", r"\d{6}", r"bengaluru|mumbai|gurugram|delhi|chennai|pune|hyderabad"],
    "ORD-04": [r"located\s+in\s+(?:cayman|seychelles|bvi|panama)\s+only"],
    "ORD-05": [r"grievance\s+officer", r"support@", r"compliance@", r"legal@", r"helpdesk"],
    "ORD-06": [r"laws\s+of\s+india", r"governing\s+law", r"arbitration\s+and\s+conciliation", r"jurisdiction\s+of\s+courts"],
    "ORD-07": [r"fiu[\-\s]?ind", r"financial\s+intelligence\s+unit", r"pmla", r"reporting\s+entity"],
    "ORD-08": [r"austrac", r"fincen", r"vasp\s+license", r"lithuania|dubai\s+vara|mas\s+license"],
    "ORD-09": [r"iso[\s\/\-]*(?:iec\s*)?27001", r"soc\s*2", r"cert[\-\s]?in\s+empanelled"],
    "ORD-10": [r"penetration\s+test", r"\bvapt\b", r"vulnerability\s+assessment"],
    "ORD-11": [r"bug\s+bounty", r"hackerone", r"bugbase", r"hackenproof", r"responsible\s+disclosure"],
    "ORD-12": [r"24\s*[x×]\s*7\s+monitor", r"anomaly\s+detection", r"real[\-\s]time\s+monitoring", r"siem"],
    "ORD-13": [r"\bddos\b", r"denial[\-\s]of[\-\s]service", r"cloudflare\s+protection"],
    "ORD-14": [r"post[\-\s]?mortem", r"lessons\s+learned", r"past\s+incident\s+review"],
    "ORD-15": [r"proof[\-\s]of[\-\s]reserves", r"\bpor\b", r"srs\s*4400", r"independent\s+security\s+audit"],
    "ORD-16": [r"background\s+check", r"employee\s+vetting", r"personnel\s+screening"],
    "ORD-17": [r"in[\-\s]office\s+security", r"endpoint\s+hardening", r"disk\s+encryption", r"physical\s+security"],
    "ORD-18": [r"role[\-\s]based\s+access", r"\brbac\b", r"least\s+privilege", r"dual\s+control"],
    "ORD-19": [r"segregat(?:ed|ion)\s+(?:of\s+)?(?:user|client|customer)\s+funds", r"ring[\-\s]fenced\s+client\s+assets"],
    "ORD-20": [r"omnibus\s+(?:account|wallet)", r"pooled\s+(?:wallet|custody|account)", r"commingl(?:e|ed)"],
    "ORD-21": [r"hot\s+(?:and|&|/)\s*cold\s+wallet", r"cold\s+storage\s+and\s+hot\s+wallet"],
    "ORD-22": [r"\b9[0-9]%\s*(?:in\s+)?cold\s+storage", r"majority\s+of\s+assets\s+offline", r"\d+%\s*offline"],
    "ORD-23": [r"air[\-\s]gapped", r"offline\s+signing\s+ceremony"],
    "ORD-24": [r"multi[\-\s]?sig(?:nature)?", r"\d+[\-\s]of[\-\s]\d+\s+(?:sig|keys)"],
    "ORD-25": [r"aes[\-\s]?256", r"encrypted\s+(?:cold\s+)?wallet", r"at[\-\s]rest\s+encryption"],
    "ORD-26": [r"hardware\s+security\s+module", r"\bhsm\b", r"trusted\s+execution\s+environment", r"\btee\b"],
    "ORD-27": [r"geographically\s+distributed", r"offsite\s+vault", r"multiple\s+vault\s+locations"],
    "ORD-28": [r"multi[\-\s]?party\s+computation", r"\bmpc\b", r"fireblocks", r"bitgo\s+mpc", r"threshold\s+signature"],
    "ORD-29": [r"time[\-\s]?lock", r"cooling[\-\s]off\s+(?:period|delay)", r"withdrawal\s+delay"],
    "ORD-30": [r"backup\s+key", r"key\s+rotation", r"seed\s+recovery\s+governance"],
    "ORD-31": [r"protection\s+fund", r"custody\s+insurance", r"investor\s+protection\s+reserve", r"\bcipf\b"],
    "ORD-32": [r"no\s+(?:deposit\s+)?insurance", r"not\s+insured", r"zero\s+protection\s+fund", r"uninsured"],
    "ORD-33": [r"commercially\s+reasonable\s+efforts", r"reasonable\s+care\s+and\s+skill", r"best\s+efforts"],
    "ORD-34": [r"not\s+(?:be\s+)?liable\s+for\s+(?:any\s+)?(?:outage|downtime|service\s+interruption|technical\s+malfunction)"],
    "ORD-35": [r"not\s+(?:be\s+)?liable\s+for\s+(?:any\s+)?(?:hack|cyber[\-\s]?attack|theft|malware|security\s+breach)"],
    "ORD-36": [r"not\s+(?:be\s+)?liable\s+for\s+(?:any\s+)?data\s+(?:breach|loss|leakage)"],
    "ORD-37": [r"force\s+majeure.*?(?:cyber|hack|breach|third[\-\s]?party|network\s+attack|outage)", r"(?:cyber[\-\s]?attack|hack|security\s+breach).*?force\s+majeure"],
    "ORD-38": [r"not\s+(?:be\s+)?liable\s+for\s+(?:any\s+)?unauthori[sz]ed\s+access"],
    "ORD-39": [r"user\s+(?:is|shall\s+be)\s+(?:solely\s+)?(?:liable|responsible)\s+for\s+all\s+activity"],
    "ORD-40": [r"aggregate\s+liability\s+(?:shall\s+not\s+exceed|capped\s+at)", r"gross\s+negligence\s+or\s+wilful\s+default"],
    "ORD-41": [r"liable\s+for\s+theft\s+(?:caused\s+by|due\s+to)\s+(?:our|exchange)\s+negligence"],
    "ORD-42": [r"liable\s+for\s+loss\s+of\s+private\s+keys", r"loss\s+of\s+means\s+of\s+access"],
    "ORD-43": [r"refund\s+policy\s+for\s+unauthori[sz]ed\s+transactions", r"reimburse\s+unauthori[sz]ed\s+transfers"],
    "ORD-44": [r"(?:prohibit|not\s+allow|must\s+not\s+share).*?(?:account\s+access|credentials|password)\s+with\s+(?:any\s+)?third\s+party"],
    "ORD-45": [r"personal\s+use\s+only", r"non[\-\s]transferable\s+account", r"only\s+be\s+used\s+by\s+(?:you|the\s+registered\s+user)"],
    "ORD-46": [r"(?:must|shall)\s+(?:promptly|immediately)\s+notify\s+(?:us|the\s+exchange).*?unauthori[sz]ed"],
    "ORD-47": [r"(?:prohibit|shall\s+not).*?(?:gain|facilitate)\s+unauthori[sz]ed\s+access"],
    "ORD-48": [r"(?:prohibit|shall\s+not).*?(?:malware|virus|ddos|interfere\s+with\s+(?:our\s+)?(?:systems|servers))"],
    "ORD-49": [r"(?:prohibit|shall\s+not).*?(?:scrap|crawl|spider|harvest)\w*"],
    "ORD-50": [r"(?:prohibit|shall\s+not).*?fraud(?:ulent)?"],
    "ORD-51": [r"market\s+(?:abuse|manipulation)", r"wash\s+trading", r"spoofing"],
    "ORD-52": [r"terrorist\s+financing", r"\bcft\b", r"\buapa\b"],
    "ORD-53": [r"money\s+laundering", r"\baml\b", r"anti[\-\s]money\s+laundering", r"\bpmla\b"],
    "ORD-54": [r"mixer", r"tumbler", r"tornado\s+cash", r"privacy\s+coin"],
    "ORD-55": [r"darknet", r"underground\s+market", r"sanctioned\s+entity"],
    "ORD-56": [r"damag(?:e|ing)\s+(?:the\s+)?(?:exchange|company|platform)(?:'s)?\s+(?:interest|reputation)"],
    "ORD-57": [r"any\s+(?:unlawful|illegal)\s+(?:activity|purpose)", r"applicable\s+laws"],
    "ORD-58": [r"(?:freeze|lock|suspend)\s+(?:your\s+)?account.*?(?:security\s+concern|suspicious)"],
    "ORD-59": [r"(?:suspend|halt|discontinue)\s+(?:the\s+)?(?:platform|trading|withdrawals).*?(?:security|breach|emergency)"],
    "ORD-60": [r"(?:suspend|restrict)\s+account.*?(?:malfunction|maintenance|outage)"],
    "ORD-61": [r"(?:suspend|terminate)\s+(?:your\s+)?account.*?(?:sole\s+discretion|violation\s+of\s+(?:these\s+)?terms)"],
    "ORD-62": [r"(?:cancel|block|reverse)\s+(?:any\s+)?(?:order|transaction)"],
    "ORD-63": [r"(?:restrict|limit)\s+(?:trading|withdrawals|leverage|features)"],
    "ORD-64": [r"(?:withhold|retain|hold)\s+(?:your\s+)?(?:funds|assets|balance)"],
    "ORD-65": [r"(?:warn|alert)\s+all\s+users", r"platform[\-\s]wide\s+(?:advisory|alert)"],
    "ORD-66": [r"prior\s+warning\s+notice", r"warn\s+violators"],
    "ORD-67": [r"publish\s+(?:violations|enforcement\s+actions)"],
    "ORD-68": [r"remove\s+(?:or\s+delete\s+)?(?:non[\-\s]compliant\s+)?(?:content|orders|listings)"],
    "ORD-69": [r"(?:report|notify)\s+(?:to\s+)?(?:fiu[\-\s]?ind|cert[\-\s]?in|law\s+enforcement|authorities)"],
    "ORD-70": [r"share\s+(?:kyc|user|transaction)\s+(?:information|data|logs)\s+with\s+(?:authorities|regulators|police|courts)"],
    "ORD-71": [r"freeze\s+(?:or\s+seize\s+)?funds\s+(?:upon|pursuant\s+to)\s+(?:court|police|ed|fiu|government)\s+order"],
    "ORD-72": [r"(?:close|restrict)\s+account\s+(?:pursuant\s+to|upon)\s+(?:regulatory|legal|court)\s+order"],
    "ORD-73": [r"(?:will|shall)\s+not\s+(?:inform|notify)\s+(?:the\s+)?user.*?(?:tipping[\-\s]off|authority|investigation|pmla)"],
    "ORD-74": [r"inform\s+(?:the\s+)?user\s+unless\s+(?:prohibited|prevented)\s+by\s+law"],
    "ORD-75": [r"inform\s+(?:the\s+)?user\s+unless\s+security\s+reasons"],
    "ORD-76": [r"industry[\-\s](?:standard|best)\s+(?:security|cybersecurity)\s+(?:measures|practices)"],
    "ORD-77": [r"comply\s+with\s+(?:all\s+)?applicable\s+(?:indian\s+)?(?:laws|regulations|rules)"],
    "ORD-78": [r"(?:will|shall)\s+notify\s+(?:affected\s+)?users\s+(?:of|upon)\s+(?:any\s+)?(?:account\s+security|data\s+breach)"],
    "ORD-79": [r"may\s+notify\s+(?:users\s+)?(?:of|upon)\s+(?:account|data)\s+(?:security|breach)"],
    "ORD-80": [r"(?:will|shall)\s+notify\s+(?:users|customers)\s+(?:of|upon)\s+(?:any\s+)?platform[\-\s]wide\s+(?:security\s+incident|breach)"],
    "ORD-81": [r"may\s+notify\s+(?:users\s+)?(?:of|upon)\s+platform\s+(?:security|incident)"],
    "ORD-82": [r"notify\s+via\s+(?:public\s+channels|status\s+page|blog|website)"],
    "ORD-83": [r"notify\s+(?:affected\s+users\s+)?(?:privately|via\s+email|in[\-\s]app\s+notification)"],
    "ORD-84": [r"(?:will|shall)\s+notify\s+(?:you|user)\s+when\s+(?:your\s+)?account\s+is\s+(?:frozen|restricted)\s+for\s+security"],
    "ORD-85": [r"may\s+notify\s+(?:you|user)\s+(?:regarding|when)\s+account\s+(?:freeze|restriction)"],
}

RED_FLAG_DESCRIPTIONS: Dict[str, Tuple[str, str]] = {
    "ORD-20": ("CRITICAL", "Omnibus / Pooled Wallet Custody Without Per-User Segregation"),
    "ORD-32": ("HIGH", "Explicit Absence of Deposit Insurance or Protection Fund"),
    "ORD-35": ("CRITICAL", "Blanket Disclaimer of Liability for Cyberattacks / Hacking Theft"),
    "ORD-36": ("HIGH", "Disclaimer of Liability for User PII / Data Breach (DPDP Tension)"),
    "ORD-37": ("CRITICAL", "Force Majeure Clause Covering Security Breaches / Cyberattacks"),
    "ORD-38": ("HIGH", "Blanket Disclaimer of Liability for Unauthorized Account Access"),
    "ORD-39": ("HIGH", "Strict User Assumption of Risk for Any Account Activity"),
    "ORD-61": ("MEDIUM", "Unilateral Account Suspension / Termination at Sole Discretion"),
    "ORD-64": ("HIGH", "Discretionary Retention / Withholding of User Funds"),
}


def _validate_public_policy_url(url: str) -> None:
    """Reject non-HTTP and locally routed URLs before a policy fetch."""
    parsed = urlsplit(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host or parsed.username or parsed.password:
        raise ValueError("Policy URL must be an HTTP(S) URL without embedded credentials.")
    if host.casefold() == "localhost" or host.casefold().endswith((".localhost", ".local", ".internal")):
        raise ValueError("Policy URL must resolve to a public host.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            addresses = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            }
        except OSError as exc:
            raise ValueError("Policy URL host could not be resolved safely.") from exc
        if not addresses:
            raise ValueError("Policy URL host did not resolve to an address.")
        if addresses and any(not address.is_global for address in addresses):
            raise ValueError("Policy URL must resolve only to public IP addresses.")
    else:
        if not address.is_global:
            raise ValueError("Policy URL must resolve only to public IP addresses.")


def fetch_policy_text_from_url(url: str, timeout: float = 8.0) -> str:
    """Download visible text from a public policy page with validated redirects."""
    current_url = url
    for _ in range(6):
        _validate_public_policy_url(current_url)
        resp = requests.get(
            current_url,
            timeout=timeout,
            headers={"User-Agent": "CryptoGuard-Policy-Analyzer/1.0"},
            allow_redirects=False,
            stream=True,
        )
        if resp.is_redirect:
            destination = resp.headers.get("Location")
            resp.close()
            if not destination:
                raise requests.RequestException("Redirect response omitted its Location header.")
            current_url = urljoin(current_url, destination)
            continue
        try:
            resp.raise_for_status()
            chunks: list[bytes] = []
            total_bytes = 0
            for chunk in resp.iter_content(chunk_size=64 * 1024):
                total_bytes += len(chunk)
                if total_bytes > MAX_POLICY_RESPONSE_BYTES:
                    raise ValueError("Policy URL response exceeds the 2 MB limit.")
                chunks.append(chunk)
            page_text = b"".join(chunks).decode(
                resp.encoding or "utf-8", errors="replace"
            )
            soup = BeautifulSoup(page_text, "html.parser")
        finally:
            resp.close()
        break
    else:
        raise requests.TooManyRedirects("Policy URL exceeded the redirect limit.")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    text = soup.get_text(separator="\n")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines)


def _sentence_spans(text: str) -> list[tuple[int, int]]:
    """Find approximate sentence and clause spans without altering source offsets."""
    spans: list[tuple[int, int]] = []
    start = 0
    for match in re.finditer(r"[.!?](?:[\"')\]]*)?(?:\s+|$)|\n+", text):
        end = match.end()
        if text[start:end].strip():
            spans.append((start, end))
        start = end
    if text[start:].strip():
        spans.append((start, len(text)))
    return spans


def _quote_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    """Return bounded sentence context enclosing an exact regex match."""
    left_boundary = max(
        text.rfind("\n", 0, start),
        text.rfind(".", 0, start),
        text.rfind("!", 0, start),
        text.rfind("?", 0, start),
    )
    right_candidates = [
        position
        for marker in ("\n", ".", "!", "?")
        if (position := text.find(marker, end)) >= 0
    ]
    left = left_boundary + 1
    right = min(right_candidates) + 1 if right_candidates else len(text)
    if right - left > 1600:
        left = max(left, start - 500)
        right = min(right, max(end + 500, left + 1000))
    while left < right and text[left].isspace():
        left += 1
    while right > left and text[right - 1].isspace():
        right -= 1
    return left, right


def extract_liability_clauses(
    text: str, criteria_rows: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Extract evidence spans for the eleven Exchange Liability criteria ORD-33..43."""
    clean_text = text or ""
    criteria_by_id = {
        str(criterion["id"]): criterion
        for criterion in criteria_rows
        if str(criterion["id"]) in {f"ORD-{number:02d}" for number in range(33, 44)}
    }
    sentence_spans = _sentence_spans(clean_text)
    liability_ids = [f"ORD-{number:02d}" for number in range(33, 44)]
    fallback_criteria = [
        criteria_by_id.get(
            criterion_id,
            {
                "id": criterion_id,
                "criterion_name": criterion_id,
                "sub_category": "Exchange Liability",
                "indian_regulatory_mapping": "",
            },
        )
        for criterion_id in liability_ids
    ]
    semantic_matches: dict[str, tuple[int, int] | None] = {
        criterion_id: None for criterion_id in liability_ids
    }
    if sentence_spans:
        sentences = [clean_text[start:end] for start, end in sentence_spans]
        criterion_documents = [
            f"{item['criterion_name']} {item.get('sub_category', '')} "
            f"{item.get('indian_regulatory_mapping', '')}"
            for item in fallback_criteria
        ]
        try:
            vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
            matrix = vectorizer.fit_transform(criterion_documents + sentences)
            similarities = cosine_similarity(
                matrix[: len(liability_ids)], matrix[len(liability_ids) :]
            )
            for index, criterion_id in enumerate(liability_ids):
                sentence_index = int(np.argmax(similarities[index]))
                if float(similarities[index, sentence_index]) >= 0.30:
                    semantic_matches[criterion_id] = sentence_spans[sentence_index]
        except ValueError:
            logger.debug("TF-IDF fallback had no usable terms for liability extraction.")

    extracted: list[Dict[str, Any]] = []
    for criterion_id in liability_ids:
        criterion = criteria_by_id.get(criterion_id, {})
        regex_match: re.Match[str] | None = None
        for pattern in CRITERION_PATTERNS.get(criterion_id, []):
            match = re.search(pattern, clean_text, flags=re.IGNORECASE | re.DOTALL)
            if match:
                regex_match = match
                break
        if regex_match:
            start, end = _quote_bounds(clean_text, regex_match.start(), regex_match.end())
            method = "regex"
        elif semantic_matches[criterion_id] is not None:
            start, end = semantic_matches[criterion_id] or (0, 0)
            method = "nlp_tfidf"
        else:
            start, end = 0, 0
            method = "not_found"
        excerpt = clean_text[start:end] if method != "not_found" else ""
        extracted.append(
            {
                "criterion_id": criterion_id,
                "criterion_name": criterion.get("criterion_name", criterion_id),
                "clause_type": "force_majeure" if criterion_id == "ORD-37" else "liability",
                "matched": method != "not_found",
                "detection_method": method,
                "quote": excerpt,
                "span": {"start": start, "end": end} if excerpt else None,
            }
        )
    return extracted


def _find_matching_excerpt(text: str, patterns: List[str]) -> Optional[str]:
    """Return the first matching sentence/snippet for any regex in patterns."""
    sentences = re.split(r"(?<=[\.\;\n])\s+", text)
    for pat in patterns:
        rx = re.compile(pat, re.IGNORECASE | re.DOTALL)
        for sent in sentences:
            if rx.search(sent):
                cleaned = " ".join(sent.split())
                return cleaned[:260] + ("..." if len(cleaned) > 260 else "")
        m = rx.search(text)
        if m:
            start = max(0, m.start() - 60)
            end = min(len(text), m.end() + 140)
            return " ".join(text[start:end].split())
    return None


def analyze_policy_text(
    text: str,
    criteria_rows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Score raw T&C / security text against the 85 MiCA/DORA criteria.

    Args:
        text: Raw policy text.
        criteria_rows: List of criterion dicts (id, pillar, sub_category,
            criterion_name, requirement_type, polarity, indian_regulatory_mapping).
    """
    clean_text = (text or "").strip()
    if len(clean_text) < 20:
        raise ValueError("Policy text is too short for meaningful 85-criteria analysis.")

    # Split into sentences/chunks for TF-IDF semantic fallback
    chunks = [c.strip() for c in re.split(r"(?<=[\.\;\n])\s+", clean_text) if len(c.strip()) > 15]
    if not chunks:
        chunks = [clean_text]

    crit_docs = [
        f"{c['criterion_name']} {c['sub_category']} {c['indian_regulatory_mapping']}"
        for c in criteria_rows
    ]
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
    try:
        tfidf_matrix = vectorizer.fit_transform(crit_docs + chunks)
        crit_vecs = tfidf_matrix[: len(criteria_rows)]
        chunk_vecs = tfidf_matrix[len(criteria_rows) :]
        sim_matrix = cosine_similarity(crit_vecs, chunk_vecs)
    except ValueError:
        sim_matrix = np.zeros((len(criteria_rows), len(chunks)))

    results: List[Dict[str, Any]] = []
    red_flags: List[Dict[str, Any]] = []

    for idx, crit in enumerate(criteria_rows):
        cid = crit["id"]
        polarity = crit["polarity"]
        patterns = CRITERION_PATTERNS.get(cid, [])
        excerpt = _find_matching_excerpt(clean_text, patterns) if patterns else None

        max_sim = float(np.max(sim_matrix[idx])) if sim_matrix.shape[1] > 0 else 0.0
        best_chunk_idx = int(np.argmax(sim_matrix[idx])) if sim_matrix.shape[1] > 0 else 0

        regex_matched = excerpt is not None
        semantic_matched = max_sim >= 0.28

        if polarity == "Positive":
            detected = regex_matched or semantic_matched
            aligned = 1 if detected else 0
            method = "regex" if regex_matched else ("nlp_tfidf" if semantic_matched else "missing")
            evidence = excerpt or (chunks[best_chunk_idx][:220] if semantic_matched else "")
        else:
            # Adverse polarity: detecting the bad clause means NON-COMPLIANT (aligned = 0)
            # Exception for ORD-02 / ORD-04: aligned=1 unless opaque/broad-only detected AND no detailed entity/address
            adverse_found = regex_matched
            aligned = 0 if adverse_found else 1
            method = "regex_adverse_flag" if adverse_found else "clear"
            evidence = excerpt or ""

            if adverse_found and cid in RED_FLAG_DESCRIPTIONS:
                sev, title = RED_FLAG_DESCRIPTIONS[cid]
                red_flags.append({
                    "criterion_id": cid,
                    "severity": sev,
                    "title": title,
                    "pillar": crit["pillar"],
                    "excerpt": evidence,
                })

        # Also flag unilateral freeze / fund withholding even though ORD-61/64 are coded Positive
        if cid in ("ORD-61", "ORD-64") and regex_matched and cid in RED_FLAG_DESCRIPTIONS:
            sev, title = RED_FLAG_DESCRIPTIONS[cid]
            red_flags.append({
                "criterion_id": cid,
                "severity": sev,
                "title": title,
                "pillar": crit["pillar"],
                "excerpt": excerpt or "",
            })

        results.append({
            "criterion_id": cid,
            "pillar": crit["pillar"],
            "sub_category": crit["sub_category"],
            "criterion_name": crit["criterion_name"],
            "requirement_type": crit["requirement_type"],
            "polarity": polarity,
            "aligned": aligned,
            "detection_method": method,
            "confidence": round(min(1.0, 0.92 if regex_matched else max_sim), 3),
            "evidence": evidence,
        })

    total_aligned = sum(r["aligned"] for r in results)
    s_comp = round(100.0 * total_aligned / len(results), 2)
    stat_items = [r for r in results if r["requirement_type"] == "Statutory_53"]
    prac_items = [r for r in results if r["requirement_type"] == "Practice_32"]
    s_stat = round(100.0 * sum(r["aligned"] for r in stat_items) / max(1, len(stat_items)), 2)
    s_prac = round(100.0 * sum(r["aligned"] for r in prac_items) / max(1, len(prac_items)), 2)

    pillar_scores: Dict[str, float] = {}
    for p in PILLARS:
        p_items = [r for r in results if r["pillar"] == p]
        pillar_scores[p] = round(100.0 * sum(r["aligned"] for r in p_items) / max(1, len(p_items)), 2)

    return {
        "aligned_count": total_aligned,
        "total_criteria": len(results),
        "s_comp": s_comp,
        "s_comp_statutory53": s_stat,
        "s_comp_practice32": s_prac,
        "pillar_scores": {
            "P1": pillar_scores[PILLARS[0]],
            "P2": pillar_scores[PILLARS[1]],
            "P3": pillar_scores[PILLARS[2]],
            "P4": pillar_scores[PILLARS[3]],
        },
        "red_flags": red_flags,
        "liability_clauses": extract_liability_clauses(clean_text, criteria_rows),
        "criteria_results": results,
    }
