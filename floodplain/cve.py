"""Read CVE records from NVD (API 2.0) and from CIRCL's mirror of them.

No network access: ``SpiderFoot.cveInfo()`` fetches, this module parses.
Records are external input, so unexpected shapes are skipped, never trusted.
"""

import json
import re
import typing

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_MAX_DESCRIPTION_LENGTH = 4096

_METRICS = {"cvssMetricV40": 4.0, "cvssMetricV31": 3.1, "cvssMetricV30": 3.0, "cvssMetricV2": 2.0}


class CvssScore(typing.NamedTuple):
    """One CVSS base score. A CVE often has several, and they can disagree."""

    version: float  # CVSS version: 4.0, 3.1, 3.0 or 2.0
    score: float    # 0.0 to 10.0
    primary: bool   # NVD's own score, not one submitted by a vendor or CISA


class CveRecord(typing.NamedTuple):
    """The parts of a CVE record Floodplain uses."""

    scores: typing.List[CvssScore]
    description: typing.Optional[str]
    exploitedSince: typing.Optional[str]  # date CISA listed it as known exploited (KEV)


def isCveId(value: str) -> bool:
    """Check that a value is a well-formed CVE ID.

    Args:
        value (str): possible CVE ID

    Returns:
        bool: True if it is safe to use in a URL
    """
    return isinstance(value, str) and _CVE_ID.fullmatch(value) is not None


def pickScore(scores: typing.List[CvssScore]) -> typing.Optional[float]:
    """Choose the one score that decides a CVE's severity.

    The newest CVSS version wins, then NVD's own score over a submitted one,
    then the higher score.

    Args:
        scores (list): every valid score in the record, in no useful order

    Returns:
        float: chosen score, or None if there are none
    """
    if not scores:
        return None
    return max(scores, key=lambda s: (s.version, s.primary, s.score)).score


def severity(score: float) -> str:
    """Convert a base score to a severity.

    Args:
        score (float): CVSS base score

    Returns:
        str: LOW, MEDIUM, HIGH or CRITICAL
    """
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value) -> list:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _score(version: float, cvss, primary: bool) -> typing.List[CvssScore]:
    base = _dict(cvss).get("baseScore")
    # The range check also rejects NaN, which Python's JSON parser accepts.
    if isinstance(base, bool) or not isinstance(base, (int, float)) or not 0 <= base <= 10:
        return []
    return [CvssScore(version, float(base), primary)]


def _english(descriptions) -> typing.Optional[str]:
    for item in _dicts(descriptions):
        text = item.get("value")
        if str(item.get("lang")).lower().startswith("en") and isinstance(text, str) and text.strip():
            return text.strip()[:_MAX_DESCRIPTION_LENGTH]
    return None


def _record(cve: dict) -> CveRecord:
    metrics = _dict(cve.get("metrics"))
    scores = []
    for name, version in _METRICS.items():
        for metric in _dicts(metrics.get(name)):
            scores += _score(version, metric.get("cvssData"), metric.get("type") == "Primary")
    listed = cve.get("cisaExploitAdd")
    if not isinstance(listed, str) or not _DATE.fullmatch(listed):
        listed = None
    return CveRecord(scores, _english(cve.get("descriptions")), listed)


def parseResponse(content: str) -> typing.Optional[typing.Dict[str, CveRecord]]:
    """Parse a response from CIRCL's bulk API or from NVD.

    Args:
        content (str): response body

    Returns:
        dict: CVE ID to record, or None if this is not a CVE response at all
    """
    try:
        data = _dict(json.loads(content))
    except (TypeError, ValueError, RecursionError):
        return None

    if isinstance(data.get("data"), list):
        cves = [_dict(item.get("vulnerability")) for item in _dicts(data["data"])]
    elif isinstance(data.get("vulnerabilities"), list):
        cves = [_dict(item.get("cve")) for item in _dicts(data["vulnerabilities"])]
    else:
        return None
    return {cve["id"]: _record(cve) for cve in cves if isCveId(cve.get("id"))}


def toCache(record: CveRecord) -> str:
    """Serialize a record.

    Args:
        record (CveRecord): record

    Returns:
        str: text for fromCache()
    """
    return json.dumps(record)


def fromCache(text: str) -> typing.Optional[CveRecord]:
    """Restore a record written by toCache().

    Args:
        text (str): cached text

    Returns:
        CveRecord: the record, or None if the text is damaged or from an older version
    """
    try:
        scores, description, exploitedSince = json.loads(text)
        return CveRecord([CvssScore(*score) for score in scores], description, exploitedSince)
    except (TypeError, ValueError):
        return None
