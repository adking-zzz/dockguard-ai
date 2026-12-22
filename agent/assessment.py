"""Restrict the assessment fields disclosed to the model and shown as evidence."""
import re

from scanners.risk import assess

# Only forward the eight base metrics. Do not pass arbitrary report strings.
BASE_VECTOR = re.compile(
    r"CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]"
)


def assessment_for(finding):
    data = finding.get("assessment")
    if not isinstance(data, dict):
        return None
    if finding["scanner"] != "trivy_scanner":
        # Use trusted local wording, never a free-text rationale from the report.
        profile = assess(finding["rule_id"])
        expected = profile["assessment"]
        if (data.get("method") == expected["method"] and finding["severity"] == profile["severity"]
                and all(type(data.get(k)) is int and data[k] == expected[k]
                        for k in ("likelihood", "impact", "score"))):
            return expected
        return None

    entries = data.get("cvss_v3")
    if data.get("method") != "trivy-reported" or not isinstance(entries, list):
        return None
    scores = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        source, score = entry.get("source"), entry.get("score")
        if (not isinstance(source, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", source)
                or type(score) not in (int, float) or not 0 <= score <= 10):
            continue
        item = {"source": source, "score": score}
        vector = entry.get("vector")
        if isinstance(vector, str) and BASE_VECTOR.fullmatch(vector):
            item["vector"] = vector
        scores.append(item)
        if len(scores) == 3:
            break
    if scores:
        return {"method": "trivy-reported", "cvss_v3": scores}
    return None


def assessment_text(data):
    if "cvss_v3" in data:
        return "CVSS v3: " + "; ".join(
            f"{entry['source']} {entry['score']}/10" + (" " + entry["vector"] if "vector" in entry else "")
            for entry in data["cvss_v3"]
        )
    return (f"Rủi ro cơ sở: {data['likelihood']} × {data['impact']} = {data['score']}/25"
            f" | {data['rationale']}")
