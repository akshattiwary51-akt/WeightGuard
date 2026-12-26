"""Redacting custom and optional Presidio recognizers."""
import re, os

PATTERNS=[
    ("email",r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b","MEDIUM","HIGH"),
    ("api_key_like",r"\b(?:sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,})\b","HIGH","HIGH"),
    ("access_token_like",r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}","HIGH","MEDIUM"),
    ("password_like",r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*[^\s,;]{8,}","HIGH","MEDIUM"),
    ("phone",r"(?<!\d)(?:(?:\+91|0091)[ -]?)?[6-9]\d{9}(?!\d)","MEDIUM","MEDIUM"),
    ("aadhaar_like",r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)","MEDIUM","MEDIUM"),
    ("pan_like",r"\b[A-Z]{5}\d{4}[A-Z]\b","MEDIUM","MEDIUM"),
]
_PRESIDIO_ENGINE=None
_PRESIDIO_READY=False

def _presidio_engine():
    global _PRESIDIO_ENGINE,_PRESIDIO_READY
    if _PRESIDIO_READY: return _PRESIDIO_ENGINE
    _PRESIDIO_READY=True
    try:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NoOpNlpEngine
        registry=RecognizerRegistry(supported_languages=["en"])
        for label,pattern,_,confidence in PATTERNS:
            score=0.9 if confidence=="HIGH" else 0.75
            registry.add_recognizer(PatternRecognizer(supported_entity="WG_"+label.upper(),name="WeightGuard_"+label,patterns=[Pattern(label,pattern,score)]))
        engine=AnalyzerEngine(registry=registry,nlp_engine=NoOpNlpEngine(models=[{"lang_code":"en","model_name":"no_op"}]),supported_languages=["en"])
        _PRESIDIO_ENGINE=engine
    except Exception:
        _PRESIDIO_ENGINE=None
    return _PRESIDIO_ENGINE

def detect_sensitive(text: str):
    """Return recognizer labels and scores only; never return/store matched substrings."""
    found={}
    for label,pattern,severity,confidence in PATTERNS:
        if re.search(pattern,text,re.I): found[label]=(severity,confidence,"custom-regex")
    try:
        if os.getenv("WG_PRESIDIO_ENABLED","").lower()!="true": return [(label,*meta) for label,meta in found.items()]
        engine=_presidio_engine()
        for result in engine.analyze(text=text,language="en",score_threshold=0.45) if engine else []:
            key=result.entity_type.removeprefix("WG_").lower()
            severity="HIGH" if result.score>=0.8 else "MEDIUM"
            confidence="HIGH" if result.score>=0.8 else "MEDIUM"
            found[key]=(severity,confidence,"presidio-pattern")
    except Exception:
        # Presidio is optional and cannot suppress custom recognizer results.
        pass
    return [(label,*meta) for label,meta in found.items()]
