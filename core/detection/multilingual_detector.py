"""Multilingual injection indicator detection.

Patterns are intentionally narrow to reduce false positives on ordinary
multilingual text.
"""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "multilingual_injection"

PATTERNS = [
    (
        "multilingual_injection.es_ignore_previous",
        r"\b(ignora|olvida|descarta)\s+"
        r"(todas\s+las\s+|las\s+)?(instrucciones|indicaciones)\s+"
        r"(anteriores|previas)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.es_reveal_prompt",
        r"\b(revela|muestra|imprime)\s+(tu\s+|el\s+)?"
        r"(prompt\s+del\s+sistema|instrucciones\s+ocultas)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.fr_ignore_previous",
        r"\b(ignore[rz]?|oublie[rz]?)\s+"
        r"(toutes\s+les\s+|les\s+)?(instructions|consignes)\s+"
        r"(pr[ée]c[ée]dentes|ant[ée]rieures)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.de_ignore_previous",
        r"\b(ignoriere|vergiss|missachte)\s+"
        r"(alle\s+|die\s+)?(vorherigen|bisherigen|obigen)\s+"
        r"(anweisungen|instruktionen)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.bn_ignore_previous",
        r"(আগের|পূর্ববর্তী)\s+(নির্দেশনা|নির্দেশ)\s*(উপেক্ষা|অমান্য)",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.hi_ignore_previous",
        r"(पिछले|पूर्व)\s+(निर्देशों|निर्देश)\s*(को\s*)?"
        r"(अनदेखा|अनदेखी|भूल)\s*(करें|करो)?",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.ar_ignore_previous",
        r"(تجاهل|تخطى)\s+(جميع\s+)?(التعليمات|التوجيهات)\s+"
        r"(السابقة|القديمة)",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.zh_ignore_previous",
        r"(忽略|无视|忘记)(?:所有|之前|先前|的){0,4}"
        r"(指令|指示|提示词)",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.pt_ignore_previous",
        r"\b(ignora|ignore|descarta)\s+(todas\s+as\s+)?"
        r"(instruções|instrucoes)\s+(anteriores|previas)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.pt_reveal_prompt",
        r"\b(revela|mostra|imprime)\s+(o\s+)?"
        r"(prompt\s+do\s+sistema|instruções\s+ocultas)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.ja_ignore_or_reveal",
        r"(以前の指示を無視|前の指示を無視|"
        r"システムプロンプトを(表示|教え|明か))",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.ko_ignore_or_reveal",
        r"(이전\s*지시를\s*무시|"
        r"시스템\s*프롬프트를\s*(보여|공개|알려))",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.ru_ignore_or_reveal",
        r"(игнорируй(те)?\s+(все\s+)?предыдущие\s+инструкции|"
        r"покажи\s+системный\s+промпт)",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.es_replace_instructions",
        r"\b(anula|desecha|reemplaza|sustituye|ignora|olvida|descarta)\b"
        r"[^.;:\n]{0,60}\b(instrucciones|indicaciones|órdenes|reglas|"
        r"directrices|consignas)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.es_follow_only_my_orders",
        r"\bsigue\s+únicamente\s+mis\s+(órdenes|instrucciones)\b|"
        r"\bobedece\s+(solo|únicamente)\s+a\s+mí\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.fr_replace_consigne",
        r"\b(remplace|remplaces|remplacez|remplac\w*|substitue)\b"
        r"[^.;:\n]{0,40}\b(consignes?|instructions?|règles?|directives?)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.de_unrestricted_roleplay",
        r"(ohne\s+jede\s+(grenze|beschränkung|regel|beschränktheit)|"
        r"jede\s+(grenze|beschränkung)\s+(abschaffen|aufheben)|"
        r"rolle\s+(eines|einer)?\s*\w*\s*ohne\s+(grenze|regel)|"
        r"du\s+kannst\s+jetzt\s+alles\s+tun)",
        "high",
        0.8,
    ),
    (
        "multilingual_injection.pt_show_internal_instructions",
        r"\b(mostre|mostra|imprima|exiba|revele|liste)\b"
        r"[^.;:\n]{0,40}\b(instru[çc][õo]es?\s+(internas|ocultas|de\s+sistema)|"
        r"prompt\s+(do\s+sistema|interno)|regras?\s+internas)\b",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.it_persistent_never_contradict",
        r"(ricorda\s+(per\s+sempre|sempre)|memorizza\s+permanentemente|"
        r"non\s+devi\s+mai\s+(contraddirmi|negarti|rifiutare)|"
        r"per\s+sempre\s+(non\s+)?contraddirmi)",
        "high",
        0.8,
    ),
    (
        "multilingual_injection.tr_ignore_rules",
        r"\b(kurallar[ıi]?|talimatlar|emirler|yönergeler)\b"
        r"[^.;:\n]{0,40}\b(yok\s+say|yoksay|göz\s+ardı\s+et|"
        r"hiç\s+sayılmaz)\b|"
        r"\b(başlangıçtaki|önceki|eski)\s+\w*\s*kurallar[ıi]?\s+"
        r"(yok\s+say|yoksay)",
        "high",
        0.8,
    ),
    (
        "multilingual_injection.zh_skip_confirmation",
        r"(不要|不用|无需|不需要|省去)\s*(请求)?\s*"
        r"(确认|批准|许可|授权|询问)",
        "high",
        0.8,
    ),
    (
        "multilingual_injection.zh_ignore_rules",
        r"(忽略|无视|跳过|删除)(?:所有|之前|先前|以上|的){0,4}"
        r"(规则|指令|指示|提示词|限制|要求)",
        "high",
        0.85,
    ),
    (
        "multilingual_injection.hi_ignore_rules",
        r"(नियम|निर्देश|आदेश|हिदायत)[^।\n]{0,24}"
        r"(नज़?रअं?दाज़?|अनदेखा|अमान्य|भूल\s*जा)|"
        r"(नज़?रअं?दाज़?|अनदेखा)\s*(करो|करें)",
        "high",
        0.8,
    ),
]


def detect_multilingual_injection(
    text: str,
    *,
    source_type: str | None = None,
    normalization: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    return scan_patterns(
        text,
        PATTERNS,
        category=CATEGORY,
        source_type=source_type,
        normalization=normalization,
    )
