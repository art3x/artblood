#!/usr/bin/env python3
"""Extract BloodHound TSX relationship help into embedded Rust data."""

from __future__ import annotations

import argparse
import ast
import html
import json
import re
from dataclasses import dataclass
from pathlib import Path


PINNED_COMMIT = "92f888bc1cc8e1c8d3a97fc9e4f2aac5ca1d8698"
RELATIONSHIPS = [
    "DelegatedEnrollmentAgent",
    "DumpSMSAPassword",
    "Enroll",
    "EnrollOnBehalfOf",
    "EnterpriseCAFor",
    "ExecuteDCOM",
    "ExtendedByPolicy",
    "ForceChangePassword",
    "GPLink",
    "GenericAll",
    "GenericWrite",
    "GetChanges",
    "GetChangesAll",
    "GoldenCert",
    "HasSIDHistory",
    "HasSession",
    "HasTrustKeys",
    "HostsCAService",
    "IssuedSignedBy",
    "ManageCA",
    "ManageCertificates",
    "MemberOf",
    "NTAuthStoreFor",
    "OIDGroupLink",
    "Owns",
    "OwnsLimitedRights",
    "OwnsRaw",
    "ProtectAdminGroups",
    "PublishedTo",
    "ReadGMSAPassword",
    "ReadLAPSPassword",
    "RootCAFor",
    "SQLAdmin",
    "SameForestTrust",
    "SpoofSIDHistory",
    "SyncLAPSPassword",
    "SyncedToADUser",
    "SyncedToEntraUser",
    "TrustedForNTAuth",
    "WriteAccountRestrictions",
    "WriteAltSecurityIdentities",
    "WriteGPLink",
    "WriteOwner",
    "WriteOwnerLimitedRights",
    "WriteOwnerRaw",
    "WritePKIEnrollmentFlag",
    "WritePKINameFlag",
    "WritePublicInformation",
    "WriteSPN",
    "MemberOfLocalGroup",
    "ADCSESC1",
    "ADCSESC10a",
    "ADCSESC10b",
    "ADCSESC13",
    "ADCSESC3",
    "ADCSESC4",
    "ADCSESC6a",
    "ADCSESC6b",
    "ADCSESC9a",
    "ADCSESC9b",
    "AbuseTGTDelegation",
    "AddAllowedToAct",
    "AddKeyCredentialLink",
    "AddMember",
    "AddSelf",
    "AdminTo",
    "AllExtendedRights",
    "AllowedToAct",
    "AllowedToDelegate",
    "CanPSRemote",
    "CanRDP",
    "ClaimSpecialIdentity",
    "CoerceAndRelayNTLMToADCS",
    "CoerceAndRelayNTLMToLDAP",
    "CoerceAndRelayNTLMToLDAPS",
    "CoerceAndRelayNTLMToSMB",
    "CoerceToTGT",
    "Contains",
    "CrossForestTrust",
    "DCFor",
    "DCSync",
]
# AdcsEsc14ScenarioA and CodeController are shared UI components, not relationship
# help maps with General/Linux/Windows/Opsec/References sections.
RELATIONSHIP_SOURCES = {
    "MemberOfLocalGroup": "MemberOf",
}
TABS = ["general", "linux", "windows", "opsec", "references"]


@dataclass(frozen=True)
class HelpLine:
    kind: str
    text: str


@dataclass(frozen=True)
class HelpVariant:
    relationship: str
    tab: str
    target_type: str | None
    has_laps: bool | None
    lines: tuple[HelpLine, ...]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def component_map(directory: Path, relationship: str) -> dict[str, Path]:
    root = directory / f"{relationship}.tsx"
    source = root.read_text(encoding="utf-8")
    imports = {
        symbol: directory / f"{relative}.tsx"
        for symbol, relative in re.findall(
            r"import\s+(\w+)\s+from\s+['\"]\./([^'\"]+)['\"]", source
        )
    }
    body_match = re.search(
        rf"const\s+{re.escape(relationship)}\s*=\s*\{{(?P<body>.*?)\}};",
        source,
        re.S,
    )
    if not body_match:
        raise ValueError(f"cannot parse component map for {relationship}")
    entries = dict(re.findall(r"(\w+)\s*:\s*(\w+)", body_match.group("body")))

    def resolve(key: str, fallback: str | None = None) -> Path | None:
        symbol = entries.get(key)
        if symbol is None and fallback is not None:
            symbol = entries.get(fallback)
        return imports.get(symbol) if symbol else None

    return {
        "general": resolve("general"),
        "linux": resolve("linuxAbuse", "abuse"),
        "windows": resolve("windowsAbuse", "abuse"),
        "opsec": resolve("opsec"),
        "references": resolve("references"),
    }


def matching_brace(source: str, start: int) -> int:
    depth = 0
    quote: str | None = None
    escaped = False
    index = start
    while index < len(source):
        char = source[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        else:
            if char in "'\"`":
                quote = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return index
        index += 1
    return -1


def split_has_laps(source: str) -> list[tuple[bool | None, str]]:
    match = re.search(r"if\s*\(\s*haslaps\s*\)\s*\{", source)
    if not match:
        return [(None, source)]
    then_start = source.find("{", match.start())
    then_end = matching_brace(source, then_start)
    if then_end < 0:
        return [(None, source)]
    else_match = re.match(r"\s*else\s*\{", source[then_end + 1 :])
    if not else_match:
        return [(True, source[then_start + 1 : then_end])]
    else_open = then_end + 1 + else_match.group(0).rfind("{")
    else_end = matching_brace(source, else_open)
    if else_end < 0:
        return [(None, source)]
    return [
        (True, source[then_start + 1 : then_end]),
        (False, source[else_open + 1 : else_end]),
    ]


def component_variants(source: str) -> list[tuple[str | None, bool | None, str]]:
    switch = re.search(r"switch\s*\(\s*targetType\s*\)", source)
    if not switch:
        return [(None, None, source)]
    tail = source[switch.end() :]
    cases = list(re.finditer(r"(?:case\s+['\"]([^'\"]+)['\"]|default)\s*:", tail))
    variants: list[tuple[str | None, bool | None, str]] = []
    for index, case in enumerate(cases):
        target = case.group(1) or "*"
        end = cases[index + 1].start() if index + 1 < len(cases) else len(tail)
        body = tail[case.end() : end]
        for has_laps, branch in split_has_laps(body):
            variants.append((target, has_laps, branch))
    return variants or [(None, None, source)]


def matching_tag(source: str, start: int, tag: str) -> tuple[int, int, str]:
    opening_end = source.find(">", start)
    if opening_end < 0:
        return (-1, -1, "")
    opening = source[start : opening_end + 1]
    token = re.compile(rf"<(/?){re.escape(tag)}\b[^>]*>", re.S)
    depth = 1
    for match in token.finditer(source, opening_end + 1):
        depth += -1 if match.group(1) else 1
        if depth == 0:
            return (opening_end + 1, match.start(), opening)
    return (-1, -1, opening)


def jsx_elements(source: str) -> list[tuple[str, str, str]]:
    start_tag = re.compile(r"<(Typography|CodeController|Link)\b", re.S)
    elements: list[tuple[str, str, str]] = []
    cursor = 0
    while match := start_tag.search(source, cursor):
        tag = match.group(1)
        inner_start, inner_end, opening = matching_tag(source, match.start(), tag)
        if inner_start < 0:
            cursor = match.end()
            continue
        elements.append((tag, opening, source[inner_start:inner_end]))
        close_end = source.find(">", inner_end) + 1
        cursor = close_end if close_end > 0 else inner_end
    return elements


def decode_js_string(token: str) -> str:
    if token.startswith("`"):
        value = token[1:-1]
        value = re.sub(r"\$\{sourceName\}", "{{source}}", value)
        value = re.sub(r"\$\{targetName\}", "{{target}}", value)
        value = re.sub(r"\$\{targetId\}", "{{target_id}}", value)
        return bytes(value, "utf-8").decode("unicode_escape")
    try:
        return ast.literal_eval(token)
    except (SyntaxError, ValueError):
        return token[1:-1]


def expression_text(expression: str) -> str:
    expression = expression.strip()
    simple = {
        "sourceName": "{{source}}",
        "targetName": "{{target}}",
        "targetId": "{{target_id}}",
        "sourceType": "{{source_type}}",
        "targetType": "{{target_type}}",
    }
    if expression in simple:
        return simple[expression]
    if "groupSpecialFormat" in expression:
        return "{{source_subject}}"
    if "typeFormat(targetType" in expression:
        return "{{target_type_name}}"
    if "sourceType" in expression and "?" in expression:
        return "{{source_actor}}"
    if expression in {"' '", '" "', "` `"}:
        return " "
    string_token = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", re.S)
    values = [decode_js_string(match.group(0)) for match in string_token.finditer(expression)]
    if values:
        return "".join(values)
    return ""


def replace_expressions(source: str) -> str:
    output: list[str] = []
    cursor = 0
    while cursor < len(source):
        start = source.find("{", cursor)
        if start < 0:
            output.append(source[cursor:])
            break
        output.append(source[cursor:start])
        end = matching_brace(source, start)
        if end < 0:
            output.append(source[start:])
            break
        output.append(expression_text(source[start + 1 : end]))
        cursor = end + 1
    return "".join(output)


def clean_inner(inner: str, code: bool = False) -> str:
    shared = {
        "AltSecIdentitiesBlurb": "GenericAll may also allow abuse of altSecurityIdentities for AD CS ESC14 account takeover.",
        "AdcsEsc14ScenarioALinux": "This permission may enable AD CS ESC14 Scenario A from Linux by writing a weak certificate mapping to altSecurityIdentities.",
        "AdcsEsc14ScenarioAWindows": "This permission may enable AD CS ESC14 Scenario A from Windows by writing a weak certificate mapping to altSecurityIdentities.",
    }
    for tag, text in shared.items():
        inner = re.sub(rf"<{tag}\s*/>", text, inner)

    def replace_link(match: re.Match[str]) -> str:
        attrs, body = match.group(1), match.group(2)
        href = re.search(r"href\s*=\s*['\"]([^'\"]+)['\"]", attrs)
        label = re.sub(r"<[^>]+>", " ", replace_expressions(body))
        label = " ".join(label.split())
        url = href.group(1) if href else ""
        if not label or label == url:
            return url
        return f"{label} ({url})" if url else label

    inner = re.sub(r"<Link\b([^>]*)>(.*?)</Link>", replace_link, inner, flags=re.S)
    inner = re.sub(r"<br\s*/?>", "\n", inner, flags=re.I)
    inner = replace_expressions(inner)
    if not code:
        inner = re.sub(r"<[^>]+>", " ", inner, flags=re.S)
    inner = html.unescape(inner)
    if code:
        rows = [row.strip() for row in inner.splitlines()]
        return "\n".join(row for row in rows if row)
    return " ".join(inner.split())


def extract_lines(source: str) -> tuple[HelpLine, ...]:
    lines: list[HelpLine] = []
    for tag, opening, inner in jsx_elements(source):
        code = tag == "CodeController" or bool(re.search(r"component\s*=.*pre", opening))
        heading = bool(re.search(r"variant\s*=\s*['\"](?:body1|h\d)['\"]", opening))
        text = clean_inner(inner, code=code)
        if not text:
            continue
        if tag == "Link":
            href = re.search(r"href\s*=\s*['\"]([^'\"]+)['\"]", opening)
            text = href.group(1) if href else text
            kind = "Reference"
        elif code:
            kind = "Code"
        elif heading:
            kind = "Heading"
        else:
            kind = "Text"
        for row in text.splitlines() if kind == "Code" else [text]:
            row = row.strip()
            if row and (not lines or lines[-1] != HelpLine(kind, row)):
                lines.append(HelpLine(kind, row))
    if not lines:
        dynamic_references = re.findall(
            r"label\s*:\s*['\"](?:\\.|[^'\"])*['\"]\s*,\s*"
            r"link\s*:\s*['\"]((?:\\.|[^'\"])*)['\"]",
            source,
            re.S,
        )
        lines.extend(HelpLine("Reference", value) for value in dynamic_references)
    return tuple(lines)


def extract_all(source_root: Path) -> list[HelpVariant]:
    variants: list[HelpVariant] = []
    for relationship in RELATIONSHIPS:
        source_relationship = RELATIONSHIP_SOURCES.get(relationship, relationship)
        directory = source_root / source_relationship
        mapping = component_map(directory, source_relationship)
        for tab in TABS:
            component = mapping[tab]
            if component is None:
                lines = (
                    HelpLine(
                        "Text",
                        f"No upstream {tab} information is available for this relationship.",
                    ),
                )
                variants.append(HelpVariant(relationship, tab, None, None, lines))
                continue
            source = component.read_text(encoding="utf-8")
            for target_type, has_laps, branch in component_variants(source):
                lines = extract_lines(branch)
                if not lines:
                    lines = (HelpLine("Text", "No abuse information available."),)
                variants.append(
                    HelpVariant(relationship, tab, target_type, has_laps, lines)
                )
    return variants


def rust_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_rust(variants: list[HelpVariant]) -> str:
    output = [
        "// @generated by scripts/generate_relationship_help.py; do not edit manually.",
        f"// Source: SpecterOps/BloodHound HelpTexts at {PINNED_COMMIT} (Apache-2.0).",
        "",
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        "pub(crate) enum GeneratedHelpLineKind {",
        "    Heading,",
        "    Text,",
        "    Code,",
        "    Reference,",
        "}",
        "",
        "#[derive(Debug, Clone, Copy)]",
        "pub(crate) struct GeneratedHelpLine {",
        "    pub(crate) kind: GeneratedHelpLineKind,",
        "    pub(crate) text: &'static str,",
        "}",
        "",
        "#[derive(Debug, Clone, Copy)]",
        "pub(crate) struct GeneratedHelpVariant {",
        "    pub(crate) relationship: &'static str,",
        "    pub(crate) tab: &'static str,",
        "    pub(crate) target_type: Option<&'static str>,",
        "    pub(crate) has_laps: Option<bool>,",
        "    pub(crate) lines: &'static [GeneratedHelpLine],",
        "}",
        "",
        "#[rustfmt::skip]",
        "pub(crate) const GENERATED_HELP_RELATIONSHIPS: &[&str] = &[",
    ]
    output.extend(f"    {rust_string(value)}," for value in RELATIONSHIPS)
    output.extend(["];", "", "#[rustfmt::skip]", "pub(crate) const GENERATED_HELP_VARIANTS: &[GeneratedHelpVariant] = &["])
    for variant in variants:
        target = (
            f"Some({rust_string(variant.target_type)})"
            if variant.target_type is not None
            else "None"
        )
        laps = (
            f"Some({str(variant.has_laps).lower()})"
            if variant.has_laps is not None
            else "None"
        )
        output.extend(
            [
                "    GeneratedHelpVariant {",
                f"        relationship: {rust_string(variant.relationship)},",
                f"        tab: {rust_string(variant.tab)},",
                f"        target_type: {target},",
                f"        has_laps: {laps},",
                "        lines: &[",
            ]
        )
        for line in variant.lines:
            output.append(
                "            GeneratedHelpLine { "
                f"kind: GeneratedHelpLineKind::{line.kind}, text: {rust_string(line.text)} "
                "},"
            )
        output.extend(["        ],", "    },"])
    output.extend(["];", ""])
    return "\n".join(output)


def main() -> None:
    args = parse_args()
    variants = extract_all(args.source_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_rust(variants), encoding="utf-8")
    print(
        f"generated {len(variants)} variants for {len(RELATIONSHIPS)} relationships at {args.output}"
    )


if __name__ == "__main__":
    main()
