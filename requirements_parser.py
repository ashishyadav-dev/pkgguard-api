import re
from dataclasses import dataclass

_REQUIREMENT_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(?P<op>===|==|~=|>=|<=|!=|>|<)\s*(?P<version>[A-Za-z0-9._+-]+))?$"
)


@dataclass(frozen=True)
class ParsedRequirement:
    """Single parsed dependency entry from a requirements.txt file."""

    name: str
    version: str | None


def parse_requirements_text(content: str) -> tuple[list[ParsedRequirement], list[str]]:
    """Parse requirements.txt lines into (valid_requirements, invalid_lines)."""
    parsed: list[ParsedRequirement] = []
    invalid_lines: list[str] = []

    for raw_line in content.splitlines():
        # Strip inline comments and surrounding whitespace.
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        # Ignore pip option flags like -r, -e, --index-url.
        if line.startswith("-"):
            continue

        # Drop environment markers (e.g., '; python_version >= "3.10"').
        spec = line.split(";", 1)[0].strip()
        if not spec:
            continue

        match = _REQUIREMENT_PATTERN.match(spec)
        if not match:
            invalid_lines.append(raw_line.strip())
            continue

        name = match.group("name").strip()
        version = match.group("version")
        parsed.append(ParsedRequirement(name=name, version=version.strip() if version else None))

    return parsed, invalid_lines
