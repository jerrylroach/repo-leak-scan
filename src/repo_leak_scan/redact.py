"""Redaction: reports never contain a full match."""

KEEP_HEAD = 3
KEEP_TAIL = 2
MASK = "****"


def redact(text: str) -> str:
    """Show the first 3 and last 2 characters; hide short matches entirely.

    A match of 10 characters or fewer would be mostly revealed, so those are
    masked completely. The mask has a fixed width so length is not leaked.
    """
    if len(text) <= 10:
        return MASK
    return f"{text[:KEEP_HEAD]}{MASK}{text[-KEEP_TAIL:]}"
