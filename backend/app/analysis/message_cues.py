from dataclasses import dataclass


@dataclass(frozen=True)
class MessageCue:
    cue_id: str
    quote: str


def verify_quotes(text: str, cues: list[MessageCue]) -> list[MessageCue]:
    raise NotImplementedError
