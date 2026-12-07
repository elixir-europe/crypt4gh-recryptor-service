"""A stand-in for the user's terminal, with scripted answers, for fast startup tests."""

from dataclasses import dataclass, field


@dataclass
class ScriptedTerminal:
    """Answers prompts from scripts and records them; an unscripted prompt fails the test.

    `lines` answer visible prompts (such as confirmations); `secrets` answer hidden prompts.
    `transcript` holds what the terminal showed, in order: messages and prompts.
    """
    lines: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)
    attached: bool = True
    line_prompts: list[str] = field(default_factory=list)
    secret_prompts: list[str] = field(default_factory=list)
    transcript: list[str] = field(default_factory=list)

    def available(self) -> bool:
        return self.attached

    def write(self, message: str) -> None:
        assert self.attached, 'wrote to a terminal that is not attached'
        self.transcript.append(message)

    def read_line(self, prompt: str) -> str:
        assert self.attached, 'prompted without a terminal'
        self.line_prompts.append(prompt)
        self.transcript.append(prompt)
        assert self.lines, f'unexpected prompt: {prompt!r}'
        return self.lines.pop(0)

    def read_secret(self, prompt: str) -> str:
        assert self.attached, 'prompted without a terminal'
        self.secret_prompts.append(prompt)
        self.transcript.append(prompt)
        assert self.secrets, f'unexpected passphrase prompt: {prompt!r}'
        return self.secrets.pop(0)

    @property
    def shown(self) -> str:
        return '\n'.join(self.transcript)

    @property
    def prompts(self) -> str:
        return '\n'.join(self.line_prompts + self.secret_prompts)
