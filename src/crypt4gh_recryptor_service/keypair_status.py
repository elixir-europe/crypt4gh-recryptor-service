from enum import IntEnum


class KeyPairStatus(IntEnum):
    """Result of inspecting a key pair; each value is the runner's exit status for it."""
    UNENCRYPTED_MATCHING = 10
    UNLOCKED_MATCHING = 11
    PASSPHRASE_REQUIRED = 12
    COULD_NOT_UNLOCK = 13
    MISMATCHED = 14
    UNUSABLE = 15
