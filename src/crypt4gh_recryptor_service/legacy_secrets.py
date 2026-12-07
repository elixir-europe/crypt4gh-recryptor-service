"""Stop startup when a passphrase is still stored where earlier versions read it.

Run this before settings are loaded for the first time. A settings load with the removed field
in YAML fails with a validation error that shows the value, and startup rewrites the YAML file.
These checks read the files directly and never use, show or change a stored value.
"""

from pathlib import Path

from crypt4gh_recryptor_service.config import ENV_FILE, ServerMode, yml_config_file_path
from crypt4gh_recryptor_service.passphrase import PASSPHRASE_VARIABLE, UNATTENDED_SOURCES_GUIDANCE
from dotenv import dotenv_values
import yaml

LEGACY_SETTING = 'private_key_passphrase'


class LegacySecretError(RuntimeError):
    """A passphrase is stored in a file that is no longer a source. The message has no secret."""


def reject_legacy_passphrases(server_mode: ServerMode) -> None:
    _reject_yaml_passphrase(yml_config_file_path(server_mode))
    _reject_dotenv_passphrase(Path(ENV_FILE))


def _reject_yaml_passphrase(path: Path) -> None:
    if not path.exists():
        return
    try:
        config = yaml.safe_load(path.read_text())
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        # A parse error can quote the line that holds the passphrase.
        raise LegacySecretError(
            f'Cannot read the configuration file {path.resolve()}. Correct it, then start '
            f'again.') from None
    if isinstance(config, dict) and LEGACY_SETTING in config:
        raise LegacySecretError(
            f'The configuration file {path.resolve()} contains the setting {LEGACY_SETTING}. The '
            f'service no longer reads the passphrase from this file. Remove the setting from the '
            f'file, then supply the same passphrase in a different way. '
            f'{UNATTENDED_SOURCES_GUIDANCE} A key made with the earlier default passphrase still '
            f'needs that value, which is the value of the setting that you remove.')


def _reject_dotenv_passphrase(path: Path) -> None:
    if not path.exists():
        return
    try:
        names = list(dotenv_values(path))
    except (OSError, UnicodeDecodeError):
        # A decode error can quote the bytes around the passphrase.
        raise LegacySecretError(
            f'Cannot read the file {path.resolve()}. Correct it, then start again.') from None
    # The settings loader reads .env names without regard to case.
    if any(name.upper() == PASSPHRASE_VARIABLE for name in names):
        raise LegacySecretError(
            f'The file {path.resolve()} sets {PASSPHRASE_VARIABLE}. The service no longer reads '
            f'the passphrase from {ENV_FILE}. Remove that line from the file, then supply the '
            f'passphrase in a different way. {UNATTENDED_SOURCES_GUIDANCE}')
