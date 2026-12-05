"""A Crypt4GH logging configuration that writes debug records, including key material, to a file.

The locked Crypt4GH library logs private key material at debug level, and its key generation
command applies the logging configuration named by the C4GH_LOG environment variable.
"""

from pathlib import Path


def debug_log_config(directory: Path) -> tuple[Path, Path]:
    """Return the configuration path for C4GH_LOG and the log file it would write.

    Existing loggers stay enabled; otherwise the library's module loggers would be silenced.
    """
    log_file = directory / 'crypt4gh-debug.log'
    config = directory / 'logging.yml'
    config.write_text(f"""
version: 1
disable_existing_loggers: false
handlers:
  file:
    class: logging.FileHandler
    filename: {log_file}
    level: DEBUG
root:
  level: DEBUG
  handlers: [file]
""")
    return config, log_file


def secrets_in(text: str, secrets: list[str]) -> list[str]:
    return [secret for secret in secrets if secret in text]
