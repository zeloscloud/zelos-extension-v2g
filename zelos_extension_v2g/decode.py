"""The one seam onto zelos-packet's V2G and CAN decoders.

The decoders are switched on by keyword arguments on `PacketCapture` and
`PacketDecoder`. This module builds those keywords, says whether the installed
package has them, and names the counters the decoders report. Nothing else in
the extension spells a decode keyword; the CAN trace source, an object for one
constructor and a name for the other, is `capture.py`'s like every source.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Any

from . import pkg
from .constants import DEFAULT_CAN_PREFIX, DEFAULT_PREFIX, name_error

#: First zelos-packet release with every decoder used here: V2G, TLS sessions, CAN.
MIN_PACKET_VERSION = "0.1.4a3"

#: `zelos_packet.Metrics` attributes only a package with every decoder used here has.
_PROBES = ("v2g_tls_decrypted", "can_messages_decoded")

#: `zelos_packet.Metrics` counters reported: rows the trace refused, the V2G
#: decoder's, then the CAN decoder's.
COUNTERS = (
    "emit_errors",
    "flush_errors",
    "v2g_slac_frames",
    "v2g_slac_malformed",
    "v2g_sdp_frames",
    "v2g_messages",
    "v2g_decoded",
    "v2g_undecoded",
    "v2g_grammar_inferred",
    "v2g_framing_errors",
    "v2g_oversize",
    "v2g_tcp_gaps",
    "v2g_tcp_retransmissions",
    "v2g_streams_evicted",
    "v2g_tls_connections",
    "v2g_tls_decrypted",
    "v2g_tls_secrets_seen",
    "v2g_tls_no_secret",
    "v2g_tls_no_handshake",
    "v2g_tls_unsupported",
    "v2g_tls_auth_failures",
    "v2g_tls_buffer_overflow",
    "can_messages_received",
    "can_messages_decoded",
    "can_unknown_messages",
    "can_decode_errors",
    "can_frames_any_interface",
)

#: Capture and decoder counters that, non-zero, mean traffic was lost or seen and not decoded.
PROBLEMS = (
    "kernel_drops",
    "packets_dropped_agent",
    "read_errors",
    "emit_errors",
    "flush_errors",
    "v2g_slac_malformed",
    "v2g_undecoded",
    "v2g_framing_errors",
    "v2g_oversize",
    "v2g_tcp_gaps",
    "v2g_streams_evicted",
    "v2g_tls_no_secret",
    "v2g_tls_no_handshake",
    "v2g_tls_unsupported",
    "v2g_tls_auth_failures",
    "v2g_tls_buffer_overflow",
    "can_decode_errors",
)


class ConfigError(ValueError):
    """The configuration cannot be turned into a capture."""


@dataclass(frozen=True)
class V2gConfig:
    """What the decoder is told. Shared by capture, replay and conversion."""

    tls_keylog: str | None = None
    #: Trace source of the capture's CAN data: `<can_prefix>/<interface>/{Frame,<Message>}`.
    can_prefix: str = DEFAULT_CAN_PREFIX
    can_databases: tuple[str, ...] = ()
    can_cluster: str | None = None

    def kwargs(self) -> dict[str, Any]:
        """The native keyword arguments, `PacketCapture` and `PacketDecoder` alike."""
        return {
            "v2g": True,
            "tls_keylog": self.tls_keylog,
            "can_databases": list(self.can_databases),
            "can_cluster": self.can_cluster,
        }


def parse_v2g(
    tls_keylog: object = None,
    *,
    must_exist: bool,
    prefix: str = DEFAULT_PREFIX,
    can_prefix: object = DEFAULT_CAN_PREFIX,
    can_databases: object = (),
    can_cluster: object = None,
) -> V2gConfig:
    """The decode settings as a :class:`V2gConfig`; empty is no key log, no database.

    A live capture follows the key log as it grows, so it may not exist yet. A
    replay or conversion reads it once, up front (`must_exist`). Databases are
    loaded at the start either way. A blank database row is skipped.

    Raises:
        ConfigError: a file that must exist does not, or the CAN prefix is not
            a name or is `prefix`: the two trees would share one source.
    """
    can_prefix = str(can_prefix or "").strip()
    if error := name_error(can_prefix, "CAN Prefix", required=True):
        raise ConfigError(error)
    if can_prefix == prefix:
        raise ConfigError(f"CAN Prefix {can_prefix!r} is also the Prefix: give each its own.")
    keylog = _path(tls_keylog)
    if keylog and must_exist and not keylog.is_file():
        raise ConfigError(f"TLS key log file not found: {keylog}")
    databases = [path for raw in can_databases or () if (path := _path(raw))]
    for path in databases:
        if not path.is_file():
            raise ConfigError(f"CAN database file not found: {path}")
    return V2gConfig(
        tls_keylog=str(keylog) if keylog else None,
        can_prefix=can_prefix,
        can_databases=tuple(str(path) for path in databases),
        can_cluster=str(can_cluster or "").strip() or None,
    )


def _path(raw: object) -> Path | None:
    text = str(raw or "").strip()
    return Path(text).expanduser().resolve() if text else None


def installed_version() -> str:
    try:
        return metadata.version("zelos-packet")
    except metadata.PackageNotFoundError:
        return "none"


def supported() -> bool:
    """Whether the installed zelos-packet has the V2G decoder with TLS, and CAN decode.

    Probed, not version-compared, so a local build counts.
    """
    return pkg.available() and all(hasattr(pkg.module().Metrics, name) for name in _PROBES)


def require() -> None:
    """Raise unless the installed zelos-packet decodes V2G."""
    if not pkg.available():
        raise RuntimeError(pkg.skip_reason())
    if not supported():
        raise RuntimeError(
            f"V2G decode needs zelos-packet>={MIN_PACKET_VERSION}; installed {installed_version()}"
        )


def health(rows: list[dict[str, Any]]) -> dict[str, str]:
    """`status`, and a `message` unless it is success, for counter rows: error
    when a capture has ended, warning when a remote link is down or a
    `PROBLEMS` counter is non-zero."""
    ended = [str(r["name"]) for r in rows if not r.get("running", True)]
    if ended:
        return {
            "status": "error",
            "message": f"Capture ended on {', '.join(ended)}: see its 'error' and the "
            "extension log. Restart the extension to capture again.",
        }
    down = [str(r["name"]) for r in rows if r.get("connected") is False]
    if down:
        return {
            "status": "warning",
            "message": f"Remote link down on {', '.join(down)}: not capturing, reconnecting.",
        }
    bad = [f"{r['name']} {k}={r[k]}" for r in rows for k in PROBLEMS if r.get(k)]
    if bad:
        return {"status": "warning", "message": f"Traffic lost or not decoded: {', '.join(bad)}."}
    return {"status": "success"}


def counters(metrics: Any) -> dict[str, int]:
    """The decoder counters off a `zelos_packet.Metrics`; absent ones read 0."""
    return {name: int(getattr(metrics, name, 0) or 0) for name in COUNTERS}
