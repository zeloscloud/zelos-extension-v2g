"""The zelos-packet seam: how it refuses, and the installed wheel decoding the
bundled captures through the extension's own convert path."""

from __future__ import annotations

import gzip
import inspect
import json
import shutil
import struct
from pathlib import Path

import pytest

from zelos_extension_v2g import actions, converter, decode, pkg
from zelos_extension_v2g import capture as capture_mod
from zelos_extension_v2g.capture import CaptureSession, InterfaceConfig
from zelos_extension_v2g.demo import DEMO_PCAP

from .conftest import FILES, FakeCapture


class TestRequire:
    def test_a_package_without_the_decoder_is_refused_by_version(self, fake_packet, monkeypatch):
        monkeypatch.delattr(fake_packet.Metrics, "v2g_tls_decrypted")
        monkeypatch.setattr(decode, "installed_version", lambda: "0.0.6")
        with pytest.raises(RuntimeError, match=r"needs zelos-packet>=0\.1\.4a3; installed 0\.0\.6"):
            CaptureSession(InterfaceConfig("en0", "en0"), "V2G").start()
        assert FakeCapture.instances == []

    def test_a_missing_package_is_its_own_message(self, monkeypatch):
        monkeypatch.setattr(pkg, "available", lambda: False)
        monkeypatch.setattr(pkg, "skip_reason", lambda: "zelos-packet is not installed")
        with pytest.raises(RuntimeError, match="not installed"):
            decode.require()


class TestInstalledWheel:
    def test_every_counter_and_keyword_exists_in_the_installed_wheel(self):
        import zelos_packet

        assert decode.supported()
        assert [c for c in decode.COUNTERS if not hasattr(zelos_packet.Metrics, c)] == []
        session = CaptureSession(InterfaceConfig("lo", "lo"), "V2G")
        accepted = inspect.signature(zelos_packet.PacketCapture).parameters
        assert [k for k in session.capture_kwargs() if k not in accepted] == []

    def test_remote_keywords_bind_to_the_installed_wheel(self, monkeypatch):
        import zelos_packet
        from zelos_packet.remote_devices import RemoteInterface

        monkeypatch.setattr(capture_mod, "make_trace_source", lambda name: name)
        remote = RemoteInterface(host="edge-1", interface="eth0", name="edge-1-eth0")
        session = CaptureSession(InterfaceConfig("eth0", "edge-1-eth0", remote), "V2G")
        inspect.signature(zelos_packet.SshPacketCapture).bind(**session.ssh_kwargs())
        fields = zelos_packet.SshCaptureStats.__dataclass_fields__
        assert [f for f in capture_mod.SSH_STATS_FIELDS if f not in fields] == []

    def test_the_demo_converts_to_a_whole_session(self, tmp_path: Path):
        pcap = Path(shutil.copy(DEMO_PCAP, tmp_path / DEMO_PCAP.name))
        result = actions.convert(str(pcap))
        assert Path(result["output_file"]) == tmp_path / "v2g-demo.trz"
        assert (result["status"], result["packets"], result["v2g_sdp_frames"]) == (
            "success",
            155,
            2,
        )
        assert result["v2g_messages"] == result["v2g_decoded"] == 68
        assert (
            result["v2g_undecoded"] == result["v2g_framing_errors"] == result["v2g_tcp_gaps"] == 0
        )

    def test_a_capture_cut_short_keeps_its_trace_and_returns_a_warning(self, tmp_path: Path):
        packed = gzip.compress(DEMO_PCAP.read_bytes())
        cut = tmp_path / "cut.pcap.gz"
        cut.write_bytes(packed[: len(packed) - 4])

        result = actions.convert(str(cut))

        assert Path(result["output_file"]) == tmp_path / "cut.trz"
        assert "cut.pcap.gz is incomplete" in result["warning"]
        assert (tmp_path / "cut.trz").exists()

    def test_convert_uses_the_saved_prefix_and_goes_on_without_a_missing_key_log(
        self, tmp_path: Path, monkeypatch
    ):
        saved = tmp_path / "config.json"
        saved.write_text(json.dumps({"advanced": {"prefix": "Charger"}}))
        monkeypatch.setenv("ZELOS_CONFIG_PATH", str(saved))
        prefixes = []
        make_decoder = converter.make_decoder
        monkeypatch.setattr(
            converter,
            "make_decoder",
            lambda name, prefix, **kw: prefixes.append(prefix) or make_decoder(name, prefix, **kw),
        )
        pcap = Path(shutil.copy(DEMO_PCAP, tmp_path / DEMO_PCAP.name))

        result = actions.convert(str(pcap), tls_keylog=str(tmp_path / "gone.log"))

        assert (result["packets"], prefixes) == (155, ["Charger"])
        assert result["warning"] == (
            f"TLS key log file not found: {tmp_path / 'gone.log'}. TLS sessions are not decrypted."
        )

    def test_can_frames_decode_with_a_database(self, tmp_path: Path, monkeypatch):
        monkeypatch.setenv("ZELOS_CONFIG_PATH", str(tmp_path / "no-config.json"))
        # Classic pcap, link type 227 (SocketCAN): three frames of id 0x100.
        frame = struct.pack(">IB3x", 0x100, 8) + struct.pack("<HhHH", 4000, -500, 622, 0)
        records = [struct.pack("<IIII", 1700000000 + i, 0, 16, 16) + frame for i in range(3)]
        pcap = tmp_path / "can.pcap"
        pcap.write_bytes(
            struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 227) + b"".join(records)
        )
        dbc = 'BO_ {id} Pack: 8 Vector__XXX\n SG_ Voltage : 0|16@1+ (0.1,0) [0|0] "V" Vector__XXX\n'
        (tmp_path / "pack.dbc").write_text(dbc.format(id=0x100))
        (tmp_path / "other.dbc").write_text(dbc.format(id=0x200))

        result = actions.convert(
            str(pcap), str(tmp_path / "pack.trz"), database_files=[str(tmp_path / "pack.dbc")]
        )
        assert (result["status"], result["packets"]) == ("success", 3)
        assert (result["can_messages_received"], result["can_messages_decoded"]) == (3, 3)
        assert "warning" not in result

        unmatched = actions.convert(
            str(pcap), str(tmp_path / "other.trz"), database_files=[str(tmp_path / "other.dbc")]
        )
        assert (unmatched["can_messages_received"], unmatched["can_unknown_messages"]) == (3, 3)
        assert unmatched["warning"] == (
            "No CAN frame matched the databases: 3 frames written raw only."
        )

    def test_a_tls_session_decodes_only_with_its_key_log(self, tmp_path: Path):
        pcap = FILES / "iso2-tls.pcap"
        opaque = actions.convert(str(pcap), str(tmp_path / "opaque.trz"))
        assert (opaque["v2g_tls_connections"], opaque["v2g_tls_no_secret"]) == (1, 1)
        assert (opaque["status"], opaque["v2g_messages"]) == ("warning", 0)
        assert "v2g_tls_no_secret=1" in opaque["warning"]
        clear = actions.convert(
            str(pcap), str(tmp_path / "clear.trz"), tls_keylog=str(FILES / "iso2-tls.keys")
        )
        assert (clear["v2g_tls_decrypted"], clear["v2g_tls_no_secret"]) == (1, 0)
        assert clear["v2g_messages"] == clear["v2g_decoded"] == 72
