"""CLI and app-mode wiring: replay, the start policy, and the entry module."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner
from zelos_sdk.extensions import load_config

from zelos_extension_v2g.cli import app
from zelos_extension_v2g.converter import resolve_output
from zelos_extension_v2g.demo import DEMO_PCAP

from .conftest import (
    FAKE_REMEDIATION,
    FILES,
    SCHEMA_PATH,
    FakeCapture,
    FakeDecoder,
    FakeSshCapture,
)


@pytest.fixture
def app_config(fake_packet, monkeypatch) -> dict:
    """`run_app_mode` reads this dict as its config; no agent, no signal handlers."""
    config: dict = {}
    monkeypatch.setattr(app, "load_config", lambda: config)
    monkeypatch.setattr(app, "init_sdk", lambda _prefix: None)
    monkeypatch.setattr(app, "_install_replay_shutdown", lambda: None)
    monkeypatch.setattr(app, "_install_shutdown", lambda stop: stop.set())
    return config


class TestAppMode:
    @pytest.mark.parametrize("by", ["flag", "config"])
    def test_demo_replays_the_bundled_capture_until_stopped(self, app_config, monkeypatch, by):
        import main

        # Set, and ignored: a key log that does not exist fails any other replay.
        app_config.update(interfaces=[{"interface": "en0"}], tls_keylog="/nonexistent.keys")
        app_config["advanced"] = {"demo": by == "config"}
        passes: list[str] = []

        def convert_file(_self, path: str, *, realtime: bool = False) -> int:
            if len(passes) == 2:
                raise KeyboardInterrupt  # the stop
            passes.append(path)
            return 155

        monkeypatch.setattr(FakeDecoder, "convert_file", convert_file)
        result = CliRunner().invoke(main.cli, ["--demo"] if by == "flag" else [])
        assert result.exit_code == 0, result.output
        assert passes == [str(DEMO_PCAP)] * 2
        assert FakeCapture.instances == []
        [decoder] = FakeDecoder.instances
        assert (decoder.kwargs["name"], decoder.kwargs["source"].name) == ("v2g-demo", "V2G")
        assert decoder.kwargs["can_source"].name == "CAN"
        assert decoder.kwargs["tls_keylog"] is None

    def test_replay_ignores_interfaces_and_takes_the_key_log(self, app_config):
        keys = FILES / "iso2-tls.keys"
        app_config.update(
            interfaces=[{"interface": "en0"}],
            tls_keylog=str(keys),
            advanced={"replay_pcap": str(FILES / "iso2-tls.pcap")},
        )
        app.run_app_mode(False, None)
        assert FakeCapture.instances == []
        [decoder] = FakeDecoder.instances
        assert decoder.realtime is True and decoder.flushed
        assert decoder.kwargs["tls_keylog"] == str(keys.resolve())

    def test_live_settings_reach_every_capture(self, app_config, tmp_path: Path):
        keys = tmp_path / "not-written-yet.log"
        dbc = tmp_path / "bms.dbc"
        dbc.touch()
        app_config.update(
            interfaces=[{"interface": "en0"}, {"interface": "en1", "name": "charger"}],
            tls_keylog=str(keys),
            can_databases=[str(dbc)],
            advanced={"prefix": "Bench", "can_prefix": "Bus", "promiscuous": False},
        )
        app.run_app_mode(False, None)
        assert [(c.kwargs["source_name"], c.kwargs["name"]) for c in FakeCapture.instances] == [
            ("Bench", "en0"),
            ("Bench", "charger"),
        ]
        for capture in FakeCapture.instances:
            assert capture.kwargs["v2g"] is True
            assert capture.kwargs["tls_keylog"] == str(keys.resolve())
            assert capture.kwargs["can_source_name"] == "Bus"
            assert capture.kwargs["can_databases"] == [str(dbc.resolve())]
            assert capture.kwargs["promiscuous"] is False
            assert capture.kwargs["snaplen"] == 0
            # No filter, and the package's own agent exclusion.
            assert capture.kwargs["filter"] is None
            assert capture.kwargs["exclude_agent_addrs"] is None
            assert capture.started and capture.stopped

    def test_a_remote_device_captures_beside_a_local_interface(self, app_config, tmp_path: Path):
        keys = tmp_path / "keys.log"
        dbc = tmp_path / "bms.dbc"
        dbc.touch()
        host = {"remote_host": "edge-1", "sudo": True, "interfaces": [{"interface": "eth0"}]}
        app_config.update(
            interfaces=[{"interface": "en0"}],
            tls_keylog=str(keys),
            can_databases=[str(dbc)],
            advanced={"prefix": "Bench", "can_prefix": "Bus", "remote_devices": [host]},
        )
        app.run_app_mode(False, None)
        [local], [remote] = FakeCapture.instances, FakeSshCapture.instances
        assert local.started and local.stopped and remote.started and remote.stopped
        kwargs = remote.kwargs
        assert (kwargs["host"], kwargs["interface"], kwargs["sudo"]) == ("edge-1", "eth0", True)
        # Decoded in this process, into the prefix source, with the local capture's V2G settings.
        assert (kwargs["source"].name, kwargs["name"]) == ("Bench", "edge-1-eth0")
        assert (kwargs["v2g"], kwargs["tls_keylog"]) == (True, str(keys.resolve()))
        # CAN frames onto the CAN prefix source, as the local capture's by name.
        assert kwargs["can_source"].name == local.kwargs["can_source_name"] == "Bus"
        assert kwargs["can_databases"] == local.kwargs["can_databases"] == [str(dbc.resolve())]

    @pytest.mark.parametrize(
        ("host", "interface", "reason"),
        [
            ("refused", "eth0", "sudo was refused"),
            ("edge-1", "nope0", "edge-1 has no interface nope0; it has: eth0, lo"),
        ],
    )
    def test_a_remote_start_failure_is_the_librarys_own_text(
        self, app_config, caplog, host, interface, reason
    ):
        device = {"remote_host": host, "interfaces": [{"interface": interface}]}
        app_config.update(interfaces=[{"interface": "en0"}], advanced={"remote_devices": [device]})
        with pytest.raises(SystemExit, match="1"):
            app.run_app_mode(False, None)
        assert reason in caplog.text
        # The local grant and the local interface list do not apply.
        assert FAKE_REMEDIATION not in caplog.text and "on this machine" not in caplog.text
        assert FakeCapture.instances[0].stopped

    def test_one_interface_failing_fails_the_whole_start(self, app_config, caplog):
        app_config["interfaces"] = [{"interface": "en0"}, {"interface": "nope0"}]
        with pytest.raises(SystemExit, match="1"):
            app.run_app_mode(False, None)
        assert "Interface 'nope0' was not found on this machine" in caplog.text
        good, bad = FakeCapture.instances
        assert good.stopped and not bad.started

    def test_the_last_capture_ending_stops_the_rest_and_exits_non_zero(
        self, app_config, monkeypatch, caplog
    ):
        app_config["interfaces"] = [{"interface": "en0"}, {"interface": "en1"}]
        monkeypatch.setattr(app, "_install_shutdown", lambda _stop: None)
        monkeypatch.setattr(FakeCapture, "is_active", False)
        monkeypatch.setattr(FakeCapture, "error", "helper killed")
        with pytest.raises(SystemExit, match="1"):
            app.run_app_mode(False, None)
        assert [r.getMessage() for r in caplog.records if r.levelname == "ERROR"] == [
            "Capture on en0 ended: helper killed",
            "Capture on en1 ended: helper killed. Capture has stopped on all interfaces.",
        ]
        assert all(c.stopped for c in FakeCapture.instances)

    def test_nothing_configured_fails_with_one_line(self, app_config, caplog):
        with pytest.raises(SystemExit, match="1"):
            app.run_app_mode(False, None)
        assert "Nothing to do" in caplog.text
        assert FakeDecoder.instances == []

    def test_settings_that_fail_the_check_fail_with_one_line(
        self, app_config, monkeypatch, caplog, tmp_path: Path
    ):
        saved = tmp_path / "config.json"
        saved.write_text('{"advanced": {"log_level": "LOUD"}}')
        monkeypatch.setattr(
            app, "load_config", lambda: load_config(config_path=saved, schema_path=SCHEMA_PATH)
        )
        with pytest.raises(SystemExit, match="1"):
            app.run_app_mode(False, None)
        assert "Invalid configuration: advanced.log_level: 'LOUD'" in caplog.text


class TestEntry:
    def test_group_lists_every_subcommand(self):
        import main

        result = CliRunner().invoke(main.cli, ["--help"])
        assert result.exit_code == 0
        for cmd in ("interfaces", "check", "capture", "replay", "convert"):
            assert cmd in result.output

    def test_an_empty_prefix_is_refused_before_capture(self, fake_packet):
        import main

        result = CliRunner().invoke(main.cli, ["capture", "en0", "--prefix", ""])
        assert result.exit_code != 0
        assert "must not be empty" in result.output
        assert FakeCapture.instances == []

    def test_output_defaults_and_overwrite(self, tmp_path: Path):
        assert resolve_output(Path("/c/run1.pcapng.gz")) == Path("/c/run1.trz")
        existing = tmp_path / "run1.trz"
        existing.touch()
        with pytest.raises(FileExistsError):
            resolve_output(tmp_path / "run1.pcap")
        assert resolve_output(tmp_path / "run1.pcap", overwrite=True) == existing
