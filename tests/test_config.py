"""Config: schema defaults, `parse_interfaces`, and the two agreeing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from zelos_sdk.extensions import load_config

from zelos_extension_v2g.capture import InterfaceConfig, parse_interfaces
from zelos_extension_v2g.cli.app import ADVANCED_DEFAULTS
from zelos_extension_v2g.decode import ConfigError, V2gConfig, parse_v2g

from .conftest import REPO_ROOT, SCHEMA_PATH


def load(tmp_path: Path, raw: dict) -> dict:
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps(raw))
    return load_config(config_path=config_file, schema_path=SCHEMA_PATH)


def device(host: str = "edge-1", *interfaces: dict) -> dict:
    return {"remote_host": host, "interfaces": list(interfaces) or [{"interface": "eth0"}]}


class TestSchema:
    def test_empty_config_gets_the_defaults_app_mode_assumes(self, tmp_path: Path):
        config = load(tmp_path, {})
        assert config["interfaces"] == config["can_databases"] == []
        assert config["advanced"] == ADVANCED_DEFAULTS
        assert ADVANCED_DEFAULTS == {
            "remote_devices": [],
            "prefix": "V2G",
            "can_prefix": "CAN",
            "promiscuous": True,
            "demo": False,
            "log_level": "INFO",
        }

    def test_shipped_config_json_validates(self, tmp_path: Path):
        shipped = json.loads((REPO_ROOT / "config.json").read_text())
        assert load(tmp_path, shipped)["advanced"] == ADVANCED_DEFAULTS

    def test_an_empty_prefix_is_refused(self, tmp_path: Path):
        with pytest.raises(Exception, match="prefix: '' should be non-empty"):
            load(tmp_path, {"advanced": {"prefix": ""}})

    def test_a_removed_setting_is_refused(self, tmp_path: Path):
        with pytest.raises(Exception, match="database_files"):
            load(tmp_path, {"database_files": ["x.dbc"]})


class TestParse:
    def test_names_default_to_the_interface_sanitized(self):
        configs = parse_interfaces(
            {"interfaces": [{"interface": "eth0"}, {"interface": "eth0.100"}]}
        )
        assert configs == [InterfaceConfig("eth0", "eth0"), InterfaceConfig("eth0.100", "eth0_100")]

    @pytest.mark.parametrize(
        ("entry", "match"),
        [
            ({}, "missing 'interface'"),
            ({"interface": "eth0", "name": "a/b"}, "not allowed"),
            ({"interface": "eth0", "name": "log"}, "reserved"),
        ],
    )
    def test_bad_entries_name_the_field(self, entry: dict, match: str):
        with pytest.raises(ConfigError, match=match):
            parse_interfaces({"interfaces": [entry]})

    def test_duplicate_names_are_a_hard_error(self):
        with pytest.raises(ConfigError, match="Duplicate interface name"):
            parse_interfaces({"interfaces": [{"interface": "eth0.1"}, {"interface": "eth0:1"}]})

    def test_remote_devices_alone_are_a_capture_named_by_the_local_rule(self):
        [remote] = parse_interfaces({"advanced": {"remote_devices": [device("10.0.0.7")]}})
        assert (remote.label, remote.name) == ("10.0.0.7:eth0", "10_0_0_7-eth0")
        assert remote.remote.capture_kwargs()["host"] == "10.0.0.7"

    def test_names_are_unique_across_local_and_every_host(self):
        local = [{"interface": "eth0"}]
        configs = parse_interfaces(
            {"interfaces": local, "advanced": {"remote_devices": [device(), device("edge-2")]}}
        )
        assert [c.name for c in configs] == ["eth0", "edge-1-eth0", "edge-2-eth0"]
        clash = device("edge-1", {"interface": "eth0", "name": "eth0"})
        with pytest.raises(ConfigError, match="Duplicate interface name 'eth0'.*'edge-1:eth0'"):
            parse_interfaces({"interfaces": local, "advanced": {"remote_devices": [clash]}})

    @pytest.mark.parametrize(
        ("entry", "match"),
        [
            ({"interfaces": [{"interface": "eth0"}]}, "missing 'remote_host'"),
            ({"remote_host": "edge-1", "interfaces": []}, "lists no interfaces"),
            (device("edge-1", {"interface": "eth0", "name": "log"}), "reserved"),
        ],
    )
    def test_a_remote_device_that_cannot_be_captured_is_refused(self, entry: dict, match: str):
        with pytest.raises(ConfigError, match=match):
            parse_interfaces({"advanced": {"remote_devices": [entry]}})

    def test_the_remote_devices_section_is_the_packages_own(self):
        from zelos_packet.remote_devices import REMOTE_DEVICES_SCHEMA

        advanced = json.loads(SCHEMA_PATH.read_text())["properties"]["advanced"]["properties"]
        assert next(iter(advanced)) == "remote_devices"
        assert advanced["remote_devices"] == REMOTE_DEVICES_SCHEMA

    def test_a_key_log_may_be_missing_only_for_live_capture(self, tmp_path: Path):
        missing = tmp_path / "keys.log"
        assert parse_v2g("", must_exist=True) == V2gConfig()
        assert parse_v2g(str(missing), must_exist=False) == V2gConfig(str(missing.resolve()))
        with pytest.raises(ConfigError, match="TLS key log file not found"):
            parse_v2g(str(missing), must_exist=True)

    def test_can_settings_are_checked_up_front(self, tmp_path: Path):
        dbc = tmp_path / "bms.dbc"
        dbc.touch()
        parsed = parse_v2g(must_exist=False, can_prefix="Bus", can_databases=["", str(dbc)])
        assert (parsed.can_prefix, parsed.can_databases) == ("Bus", (str(dbc.resolve()),))
        with pytest.raises(ConfigError, match="CAN database file not found: .*nope.dbc"):
            parse_v2g(must_exist=False, can_databases=[str(tmp_path / "nope.dbc")])
        with pytest.raises(ConfigError, match="CAN Prefix 'Bench' is also the Prefix"):
            parse_v2g(must_exist=False, prefix="Bench", can_prefix="Bench")
        with pytest.raises(ConfigError, match="CAN Prefix: it must not be empty"):
            parse_v2g(must_exist=False, can_prefix="")
