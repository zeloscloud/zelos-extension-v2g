# V2G

See what an electric vehicle and a charger say to each other, as signals in your Zelos workspace.

- **Every message, by name**: `CurrentDemandReq`, `DC_ChargeLoopRes`, `ChargeParameterDiscoveryRes`, ... each an event with its fields under their standard names, units and value tables
- **The whole link**: SLAC pairing, SDP discovery and the V2GTP message timeline, in order, one row per frame
- **DIN 70121, ISO 15118-2, ISO 15118-20**: DC and AC, the protocol picked per session from its handshake
- **TLS sessions**: decoded like cleartext ones when the charger or vehicle under test discloses its session secrets
- **Live or from a file**: capture on a network interface, or open a `.pcap`/`.pcapng`, plain or gzip/zstd compressed
- **CAN in the same capture**: the CAN frames of a capture decode with your DBC or ARXML, beside the charging session
- **One timeline**: charging messages line up with your CAN, power and sensor data
- **Demo**: a bundled DC charging session, for trying it without a charging link

Listen-only: the extension never sends on the link.

## Quick start

In the app:

1. **Install** V2G from the Extensions view
2. **Configure**: add an interface and pick the NIC that sees the charging link (a tap, a bridge, or the powerline modem's Ethernet side)
3. **Save & Start**
4. **Plot**: messages appear under **V2G → your interface**; drag `CurrentDemandRes → EVSEPresentVoltage` into the workspace

Live capture needs a one-time grant on the machine running the agent ([below](#granting-capture-rights)). Decoding a file needs nothing.

From the CLI, on the agent that can see the link:

```bash
zelos extensions install zeloscloud/zelos-extension-v2g
zelos extensions start zeloscloud.zelos-extension-v2g --config '{"interfaces": [{"interface": "eth0"}]}'
```

Decoding a file instead plays it once at the capture's pace, then the extension exits:

```bash
zelos extensions start zeloscloud.zelos-extension-v2g --config '{"advanced": {"replay_pcap": "session.pcapng"}}'
```

To turn a file into a `.trz` with the capture's own timestamps, run the **Convert** action or `uv run zelos-extension-v2g convert session.pcapng`. The Convert form opens with your saved CAN databases, ARXML cluster and TLS key log. The action writes the trace under your saved **Prefix** and **CAN Prefix**, as live data lands, and when its key log file is not there it still converts and returns a warning. The command takes `--prefix`, `--can-prefix` and `--tls-keylog` as given.

## Try it without hardware

One ISO 15118-2 DC session ships with the extension, SDP to SessionStop, recorded between a software-in-the-loop charger and vehicle.

In the app, turn on **Advanced → Demo** in the configuration, then **Save & Start**. The session plays on a loop under **V2G → v2g-demo** until the extension is stopped. From the CLI:

```bash
zelos extensions start zeloscloud.zelos-extension-v2g --config '{"advanced": {"demo": true}}'
uv run zelos-extension-v2g --demo        # from a checkout
```

## What you get

The charging link lands under the **Prefix** source (default `V2G`), one branch per interface or file. CAN frames have [their own source](#can-frames).

| Event | One row per | Fields |
| --- | --- | --- |
| `<name>/<Message>` | decoded message of that type | `session_id`, `protocol`, the header's fault and signature fields, then the message's fields under their schema names (`EVSEPresentVoltage`, `EVTargetCurrent`, `EVRESSSOC`, `ResponseCode`, ...) |
| `<name>/v2gtp` | V2GTP message | `direction`, `protocol`, `message`, `session_id`, `payload_type`, `length`, the EXI payload, `decode_error` |
| `<name>/sdp` | SDP request or response | `kind`, `secc_ip`, `secc_port`, `security`, `transport` |
| `<name>/slac` | HomePlug AV management frame | `name` (`CM_SLAC_PARM.REQ`, ...), `run_id`, sounds and attenuation, the matched EV and EVSE MAC addresses |
| `<name>/packets`, `<name>/stats` | captured frame, capture tick | addresses, ports, protocol, length, the first bytes of the frame; capture counters |

- the event time is the capture time of the frame that completed the message
- a message several protocols share (`SessionSetupReq`, `PowerDeliveryReq`, ...) is one event; `protocol` says which sent the row
- physical values are scaled floats with their unit; enumerations are codes with value tables
- certificates, private keys and the SLAC network key are never recorded; `*_len` and `num_*` fields give their sizes and counts

## CAN frames

The CAN frames of a capture land under the **CAN Prefix** source (default `CAN`), one branch per CAN interface in the capture, named after the interface. A capture of every interface (`tcpdump -i any`) names them by number (`if4`), and a pcap, which names no interface, takes the file's name (`drive.pcap` gives `drive`). The tree is the one the CAN extension writes:

| Event | One row per | Fields |
| --- | --- | --- |
| `CAN/<interface>/Frame` | CAN frame | `arbitration_id`, `dlc`, `data`, flags |
| `CAN/<interface>/<Message>` | frame a database defines | the message's signals, scaled, with units and value tables |

- set **CAN Databases** to your `.dbc` and `.arxml` files to get the `<Message>` events; a later file wins a message an earlier one defines differently
- with no database, frames are written raw
- the databases, **ARXML CAN Cluster** and **CAN Prefix** apply to live capture, replay and conversion
- CAN frames moved here from `V2G/<name>/can/<iface>`

## TLS sessions

A charger or vehicle under test can disclose its TLS session secrets, as test systems do. With them a TLS 1.2 or TLS 1.3 session decodes to the same rows as a cleartext one.

- **On the link**: an endpoint that sends its key log lines as UDP datagrams needs no configuration
- **From a file**: set **TLS Key Log File** to the key log file (NSS key log format) the endpoint writes. A live capture follows the file as it grows; a replay reads it once. The **Convert** action and the `convert` command take the file as their own argument

Secrets are used in memory to derive keys and never appear in a decoded row, counter or log line. The raw `packets` rows are the capture as captured: when an endpoint discloses secrets on the link, those datagrams are in `packets` like any other frame. Treat a trace of such a link as you would the key log itself.

## Remote devices

To capture on a Linux host over SSH, add it under **Advanced → Remote Devices**, alone or beside local interfaces:

```bash
zelos extensions start zeloscloud.zelos-extension-v2g --config '{"advanced": {"remote_devices": [{"remote_host": "edge-1", "sudo": true, "interfaces": [{"interface": "eth0"}]}]}}'
```

- the host captures with its own standard capture tool, and the machine running the agent needs an SSH client
- authentication is by key or SSH agent
- the SSH user must be able to capture: either directly, or with **Use sudo** and passwordless sudo
- each interface is a branch under **V2G**, named `<host>-<interface>` unless you name it
- rows carry the remote kernel's timestamps; a lost link reconnects on its own and the capture resumes from there; `get_status` warns while it is down
- **TLS Key Log File** is a file on the machine running the agent, followed as it grows, as for a local interface
- a host's CAN frames land under the **CAN Prefix** source, in a branch named as its **V2G** branch (`<host>-<interface>` unless you name it), so `can0` on two hosts is two branches; **CAN Databases** are files on the machine running the agent

## Granting capture rights

Capturing on this machine's interfaces reads raw frames, which needs one grant per machine. Decoding a file does not.

```bash
uv run zelos-extension-v2g check        # when denied, prints the exact command for this machine
sudo /path/to/python -m zelos_packet install-helper
```

- **Linux** installs a small capture helper holding `cap_net_raw` only, and a `zelos-packet` group; **macOS** puts `/dev/bpf*` in the `access_bpf` group
- log out and back in, then restart the agent: a session's groups are fixed at login
- `python -m zelos_packet status` says whether capture would work right now
- **Windows**: `check` names the capture driver to install

A failed start says the same in the extension log. `V2G/check_permissions` reports it too, without the extension started.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `interfaces[].interface` | | NIC that sees the charging link, on the machine running the agent |
| `interfaces[].name` | interface name | Names this interface's branch in the tree |
| `advanced.remote_devices[].remote_host` | | Linux host to capture on: hostname, IPv4 address or `~/.ssh/config` alias |
| `advanced.remote_devices[].interfaces[].interface` | | NIC on that host that sees the charging link |
| `advanced.remote_devices[].interfaces[].name` | `<host>-<interface>` | Names this interface's branch in the tree |
| `advanced.remote_devices[].interfaces[].filter` | | pcap filter applied on the host; leave empty to decode everything on the link |
| `advanced.remote_devices[].sudo` | `false` | Run the host's captures under sudo (passwordless) |
| `advanced.remote_devices[].ssh_user`, `ssh_port`, `ssh_key_path` | SSH's own; `22` | How to log in |
| `advanced.remote_devices[].ssh_host_key_policy` | `auto` | `auto` accepts the host's key and records nothing; `strict` uses `~/.ssh/known_hosts` |
| `advanced.remote_devices[].ssh_extra_opts` | | Extra SSH options, e.g. `-J bastion` |
| `tls_keylog` | | Key log file with the TLS session secrets, for live capture and replay |
| `can_databases` | | `.dbc` and `.arxml` files for the capture's CAN frames, in precedence order |
| `advanced.prefix` | `V2G` | Trace source the rows land under |
| `advanced.can_prefix` | `CAN` | Trace source the CAN frames and decoded CAN messages land under |
| `advanced.can_cluster` | | CAN cluster of the `.arxml` files, when they describe several |
| `advanced.promiscuous` | `true` | Receive frames addressed to other stations, as a tap or bridge needs. This machine's interfaces only |
| `advanced.replay_pcap` | | Decode this `.pcap`/`.pcapng` (plain or `.gz`/`.zst`) instead of capturing; plays once, then exits. `interfaces` and `advanced.remote_devices` are ignored |
| `advanced.demo` | `false` | Play the bundled session on a loop until stopped. `interfaces`, `advanced.remote_devices`, `tls_keylog`, `can_databases` and `advanced.replay_pcap` are ignored |
| `advanced.log_level` | `INFO` | |

If any configured interface, local or remote, cannot be opened, the start fails with the reason in the log.

## Actions

| Action | |
| --- | --- |
| `V2G/convert` | Convert a capture to `.trz`, optionally with a TLS key log and CAN databases. With no database given, uses the saved **CAN Databases**. Runs without the extension started |

From the CLI and Zelos AI, `V2G/list_interfaces`, `V2G/check_permissions`, `V2G/get_status` (per-interface capture and decoder counters) and `V2G/demo_capture_path` are also available. A capture that ends while running is logged and reported by `get_status`; when the last one ends, the extension logs the reason and exits with an error. Restart it to capture again.

## CLI

```bash
uv run zelos-extension-v2g interfaces                             # list NICs
uv run zelos-extension-v2g check                                  # probe permissions
uv run zelos-extension-v2g capture eth0 --tls-keylog keys.log     # capture, no app config
uv run zelos-extension-v2g replay session.pcapng                  # stream a file to the agent once, paced
uv run zelos-extension-v2g convert session.pcapng.gz              # write session.trz, no agent needed
uv run zelos-extension-v2g convert session.pcapng --can-database bms.dbc   # decode its CAN frames too
uv run zelos-extension-v2g --demo                                 # the bundled capture, on a loop until stopped
```

`capture`, `replay` and `convert` take `--tls-keylog`, `--prefix`, `--can-database` (repeatable), `--can-cluster` and `--can-prefix`.

## Links

- [Documentation](https://docs.zeloscloud.io)
- [Issues](https://github.com/zeloscloud/zelos-extension-v2g/issues)

MIT. See [LICENSE](LICENSE).
