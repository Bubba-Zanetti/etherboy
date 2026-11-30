# EtherBoy for Windows

An independent Windows x64 rebuild of the EtherBoy network monitor. It shows a live network map, adapter statistics, protocol breakdowns, and top hosts and links.

## Run

Download the Windows x64 ZIP from GitHub Releases, extract it, and launch `EtherBoy.exe`. Use **File → Choose Adapter** to select the interface to monitor.

Windows supplies the overall adapter counters. The host map, rankings, and live peer watches use [Npcap](https://npcap.com/#download), installed separately. EtherBoy monitors traffic visible to the selected interface.

- **Hosts → Host List** shows discovered devices. Select one and choose **Watch Host**. Follow another connection with **Watch Peer** or by double-clicking a peer. Use **Activity Report** for a snapshot.
- **Hosts → Name Table Editor** saves friendly names for the current Windows account. **Hosts → Map Labels** switches between those names, IP addresses, DNS names, and MAC addresses.
- **Traffic** switches between Dynamic and Cumulative views, opens rankings, and sets adapter traffic thresholds.
- **Reports** opens host, statistics, and alarm reports with text, HTML, and rich-text export options.

**Show Manufacturer** uses an optional `manf` file beside the executable. Each line contains a MAC prefix written as six colon-separated octets, with the last three set to zero, followed by a tab and the vendor name. The release ZIP excludes the original NDG vendor database.

## Build

Use Visual Studio Build Tools with the Desktop development with C++ workload and a Windows SDK. Run from Command Prompt:

```bat
build-windows.cmd
```

The build writes `build\EtherBoy.exe` and statically links the Microsoft C++ runtime. The original software and Npcap are unnecessary for compilation.

The `--self-test` mode checks the UI and traffic accounting on a machine with an active adapter. The `--live-test` mode needs Npcap and visible traffic on the default Ethernet-compatible adapter.

This preview covers the live monitor, host watches, summaries, and adapter alarms. Legacy custom protocol definitions, per-host alarms, and full original feature parity remain open.
