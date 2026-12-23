# V2SubAuto

Lightweight Windows 11 (.NET 8 WPF) system-tray app that automates the exact [v2rayN](https://github.com/2dust/v2rayN) subscription, deduplication, Tcping, Real Delay, Mixed Speedtest, and filtering pipeline, then serves the surviving fast configs on a LAN HTTP subscription URL — plus a separate LAN-accessible **Share URL** that automatically shares and refreshes all configs from a selected v2rayN subscription group.

<img width="1046" height="713" alt="image" src="https://github.com/user-attachments/assets/367ac410-2da3-44f4-b611-576262b3e5ee" />

## Automated Pipeline (Exact v2rayN Parity)

1. **Windows 11 Auto-Start & Tray**: Registers under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (matching [AutoStartupHandler.cs](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/AutoStartupHandler.cs)), starts minimized in the system tray on login, and immediately kicks off a pipeline run.
2. **Multi-URL Subscription Fetch**: Periodically downloads and decodes Base64 or plain-text config lists (`vmess`, `vless`, `trojan`, `ss`, `hysteria2`/`hy2`, `tuic`, `socks`, `wireguard`).
3. **Remove Duplicates**: Compares the exact same protocol, endpoint, credential, transport, and TLS/Reality fields as v2rayN's [`DedupServerList` / `CompareProfileItem`](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Data/ConfigDbHandler.cs) in O(N) time, honoring `KeepOlderDedupl`.
4. **Test Tcping + Remove Invalids**: Batched parallel TCP socket connects with 4-second timeout (matching [`RunTcpingAsync` / `GetTcpingTime`](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Services/SpeedtestService.cs)), automatically bypassing UDP-only protocols (`Hysteria2`, `TUIC`, `WireGuard`) and removing all TCP configs where `Delay == -1`.
5. **Test Real Delay + Remove Invalids**: Splits configs by core (`xray.exe` vs `sing-box.exe`), generates multi-inbound batch configs with automatic bad-node ejection and batch-size halving on failure, and runs 2× HTTP GET against `RealPingTestUrl` (default `https://www.google.com/generate_204`). Optional **Allow insecure TLS & unencrypted VLESS/Trojan connections** setting routes unencrypted/insecure nodes through `sing-box` (or a local loopback relay for Xray-only transports) so they can be tested without triggering Xray-core v26+ startup errors.
6. **Test Latency & Download Speed + Filter**: Runs concurrent batched speedtests (`MixedConcurrencyCount`) across both `xray.exe` and `sing-box.exe`, reusing valid Real Delay measurements from Step 5 when enabled (or measuring Real Delay inline when Step 5 is skipped), measuring peak download speed in **MB/s** (`maxSpeed / 1_000_000`, matching [`DownloadDataAsync4Speed`](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Helper/DownloaderHelper.cs)), then dropping invalids and configs below your minimum MB/s threshold.
7. **Two Separate Subscription Share Features**:
   - **LAN URL** (`http://<LAN-IP>:18080/sub`, `/raw`, `/status`): Hosts only the configs tested and filtered by V2SubAuto's own pipeline, cached on disk for instant availability after reboot.
   - **Share URL** (`http://<LAN-IP>:18081/sub`, `/raw`, `/status`): Click **Configure...** next to **Share URL** to choose your v2rayN config folder (containing `guiNDB.db` and `guiNConfig.json`) and subscription group name. All configs in that group are shared automatically over LAN and refreshed whenever v2rayN's database or config changes.

## Building with GitHub Actions

1. Create a new GitHub repository and push the contents of this folder to `main`.
2. Open the **Actions** tab and wait for **Build Windows x64 Portable Release** to finish.
3. Download the **`V2SubAuto-win-x64.zip`** artifact — it downloads directly as a single ZIP (no double-zipping) and already includes the self-contained `V2SubAuto.exe` along with the latest official `xray.exe` and `sing-box.exe` binaries in `bin/`.
4. Extract anywhere on Windows 11 and run `V2SubAuto.exe`.

*(Tip: Pushing a version tag like `git tag v1.0.0 && git push origin v1.0.0` automatically publishes a GitHub Release with the ZIP attached.)*

## Building Locally (Windows 11)

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0):

```powershell
dotnet publish src/V2SubAuto/V2SubAuto.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=true -o publish/V2SubAuto
```

Launch `publish/V2SubAuto/V2SubAuto.exe`, open **Settings**, and click **Download / Update Latest Xray & sing-box** to install the cores automatically.

## Adding to v2rayN or LAN Devices

1. **V2SubAuto-tested configs (LAN URL)**: Copy the **LAN URL** (`http://<your-LAN-IP>:18080/sub`) from the header bar or system tray menu (or use `http://127.0.0.1:18080/sub` locally on the same PC).
2. **v2rayN subscription group auto-share (Share URL)**: Click **Configure...** next to **Share URL**, select the folder containing `guiNDB.db` and `guiNConfig.json`, pick or type the v2rayN subscription group name, and copy the **Share URL** (`http://<your-LAN-IP>:18081/sub`) to any device on your LAN (allow V2SubAuto through Windows Firewall on Private networks if prompted).
3. Click **Update subscription (without proxy)** whenever you want to pull the latest configs.
