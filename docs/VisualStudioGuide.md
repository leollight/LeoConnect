# Visual Studio Build, Test & Debug Guide (`1.0.0-stage2f`)

## Prerequisites
- **Visual Studio 2022 (17.13+) or Visual Studio 2026** with **.NET desktop development** and **ASP.NET and web development** workloads, plus **.NET 10 SDK (`10.0.x`)**.
- Optional for local DB tests: **PostgreSQL 16 or 17+**.
- Optional for WebDashboard edits: **Node.js 20+**.

## 1. Open Solution & Restore
1. Launch Visual Studio and choose **File -> Open -> Project/Solution...**, then select `RemoteDesktop.sln`.
2. Right-click **Solution 'RemoteDesktop'** in Solution Explorer -> **Restore NuGet Packages** (or let automatic restore finish in the **Output -> Package Manager** window).

## 2. Build Debug and Release Configurations
1. On the main toolbar configuration dropdown, select **Debug** (`Any CPU`), then press **`Ctrl+Shift+B`** (**Build -> Build Solution**).
   - Inspect **Output -> Build** (and **Error List**) and confirm `0` warnings and `0` errors (`<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` is enabled).
2. Switch configuration to **Release** and press **`Ctrl+Shift+B`** again to confirm Release parity.

## 3. Run Automated Tests via Test Explorer
1. Open **Test -> Test Explorer** (`Ctrl+E, T`).
2. Click **Run All Tests In View** (`Ctrl+R, V`).
   - Expect `172` passed and `4` skipped in the standard environment (`RealPostgres_...`, `HostServiceLifecycle_...`, `ScreenCapture_LiveDesktopCapture_...`, `LiveExternalCoturn_...`).
3. To include the real PostgreSQL integration test: set `REMOTEDESKTOP_TEST_PG` via **Tools -> Options** or launch Visual Studio from a terminal where `$env:REMOTEDESKTOP_TEST_PG` points to your disposable test PostgreSQL server, then re-run `PostgresPersistenceTests`.

## 4. Launch & Debug the Controller or Backend
- **Run WPF Controller:** Right-click `src\RemoteDesktop.Controller` -> **Set as Startup Project** -> press **`F5`** (with debugging) or **`Ctrl+F5`** (without debugging).
- **Multi-Project Local Debug (`Backend` + `Controller`):** Right-click Solution -> **Configure Startup Projects...** -> **Multiple startup projects** -> set `RemoteDesktop.Backend` and `RemoteDesktop.Controller` to **Start** (ensure local PostgreSQL is running and `ConnectionStrings:DefaultConnection` or `REMOTEDESKTOP_DB` is set in `appsettings.Development.json` — never commit secrets).

## 5. Inspect Output & Debug Failures
- **Output Window (`View -> Output`):** Switch **Show output from** between `Build`, `Tests`, and `Debug` to inspect ASP.NET Core / SignalR / ICE diagnostic messages.
- **Breakpoints & Exceptions:** Open **Debug -> Windows -> Exception Settings** (`Ctrl+Alt+E`) and check **Common Language Runtime Exceptions** only while isolating a crash. Check the **Call Stack** and **Locals** panes without logging sensitive bearer tokens or passwords.
