using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteDesktop.Contracts.Devices;
using RemoteDesktop.Contracts.Ipc;
using RemoteDesktop.Contracts.Permissions;
using RemoteDesktop.Contracts.Sessions;
using RemoteDesktop.Contracts.Signalling;
using Xunit;

namespace RemoteDesktop.Contracts.Tests;

public sealed class ContractTests
{
    [Fact]
    public void SessionStateTransitions_EnforceLifecycle()
    {
        Assert.False(SessionStateTransitions.CanTransition(SessionState.Created, SessionState.Connected));
        Assert.True(SessionStateTransitions.CanTransition(SessionState.Authorised, SessionState.RelayConnecting));
        Assert.True(SessionStateTransitions.CanTransition(SessionState.RelayConnecting, SessionState.Connected));
        Assert.True(SessionStateTransitions.IsTerminal(SessionState.Revoked));
        Assert.False(SessionStateTransitions.CanTransition(SessionState.Revoked, SessionState.Connected));
    }

    [Fact]
    public void AgentIpcEnvelope_RoundTripsWithJsonSerialization()
    {
        var grant = new SessionGrantPayload(Guid.NewGuid(), Guid.NewGuid(), DevicePermission.ViewScreen | DevicePermission.ControlMouse, RelayOnlyEnforced: true);
        var envelope = new AgentIpcEnvelope(
            ProtocolVersion: 1,
            MessageType: AgentIpcMessageType.SessionAuthorisationGrant,
            CorrelationId: "corr-1",
            TimestampUtc: DateTimeOffset.UtcNow,
            PayloadJson: JsonSerializer.Serialize(grant));

        var raw = JsonSerializer.Serialize(envelope);
        var decoded = JsonSerializer.Deserialize<AgentIpcEnvelope>(raw);

        Assert.NotNull(decoded);
        Assert.Equal(AgentIpcMessageType.SessionAuthorisationGrant, decoded!.MessageType);
        var decodedGrant = JsonSerializer.Deserialize<SessionGrantPayload>(decoded.PayloadJson);
        Assert.Equal(grant.SessionId, decodedGrant!.SessionId);
        Assert.True(decodedGrant.GrantedPermissions.HasFlag(DevicePermission.ControlMouse));
    }

    [Fact]
    public void SelectedCandidatePairDto_SerializesLocalAndRemoteTypes()
    {
        var pair = new SelectedCandidatePairDto(
            Guid.NewGuid(),
            "relay",
            "relay",
            "udp",
            "198.51.100.2:49152",
            "succeeded");

        var json = JsonSerializer.Serialize(pair);
        var restored = JsonSerializer.Deserialize<SelectedCandidatePairDto>(json);
        Assert.Equal("relay", restored!.LocalCandidateType);
        Assert.Equal("relay", restored.RemoteCandidateType);
    }

    [Fact]
    public void HostSetupBundleCodec_PacksStampsExtractsDetectsTampering_AndStripsUninstallerBase()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"lc-bundle-test-{Guid.NewGuid():N}");
        var stageDir = Path.Combine(tempRoot, "stage");
        var payloadDir = Path.Combine(stageDir, "Payload");
        Directory.CreateDirectory(payloadDir);

        try
        {
            var baseExeBytes = Encoding.ASCII.GetBytes("MZ\x90\x00FAKE-SINGLE-FILE-PE-HEADER-BYTES-1234567890");
            var baseExePath = Path.Combine(stageDir, "LeoConnect.Host.Installer.exe");
            File.WriteAllBytes(baseExePath, baseExeBytes);
            File.WriteAllBytes(Path.Combine(payloadDir, "LeoConnect.Host.Service.exe"), Encoding.ASCII.GetBytes("MZ-SVC"));
            File.WriteAllBytes(Path.Combine(payloadDir, "LeoConnect.Host.Agent.exe"), Encoding.ASCII.GetBytes("MZ-AGENT"));

            var baseSha = Convert.ToHexString(SHA256.HashData(baseExeBytes)).ToLowerInvariant();
            var manifest = new HostPackageManifestDto(
                Product: "Leo Connect Host",
                Version: "1.0.0-test",
                Runtime: "win-x64",
                RequireAuthenticodeSignature: false,
                GeneratedAtUtc: DateTimeOffset.UtcNow,
                Files:
                [
                    new HostPackageManifestEntryDto("LeoConnect.Host.Installer.exe", baseSha, baseExeBytes.Length)
                ]);
            File.WriteAllText(Path.Combine(stageDir, "host-package-manifest.json"), JsonSerializer.Serialize(manifest, new JsonSerializerOptions(JsonSerializerDefaults.Web)));

            // 1. Pack base Setup.exe (LCSET01)
            var setupExePath = Path.Combine(tempRoot, "LeoConnectHost-Setup.exe");
            HostSetupBundleCodec.CreateSelfExtractingSetupExe(baseExePath, stageDir, setupExePath, excludeRootFileName: "LeoConnect.Host.Installer.exe");
            Assert.True(HostSetupBundleCodec.HasValidMzHeader(setupExePath));
            Assert.True(HostSetupBundleCodec.HasEmbeddedSetupPayload(setupExePath));

            // 2. Append per-invitation overlay (LCINV01)
            var stampedBytes = HostSetupBundleCodec.AppendInvitationOverlay(
                setupExePath,
                new Dictionary<string, byte[]>
                {
                    ["host-invitation.rdinvite"] = Encoding.UTF8.GetBytes("{\"enrolmentToken\":\"INV_TEST_12345678\"}"),
                    ["host-branding.json"] = Encoding.UTF8.GetBytes("{\"appDisplayName\":\"Boyaas\"}")
                });
            var stampedPath = Path.Combine(tempRoot, "Boyaas-Setup.exe");
            File.WriteAllBytes(stampedPath, stampedBytes);

            var inspected = HostSetupBundleCodec.InspectFile(stampedPath);
            Assert.True(inspected.IsValidPeHeader);
            Assert.Null(inspected.Error);
            Assert.NotNull(inspected.BasePayloadSection);
            Assert.NotNull(inspected.InvitationOverlaySection);
            Assert.Equal(baseExeBytes.Length, inspected.CleanBaseExeLength);

            // 3. Extract both sections & verify clean base exe reconstruction matches SHA-256 byte-for-byte
            var extractDir = Path.Combine(tempRoot, "extracted");
            Assert.True(
                HostSetupBundleCodec.TryExtractEmbeddedSections(stampedPath, extractDir, out var hasBase, out var hasInv, out var err),
                err);
            Assert.True(hasBase);
            Assert.True(hasInv);
            Assert.True(File.Exists(Path.Combine(extractDir, "Payload", "LeoConnect.Host.Service.exe")));
            Assert.True(File.Exists(Path.Combine(extractDir, "host-invitation.rdinvite")));
            Assert.Contains("Boyaas", File.ReadAllText(Path.Combine(extractDir, "host-branding.json")));

            var materializedExe = Path.Combine(extractDir, "LeoConnect.Host.Installer.exe");
            Assert.True(File.Exists(materializedExe));
            Assert.Equal(baseExeBytes, File.ReadAllBytes(materializedExe));

            // 4. CopyCleanBaseExecutable strips embedded payloads cleanly for Program Files uninstaller
            var cleanUninstaller = Path.Combine(tempRoot, "uninstaller.exe");
            HostSetupBundleCodec.CopyCleanBaseExecutable(stampedPath, cleanUninstaller);
            Assert.Equal(baseExeBytes, File.ReadAllBytes(cleanUninstaller));
            Assert.False(HostSetupBundleCodec.HasEmbeddedSetupPayload(cleanUninstaller));

            // 5. Tampering with a single byte inside LCINV01 fails SHA-256 integrity verification closed
            var tamperedBytes = (byte[])stampedBytes.Clone();
            tamperedBytes[inspected.InvitationOverlaySection!.PayloadOffset + 4] ^= 0xFF;
            var tamperedPath = Path.Combine(tempRoot, "tampered-Setup.exe");
            File.WriteAllBytes(tamperedPath, tamperedBytes);
            Assert.False(HostSetupBundleCodec.TryExtractEmbeddedSections(tamperedPath, Path.Combine(tempRoot, "tampered-out"), out _, out _, out var tamperErr));
            Assert.Contains("SHA-256", tamperErr ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void HostSetupBundleCodec_SupportsAuthenticodePeCertificateTable_WithAlignmentPadding_AndStripsOnRestamp()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"lc-signed-pe-test-{Guid.NewGuid():N}");
        var stageDir = Path.Combine(tempRoot, "stage");
        var payloadDir = Path.Combine(stageDir, "Payload");
        Directory.CreateDirectory(payloadDir);

        try
        {
            // Build a valid minimal PE32+ (x64) binary header (CheckSum=0, DataDirectory[4]=(0,0)).
            var cleanPeBytes = BuildMinimalPe32PlusBytes(512);
            var baseExePath = Path.Combine(stageDir, "LeoConnect.Host.Installer.exe");
            File.WriteAllBytes(baseExePath, cleanPeBytes);
            File.WriteAllBytes(Path.Combine(payloadDir, "LeoConnect.Host.Service.exe"), Encoding.ASCII.GetBytes("MZ-SVC"));

            var cleanBaseSha = Convert.ToHexString(SHA256.HashData(cleanPeBytes)).ToLowerInvariant();
            var manifest = new HostPackageManifestDto(
                Product: "Leo Connect Host",
                Version: "1.0.0-signed-test",
                Runtime: "win-x64",
                RequireAuthenticodeSignature: false,
                GeneratedAtUtc: DateTimeOffset.UtcNow,
                Files: [new HostPackageManifestEntryDto("LeoConnect.Host.Installer.exe", cleanBaseSha, cleanPeBytes.Length)]);
            File.WriteAllText(
                Path.Combine(stageDir, "host-package-manifest.json"),
                JsonSerializer.Serialize(manifest, new JsonSerializerOptions(JsonSerializerDefaults.Web)));

            // 1. Pack Setup.exe + stamp LCINV01 overlay
            var setupExePath = Path.Combine(tempRoot, "LeoConnectHost-Setup.exe");
            HostSetupBundleCodec.CreateSelfExtractingSetupExe(baseExePath, stageDir, setupExePath, excludeRootFileName: "LeoConnect.Host.Installer.exe");
            var stampedBytes = HostSetupBundleCodec.AppendInvitationOverlay(
                setupExePath,
                new Dictionary<string, byte[]>
                {
                    ["host-invitation.rdinvite"] = Encoding.UTF8.GetBytes("{\"enrolmentToken\":\"INV_SIGNED_111111\"}")
                });

            // 2. Simulate signtool.exe / Azure Trusted Signing appending 8-byte alignment padding + WIN_CERTIFICATE at EOF
            var signedBytes = AppendSimulatedAuthenticodeTable(stampedBytes);
            var signedPath = Path.Combine(tempRoot, "LeoConnectHost-Signed-Setup.exe");
            File.WriteAllBytes(signedPath, signedBytes);

            Assert.True(HostSetupBundleCodec.HasAuthenticodeSignatureTable(signedPath));

            var inspected = HostSetupBundleCodec.InspectFile(signedPath);
            Assert.True(inspected.IsValidPeHeader);
            Assert.True(inspected.HasAuthenticodeTable);
            Assert.Null(inspected.Error);
            Assert.NotNull(inspected.BasePayloadSection);
            Assert.NotNull(inspected.InvitationOverlaySection);
            Assert.Equal(cleanPeBytes.Length, inspected.CleanBaseExeLength);

            // 3. Self-extraction works seamlessly on the Authenticode-signed PE and reconstructs clean base PE byte-for-byte!
            var extractDir = Path.Combine(tempRoot, "extracted");
            Assert.True(
                HostSetupBundleCodec.TryExtractEmbeddedSections(signedPath, extractDir, out var hasBase, out var hasInv, out var exErr),
                exErr);
            Assert.True(hasBase);
            Assert.True(hasInv);
            Assert.Contains("INV_SIGNED_111111", File.ReadAllText(Path.Combine(extractDir, "host-invitation.rdinvite")));
            Assert.Equal(cleanPeBytes, File.ReadAllBytes(Path.Combine(extractDir, "LeoConnect.Host.Installer.exe")));

            // 4. Re-stamping a new invitation onto the signed Setup.exe cleanly strips the stale WIN_CERTIFICATE table
            var restampedBytes = HostSetupBundleCodec.AppendInvitationOverlay(
                signedPath,
                new Dictionary<string, byte[]>
                {
                    ["host-invitation.rdinvite"] = Encoding.UTF8.GetBytes("{\"enrolmentToken\":\"INV_FRESH_222222\"}")
                });
            var restampedPath = Path.Combine(tempRoot, "LeoConnectHost-Restamped-Setup.exe");
            File.WriteAllBytes(restampedPath, restampedBytes);

            Assert.False(HostSetupBundleCodec.HasAuthenticodeSignatureTable(restampedPath));
            var restampExtract = Path.Combine(tempRoot, "restamped-extracted");
            Assert.True(
                HostSetupBundleCodec.TryExtractEmbeddedSections(restampedPath, restampExtract, out var rb, out var ri, out var rErr),
                rErr);
            Assert.True(rb);
            Assert.True(ri);
            Assert.Contains("INV_FRESH_222222", File.ReadAllText(Path.Combine(restampExtract, "host-invitation.rdinvite")));

            // 5. CopyCleanBaseExecutable strips outer WIN_CERTIFICATE and restores clean base PE byte-for-byte
            var cleanOut = Path.Combine(tempRoot, "clean-uninstaller.exe");
            HostSetupBundleCodec.CopyCleanBaseExecutable(signedPath, cleanOut);
            Assert.Equal(cleanPeBytes, File.ReadAllBytes(cleanOut));
            Assert.False(HostSetupBundleCodec.HasAuthenticodeSignatureTable(cleanOut));
        }
        finally
        {
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    private static byte[] BuildMinimalPe32PlusBytes(int totalSize)
    {
        var buf = new byte[Math.Max(totalSize, 512)];
        buf[0] = (byte)'M';
        buf[1] = (byte)'Z';
        const int peOffset = 0x80;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x3C, 4), peOffset);
        buf[peOffset] = (byte)'P';
        buf[peOffset + 1] = (byte)'E';
        buf[peOffset + 2] = 0;
        buf[peOffset + 3] = 0;
        // COFF SizeOfOptionalHeader = 240 (0xF0)
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(peOffset + 20, 2), 240);
        var optStart = peOffset + 24;
        // PE32+ Magic = 0x020B
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(optStart, 2), 0x020B);
        // NumberOfRvaAndSizes = 16
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(optStart + 108, 4), 16);
        return buf;
    }

    private static byte[] AppendSimulatedAuthenticodeTable(byte[] unsignedPe)
    {
        // Pad to 8-byte boundary (matching signtool.exe / Azure Trusted Signing behavior)
        var alignedOffset = ((unsignedPe.Length + 7) / 8) * 8;
        var certSize = 256;
        var result = new byte[alignedOffset + certSize];
        Buffer.BlockCopy(unsignedPe, 0, result, 0, unsignedPe.Length);

        // Write simulated WIN_CERTIFICATE header (dwLength=256, wRevision=0x0200, wCertificateType=0x0002 PKCS_SIGNED_DATA)
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(alignedOffset, 4), (uint)certSize);
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(alignedOffset + 4, 2), 0x0200);
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(alignedOffset + 6, 2), 0x0002);
        for (var i = 8; i < certSize; i++)
            result[alignedOffset + i] = (byte)(i & 0xFF);

        // Update CheckSum and DataDirectory[4] (Security Directory) in PE32+ Optional Header
        var peOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(result.AsSpan(0x3C, 4));
        var optStart = peOffset + 24;
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(optStart + 64, 4), 0x1234ABCDu);
        var secDirOffset = optStart + 112 + (4 * 8);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(secDirOffset, 4), (uint)alignedOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(secDirOffset + 4, 4), (uint)certSize);
        return result;
    }
}
