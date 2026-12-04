using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RemoteDesktop.Contracts.Devices;

/// <summary>
/// Packs, validates, and extracts integrity-verified PE overlay sections appended to a Windows
/// single-file Setup executable ({AppName}-Setup.exe).
///
/// Stacked overlay layout from EOF backwards:
///   [Base Windows PE .exe]
///   [Optional LCSET01 payload ZIP][56-byte LCSET01 footer]
///   [Optional LCINV01 overlay ZIP][56-byte LCINV01 footer]
///
/// Footer layout (56 bytes):
///   0..8   : int64  payloadLength (little-endian)
///   8..40  : byte[32] SHA-256 of payloadBytes
///   40..48 : int64  reserved (0)
///   48..56 : ASCII magic ("LCSET01\0" or "LCINV01\0")
/// </summary>
public static class HostSetupBundleCodec
{
    public const int FooterSize = 56;
    private const long MaxEmbeddedSectionBytes = 512L * 1024 * 1024; // 512 MB safety cap

    private static readonly byte[] BasePayloadMagic = Encoding.ASCII.GetBytes("LCSET01\0");
    private static readonly byte[] InvitationOverlayMagic = Encoding.ASCII.GetBytes("LCINV01\0");

    public sealed record EmbeddedSectionSpan(string Magic, long PayloadOffset, long PayloadLength, byte[] ExpectedSha256);

    public sealed record PeSecurityDirectoryInfo(
        int CheckSumFieldOffset,
        int SecurityDirectoryEntryOffset,
        uint CertificateTableOffset,
        uint CertificateTableSize)
    {
        public bool HasCertificateTable => CertificateTableOffset > 0 && CertificateTableSize >= 8;
    }

    public sealed record BundleInspectionResult(
        bool IsValidPeHeader,
        long CleanBaseExeLength,
        EmbeddedSectionSpan? BasePayloadSection,
        EmbeddedSectionSpan? InvitationOverlaySection,
        string? Error,
        bool HasAuthenticodeTable = false,
        long AuthenticodeTableOffset = 0,
        long AuthenticodeTableSize = 0);

    public static bool HasValidMzHeader(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return false;
        using var fs = File.OpenRead(filePath);
        if (fs.Length < 2)
            return false;
        return fs.ReadByte() == (byte)'M' && fs.ReadByte() == (byte)'Z';
    }

    public static bool HasAuthenticodeSignatureTable(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return false;
        using var fs = File.OpenRead(filePath);
        return TryReadPeSecurityDirectory(fs, out var sec) && sec!.HasCertificateTable;
    }

    /// <summary>
    /// Reads Windows PE32 / PE32+ Optional Header IMAGE_DIRECTORY_ENTRY_SECURITY (DataDirectory[4]).
    /// Returns true if the stream is a valid Windows PE header (whether signed or unsigned).
    /// </summary>
    public static bool TryReadPeSecurityDirectory(Stream stream, out PeSecurityDirectoryInfo? info)
    {
        info = null;
        if (!stream.CanSeek || !stream.CanRead || stream.Length < 0x40)
            return false;

        stream.Position = 0;
        var dosHeader = new byte[0x40];
        if (stream.Read(dosHeader, 0, dosHeader.Length) < dosHeader.Length)
            return false;
        if (dosHeader[0] != (byte)'M' || dosHeader[1] != (byte)'Z')
            return false;

        var peOffset = BinaryPrimitives.ReadUInt32LittleEndian(dosHeader.AsSpan(0x3C, 4));
        if (peOffset < 0x40 || peOffset > stream.Length - 26)
            return false;

        stream.Position = peOffset;
        var peSigAndCoff = new byte[24];
        if (stream.Read(peSigAndCoff, 0, peSigAndCoff.Length) < peSigAndCoff.Length)
            return false;
        if (peSigAndCoff[0] != (byte)'P' || peSigAndCoff[1] != (byte)'E' || peSigAndCoff[2] != 0 || peSigAndCoff[3] != 0)
            return false;

        var optionalHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(peSigAndCoff.AsSpan(20, 2));
        var optStart = (long)peOffset + 24;
        if (optionalHeaderSize < 120 || optStart + optionalHeaderSize > stream.Length)
            return false;

        stream.Position = optStart;
        var magicBuf = new byte[2];
        if (stream.Read(magicBuf, 0, 2) < 2)
            return false;
        var optMagic = BinaryPrimitives.ReadUInt16LittleEndian(magicBuf);

        int numRvaOffset;
        int dataDirOffset;
        if (optMagic == 0x010B) // PE32
        {
            numRvaOffset = (int)(optStart + 92);
            dataDirOffset = (int)(optStart + 96);
        }
        else if (optMagic == 0x020B) // PE32+ (x64)
        {
            numRvaOffset = (int)(optStart + 108);
            dataDirOffset = (int)(optStart + 112);
        }
        else
        {
            return false;
        }

        var secDirEntryOffset = dataDirOffset + (4 * 8); // DataDirectory[4] = IMAGE_DIRECTORY_ENTRY_SECURITY
        if (secDirEntryOffset + 8 > optStart + optionalHeaderSize || secDirEntryOffset + 8 > stream.Length)
            return false;

        var checkSumOffset = (int)(optStart + 64);

        stream.Position = numRvaOffset;
        var countBuf = new byte[4];
        stream.ReadExactly(countBuf);
        var numRvaAndSizes = BinaryPrimitives.ReadUInt32LittleEndian(countBuf);
        if (numRvaAndSizes <= 4)
        {
            info = new PeSecurityDirectoryInfo(checkSumOffset, secDirEntryOffset, 0, 0);
            return true;
        }

        stream.Position = secDirEntryOffset;
        var secBuf = new byte[8];
        stream.ReadExactly(secBuf);
        var certOffset = BinaryPrimitives.ReadUInt32LittleEndian(secBuf.AsSpan(0, 4));
        var certSize = BinaryPrimitives.ReadUInt32LittleEndian(secBuf.AsSpan(4, 4));

        if (certOffset > 0 && certSize >= 8 && (long)certOffset + certSize <= stream.Length)
        {
            info = new PeSecurityDirectoryInfo(checkSumOffset, secDirEntryOffset, certOffset, certSize);
        }
        else
        {
            info = new PeSecurityDirectoryInfo(checkSumOffset, secDirEntryOffset, 0, 0);
        }

        return true;
    }

    public static BundleInspectionResult InspectFile(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return new BundleInspectionResult(false, 0, null, null, "Installer executable does not exist.");

        using var fs = File.OpenRead(exePath);
        return InspectStream(fs);
    }

    public static BundleInspectionResult InspectStream(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanSeek || !stream.CanRead)
            return new BundleInspectionResult(false, 0, null, null, "Stream must be readable and seekable.");

        if (stream.Length < 2)
            return new BundleInspectionResult(false, stream.Length, null, null, "File is too small to be a Windows executable.");

        stream.Position = 0;
        var mz0 = stream.ReadByte();
        var mz1 = stream.ReadByte();
        var isMz = mz0 == (byte)'M' && mz1 == (byte)'Z';

        var hasAuthTable = false;
        long authOffset = 0;
        long authSize = 0;
        var cursorEnd = stream.Length;

        // If the outer PE is Authenticode-signed, WIN_CERTIFICATE sits at EOF (after 0..7 zero alignment bytes).
        if (isMz && TryReadPeSecurityDirectory(stream, out var peSec) && peSec is { HasCertificateTable: true })
        {
            var certEnd = (long)peSec.CertificateTableOffset + peSec.CertificateTableSize;
            if (certEnd >= stream.Length - 8 && certEnd <= stream.Length)
            {
                hasAuthTable = true;
                authOffset = peSec.CertificateTableOffset;
                authSize = peSec.CertificateTableSize;
                cursorEnd = peSec.CertificateTableOffset;
            }
        }

        EmbeddedSectionSpan? inviteSection = null;
        EmbeddedSectionSpan? baseSection = null;

        // Check for optional trailing LCINV01 invitation overlay first (tolerating 0..7 zero Authenticode alignment bytes).
        if (TryReadTrailingFooterWithOptionalPadding(stream, cursorEnd, hasAuthTable ? 7 : 0, InvitationOverlayMagic, out var invSpan, out var invErr))
        {
            if (invErr is not null)
                return new BundleInspectionResult(isMz, cursorEnd, null, null, invErr, hasAuthTable, authOffset, authSize);
            inviteSection = invSpan;
            cursorEnd = invSpan!.PayloadOffset;
        }

        // Check for LCSET01 base setup payload immediately before invitation overlay (or before WIN_CERTIFICATE / EOF).
        var allowBasePad = hasAuthTable && inviteSection is null ? 7 : 0;
        if (TryReadTrailingFooterWithOptionalPadding(stream, cursorEnd, allowBasePad, BasePayloadMagic, out var baseSpan, out var baseErr))
        {
            if (baseErr is not null)
                return new BundleInspectionResult(isMz, cursorEnd, null, inviteSection, baseErr, hasAuthTable, authOffset, authSize);
            baseSection = baseSpan;
            cursorEnd = baseSpan!.PayloadOffset;
        }

        return new BundleInspectionResult(isMz, cursorEnd, baseSection, inviteSection, null, hasAuthTable, authOffset, authSize);
    }

    public static bool HasEmbeddedSetupPayload(string exePath)
    {
        var info = InspectFile(exePath);
        return info.Error is null && (info.BasePayloadSection is not null || info.InvitationOverlaySection is not null);
    }

    /// <summary>
    /// Creates a single self-extracting Windows Setup executable ({AppName}-Setup.exe) by combining
    /// the compiled single-file Host Installer executable with the compressed staged payload directory.
    /// </summary>
    public static void CreateSelfExtractingSetupExe(
        string baseInstallerExePath,
        string stageDirectory,
        string outputSetupExePath,
        string? excludeRootFileName = null)
    {
        if (!File.Exists(baseInstallerExePath))
            throw new FileNotFoundException("Base Host Installer executable was not found.", baseInstallerExePath);
        if (!Directory.Exists(stageDirectory))
            throw new DirectoryNotFoundException($"Stage directory '{stageDirectory}' was not found.");

        var parentDir = Path.GetDirectoryName(outputSetupExePath);
        if (!string.IsNullOrEmpty(parentDir))
            Directory.CreateDirectory(parentDir);

        var tempPayloadZip = Path.Combine(Path.GetTempPath(), $"lc-setup-payload-{Guid.NewGuid():N}.zip");
        var tempOutExe = outputSetupExePath + $".{Guid.NewGuid():N}.tmp";

        try
        {
            var baseInspect = InspectFile(baseInstallerExePath);
            var cleanBaseLen = baseInspect.CleanBaseExeLength > 0
                ? baseInspect.CleanBaseExeLength
                : new FileInfo(baseInstallerExePath).Length;

            // If baseInstallerExePath is already Authenticode-signed, include its signed copy inside LCSET01
            // so host-package-manifest.json SHA-256 + inner Authenticode verification pass byte-for-byte after
            // the outer Setup.exe itself is Authenticode-signed.
            var excludeBaseDuplicate = !baseInspect.HasAuthenticodeTable;
            var excludedName = string.IsNullOrWhiteSpace(excludeRootFileName)
                ? Path.GetFileName(baseInstallerExePath)
                : excludeRootFileName;
            var outLeaf = Path.GetFileName(outputSetupExePath);

            using (var zip = ZipFile.Open(tempPayloadZip, ZipArchiveMode.Create))
            {
                foreach (var file in Directory.EnumerateFiles(stageDirectory, "*", SearchOption.AllDirectories)
                             .OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
                {
                    var rel = Path.GetRelativePath(stageDirectory, file).Replace('\\', '/');
                    // Skip the setup output file itself (and duplicate unsigned root copy of the base exe).
                    if (rel.Equals(outLeaf, StringComparison.OrdinalIgnoreCase)
                        || (excludeBaseDuplicate && rel.Equals(excludedName, StringComparison.OrdinalIgnoreCase))
                        || rel.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    zip.CreateEntryFromFile(file, rel, CompressionLevel.Optimal);
                }
            }

            using (var outStream = new FileStream(tempOutExe, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                using (var baseStream = File.OpenRead(baseInstallerExePath))
                {
                    CopyExactBytes(baseStream, outStream, cleanBaseLen);
                }

                // Clear any stale outer PE Certificate Table / CheckSum before appending LCSET01 so
                // signtool.exe / Azure Trusted Signing can cleanly Authenticode-sign the resulting Setup.exe.
                if (baseInspect.HasAuthenticodeTable)
                {
                    ZeroOutPeSecurityDirectoryAndCheckSum(outStream);
                }

                outStream.Position = outStream.Length;
                WriteEmbeddedSectionFromFile(outStream, tempPayloadZip, BasePayloadMagic);
            }

            File.Move(tempOutExe, outputSetupExePath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tempPayloadZip)) File.Delete(tempPayloadZip); } catch { }
            try { if (File.Exists(tempOutExe)) File.Delete(tempOutExe); } catch { }
        }
    }

    /// <summary>
    /// Fast, platform-independent (Windows + Linux) per-invitation stamping:
    /// appends a small SHA-256-verified LCINV01 overlay containing host-invitation.rdinvite,
    /// frozen host-branding.json, and host-icon.ico onto a pre-built Setup.exe in milliseconds.
    /// </summary>
    public static byte[] AppendInvitationOverlay(
        string baseSetupExePath,
        IReadOnlyDictionary<string, byte[]> overlayEntries)
    {
        if (!File.Exists(baseSetupExePath))
            throw new FileNotFoundException("Base Setup executable was not found.", baseSetupExePath);
        ArgumentNullException.ThrowIfNull(overlayEntries);

        byte[] overlayZipBytes;
        using (var zipMs = new MemoryStream())
        {
            using (var zip = new ZipArchive(zipMs, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (relPath, data) in overlayEntries.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
                {
                    var normalized = NormalizeSafeRelativePath(relPath);
                    var entry = zip.CreateEntry(normalized, CompressionLevel.Optimal);
                    using var es = entry.Open();
                    es.Write(data, 0, data.Length);
                }
            }
            overlayZipBytes = zipMs.ToArray();
        }

        using var baseStream = File.OpenRead(baseSetupExePath);
        var inspection = InspectStream(baseStream);
        // Preserve base PE + LCSET01 payload (strip any prior LCINV01 overlay and any outer WIN_CERTIFICATE
        // so the resulting PE never has a broken Authenticode directory and can be cleanly re-signed).
        long keepLength;
        if (inspection.InvitationOverlaySection is not null)
        {
            keepLength = inspection.InvitationOverlaySection.PayloadOffset;
        }
        else if (inspection.BasePayloadSection is not null)
        {
            keepLength = inspection.BasePayloadSection.PayloadOffset
                + inspection.BasePayloadSection.PayloadLength
                + FooterSize;
        }
        else if (inspection.HasAuthenticodeTable && inspection.AuthenticodeTableOffset > 0)
        {
            keepLength = inspection.AuthenticodeTableOffset;
        }
        else
        {
            keepLength = baseStream.Length;
        }

        using var outMs = new MemoryStream((int)Math.Min(int.MaxValue, keepLength + overlayZipBytes.Length + FooterSize));
        baseStream.Position = 0;
        CopyExactBytes(baseStream, outMs, keepLength);
        if (inspection.HasAuthenticodeTable)
        {
            ZeroOutPeSecurityDirectoryAndCheckSum(outMs);
        }
        outMs.Position = outMs.Length;
        WriteEmbeddedSectionFromBytes(outMs, overlayZipBytes, InvitationOverlayMagic);
        return outMs.ToArray();
    }

    /// <summary>
    /// Extracts embedded LCSET01 base payload and/or LCINV01 invitation overlay from a running Setup.exe
    /// into targetDirectory after verifying SHA-256 digests and checking every ZIP entry path for containment.
    /// </summary>
    public static bool TryExtractEmbeddedSections(
        string runningExePath,
        string targetDirectory,
        out bool extractedBasePayload,
        out bool extractedInvitationOverlay,
        out string? error)
    {
        extractedBasePayload = false;
        extractedInvitationOverlay = false;
        error = null;

        if (string.IsNullOrWhiteSpace(runningExePath) || !File.Exists(runningExePath))
        {
            error = "Running installer executable path could not be resolved.";
            return false;
        }

        using var fs = File.OpenRead(runningExePath);
        var info = InspectStream(fs);
        if (info.Error is not null)
        {
            error = info.Error;
            return false;
        }

        if (info.BasePayloadSection is null && info.InvitationOverlaySection is null)
            return false;

        Directory.CreateDirectory(targetDirectory);
        var fullTargetRoot = Path.GetFullPath(targetDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (info.BasePayloadSection is not null)
        {
            if (!VerifyAndExtractSection(fs, info.BasePayloadSection, fullTargetRoot, out error))
                return false;
            extractedBasePayload = true;
        }

        if (info.InvitationOverlaySection is not null)
        {
            if (!VerifyAndExtractSection(fs, info.InvitationOverlaySection, fullTargetRoot, out error))
                return false;
            extractedInvitationOverlay = true;
        }

        // Reconstruct the clean base installer executable in targetDirectory if referenced by
        // host-package-manifest.json and omitted from LCSET01 to avoid duplicating the binary.
        if (extractedBasePayload && info.CleanBaseExeLength > 0)
        {
            TryMaterializeManifestBaseExecutable(fs, info.CleanBaseExeLength, info.HasAuthenticodeTable, fullTargetRoot);
        }

        return true;
    }

    private static void TryMaterializeManifestBaseExecutable(Stream exeStream, long cleanBaseLen, bool stripOuterCertHeader, string fullTargetRoot)
    {
        var manifestPath = Path.Combine(fullTargetRoot, "host-package-manifest.json");
        if (!File.Exists(manifestPath))
            return;

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(manifestPath));
            if (!doc.RootElement.TryGetProperty("files", out var filesEl) || filesEl.ValueKind != JsonValueKind.Array)
                return;

            var rootPrefix = fullTargetRoot + Path.DirectorySeparatorChar;
            foreach (var item in filesEl.EnumerateArray())
            {
                if (!item.TryGetProperty("relativePath", out var relEl) || relEl.ValueKind != JsonValueKind.String)
                    continue;
                var rel = relEl.GetString();
                if (string.IsNullOrWhiteSpace(rel)
                    || rel.Contains('/')
                    || rel.Contains('\\')
                    || !rel.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (item.TryGetProperty("sizeBytes", out var sizeEl)
                    && sizeEl.TryGetInt64(out var expectedSize)
                    && expectedSize != cleanBaseLen)
                {
                    continue;
                }

                var destPath = Path.GetFullPath(Path.Combine(fullTargetRoot, rel));
                if (!destPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase) || File.Exists(destPath))
                    continue;

                exeStream.Position = 0;
                using var dst = new FileStream(destPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
                CopyExactBytes(exeStream, dst, cleanBaseLen);
                if (stripOuterCertHeader)
                {
                    ZeroOutPeSecurityDirectoryAndCheckSum(dst);
                }
            }
        }
        catch
        {
            // Non-fatal: manifest verifier will perform full validation immediately after.
        }
    }

    /// <summary>
    /// Copies the clean base PE executable (without LCSET01/LCINV01 overlays) so the installed
    /// uninstaller stored in Program Files stays compact and clean.
    /// </summary>
    public static void CopyCleanBaseExecutable(string sourceExePath, string destinationExePath)
    {
        using var src = File.OpenRead(sourceExePath);
        var info = InspectStream(src);
        var len = info.CleanBaseExeLength > 0 ? info.CleanBaseExeLength : src.Length;
        src.Position = 0;

        var parent = Path.GetDirectoryName(destinationExePath);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);

        using var dst = new FileStream(destinationExePath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        CopyExactBytes(src, dst, len);
        if (info.HasAuthenticodeTable)
        {
            ZeroOutPeSecurityDirectoryAndCheckSum(dst);
        }
    }

    private static void ZeroOutPeSecurityDirectoryAndCheckSum(Stream readWriteStream)
    {
        if (!TryReadPeSecurityDirectory(readWriteStream, out var peSec) || peSec is null)
            return;

        var zero4 = new byte[4];
        readWriteStream.Position = peSec.CheckSumFieldOffset;
        readWriteStream.Write(zero4, 0, zero4.Length);

        var zero8 = new byte[8];
        readWriteStream.Position = peSec.SecurityDirectoryEntryOffset;
        readWriteStream.Write(zero8, 0, zero8.Length);
    }

    private static bool TryReadTrailingFooterWithOptionalPadding(
        Stream stream,
        long sectionEndOffset,
        int maxZeroPadBytes,
        byte[] expectedMagic,
        out EmbeddedSectionSpan? span,
        out string? error)
    {
        span = null;
        error = null;

        for (var pad = 0; pad <= maxZeroPadBytes; pad++)
        {
            var candidateEnd = sectionEndOffset - pad;
            if (candidateEnd < FooterSize + 2)
                return false;

            if (pad > 0)
            {
                stream.Position = candidateEnd;
                if (stream.ReadByte() != 0)
                    return false; // Non-zero byte encountered before magic: not Authenticode alignment padding.
            }

            if (TryReadTrailingFooter(stream, candidateEnd, expectedMagic, out span, out error))
                return true;
        }

        return false;
    }

    private static bool TryReadTrailingFooter(
        Stream stream,
        long sectionEndOffset,
        byte[] expectedMagic,
        out EmbeddedSectionSpan? span,
        out string? error)
    {
        span = null;
        error = null;

        if (sectionEndOffset < FooterSize + 2)
            return false;

        var footerOffset = sectionEndOffset - FooterSize;
        var footer = new byte[FooterSize];
        stream.Position = footerOffset;
        stream.ReadExactly(footer);

        if (!footer.AsSpan(48, 8).SequenceEqual(expectedMagic))
            return false;

        var payloadLen = BinaryPrimitives.ReadInt64LittleEndian(footer.AsSpan(0, 8));
        if (payloadLen <= 0 || payloadLen > MaxEmbeddedSectionBytes || payloadLen > footerOffset - 2)
        {
            error = "Embedded setup section has an invalid or corrupted payload length.";
            return true;
        }

        var expectedSha = footer.AsSpan(8, 32).ToArray();
        var payloadOffset = footerOffset - payloadLen;
        span = new EmbeddedSectionSpan(Encoding.ASCII.GetString(expectedMagic).TrimEnd('\0'), payloadOffset, payloadLen, expectedSha);
        return true;
    }

    private static bool VerifyAndExtractSection(
        Stream exeStream,
        EmbeddedSectionSpan span,
        string fullTargetRoot,
        out string? error)
    {
        error = null;
        var tempZip = Path.Combine(Path.GetTempPath(), $"lc-extract-{Guid.NewGuid():N}.zip");
        try
        {
            exeStream.Position = span.PayloadOffset;
            using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            using (var tmpFs = new FileStream(tempZip, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var buffer = new byte[81920];
                var remaining = span.PayloadLength;
                while (remaining > 0)
                {
                    var toRead = (int)Math.Min(buffer.Length, remaining);
                    var read = exeStream.Read(buffer, 0, toRead);
                    if (read <= 0)
                    {
                        error = "Unexpected end of installer file while reading embedded payload.";
                        return false;
                    }
                    hasher.AppendData(buffer, 0, read);
                    tmpFs.Write(buffer, 0, read);
                    remaining -= read;
                }

                var actualSha = hasher.GetHashAndReset();
                if (!CryptographicOperations.FixedTimeEquals(actualSha, span.ExpectedSha256))
                {
                    error = $"Embedded installer payload ({span.Magic}) failed SHA-256 integrity verification. Re-download the installer from your invitation link.";
                    return false;
                }
            }

            var rootPrefix = fullTargetRoot + Path.DirectorySeparatorChar;
            using var archive = ZipFile.OpenRead(tempZip);
            foreach (var entry in archive.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name))
                    continue; // Directory entry

                var safeRel = NormalizeSafeRelativePath(entry.FullName);
                var destPath = Path.GetFullPath(Path.Combine(fullTargetRoot, safeRel.Replace('/', Path.DirectorySeparatorChar)));
                if (!destPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    error = $"Embedded installer payload contains an unsafe path '{entry.FullName}'.";
                    return false;
                }

                var destParent = Path.GetDirectoryName(destPath);
                if (!string.IsNullOrEmpty(destParent))
                    Directory.CreateDirectory(destParent);

                entry.ExtractToFile(destPath, overwrite: true);
            }

            return true;
        }
        catch (Exception ex)
        {
            error = $"Could not extract embedded installer payload ({span.Magic}): {ex.Message}";
            return false;
        }
        finally
        {
            try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
        }
    }

    private static void WriteEmbeddedSectionFromFile(Stream outStream, string zipFilePath, byte[] magic)
    {
        var fi = new FileInfo(zipFilePath);
        byte[] sha;
        using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        using (var zfs = File.OpenRead(zipFilePath))
        {
            var buf = new byte[81920];
            int read;
            while ((read = zfs.Read(buf, 0, buf.Length)) > 0)
            {
                hasher.AppendData(buf, 0, read);
                outStream.Write(buf, 0, read);
            }
            sha = hasher.GetHashAndReset();
        }

        WriteFooter(outStream, fi.Length, sha, magic);
    }

    private static void WriteEmbeddedSectionFromBytes(Stream outStream, byte[] payloadBytes, byte[] magic)
    {
        var sha = SHA256.HashData(payloadBytes);
        outStream.Write(payloadBytes, 0, payloadBytes.Length);
        WriteFooter(outStream, payloadBytes.Length, sha, magic);
    }

    private static void WriteFooter(Stream outStream, long payloadLength, byte[] sha256, byte[] magic)
    {
        var footer = new byte[FooterSize];
        BinaryPrimitives.WriteInt64LittleEndian(footer.AsSpan(0, 8), payloadLength);
        sha256.CopyTo(footer.AsSpan(8, 32));
        BinaryPrimitives.WriteInt64LittleEndian(footer.AsSpan(40, 8), 0L);
        magic.CopyTo(footer.AsSpan(48, 8));
        outStream.Write(footer, 0, footer.Length);
    }

    private static void CopyExactBytes(Stream source, Stream destination, long length)
    {
        var buf = new byte[81920];
        var remaining = length;
        while (remaining > 0)
        {
            var toRead = (int)Math.Min(buf.Length, remaining);
            var read = source.Read(buf, 0, toRead);
            if (read <= 0)
                throw new EndOfStreamException("Unexpected end of stream while copying installer base binary.");
            destination.Write(buf, 0, read);
            remaining -= read;
        }
    }

    private static string NormalizeSafeRelativePath(string rawPath)
    {
        var clean = (rawPath ?? string.Empty).Replace('\\', '/').TrimStart('/');
        var parts = clean.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts.Any(p => p is "." or ".." || p.Contains(':')))
            throw new InvalidOperationException($"Unsafe embedded archive entry path: '{rawPath}'.");
        return string.Join('/', parts);
    }
}
