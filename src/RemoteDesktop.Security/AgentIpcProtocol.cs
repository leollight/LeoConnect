using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteDesktop.Contracts.Ipc;

namespace RemoteDesktop.Security;

public static class AgentIpcProtocol
{
    public const int CurrentProtocolVersion = 1;
    public const int MaxFrameBytes = 262_144;
    public const int MaxPayloadJsonBytes = 229_376;
    public static readonly TimeSpan MaxClockSkew = TimeSpan.FromSeconds(60);

    public static AgentIpcEnvelope CreateSignedEnvelope<T>(
        AgentIpcMessageType messageType,
        T payload,
        string ipcSecret,
        long sequenceNumber,
        string? correlationId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ipcSecret);
        if (sequenceNumber < 1)
            throw new ArgumentOutOfRangeException(nameof(sequenceNumber), "Sequence number must be >= 1.");

        var payloadJson = JsonSerializer.Serialize(payload);
        if (Encoding.UTF8.GetByteCount(payloadJson) > MaxPayloadJsonBytes)
            throw new InvalidDataException($"IPC payload exceeds maximum size of {MaxPayloadJsonBytes} bytes.");

        var corr = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId.Trim();
        var timestamp = DateTimeOffset.UtcNow;
        var nonceBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var hmac = ComputeEnvelopeHmac(ipcSecret, CurrentProtocolVersion, messageType, corr, timestamp, sequenceNumber, nonceBase64, payloadJson);

        return new AgentIpcEnvelope(
            ProtocolVersion: CurrentProtocolVersion,
            MessageType: messageType,
            CorrelationId: corr,
            TimestampUtc: timestamp,
            PayloadJson: payloadJson,
            SequenceNumber: sequenceNumber,
            NonceBase64: nonceBase64,
            HmacBase64: hmac);
    }

    public static bool ValidateSignedEnvelope(
        AgentIpcEnvelope? envelope,
        string ipcSecret,
        long expectedMinSequence,
        out string failureReason,
        DateTimeOffset? nowOverride = null)
    {
        if (envelope is null)
        {
            failureReason = "IPC envelope is null.";
            return false;
        }

        if (envelope.ProtocolVersion != CurrentProtocolVersion)
        {
            failureReason = $"Unsupported IPC protocol version {envelope.ProtocolVersion}.";
            return false;
        }

        if (!Enum.IsDefined(envelope.MessageType))
        {
            failureReason = "Unknown IPC message type.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(envelope.CorrelationId) || envelope.CorrelationId.Length > 64)
        {
            failureReason = "Invalid IPC correlation identifier.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(envelope.PayloadJson) || Encoding.UTF8.GetByteCount(envelope.PayloadJson) > MaxPayloadJsonBytes)
        {
            failureReason = "IPC payload JSON is missing or exceeds size limit.";
            return false;
        }

        if (envelope.SequenceNumber < expectedMinSequence)
        {
            failureReason = $"IPC replay or out-of-order sequence detected (got {envelope.SequenceNumber}, expected >= {expectedMinSequence}).";
            return false;
        }

        var now = nowOverride ?? DateTimeOffset.UtcNow;
        var skew = (now - envelope.TimestampUtc).Duration();
        if (skew > MaxClockSkew)
        {
            failureReason = $"IPC message timestamp outside permitted window ({skew.TotalSeconds:F0}s).";
            return false;
        }

        if (string.IsNullOrWhiteSpace(envelope.NonceBase64) || string.IsNullOrWhiteSpace(envelope.HmacBase64))
        {
            failureReason = "IPC message authentication fields are missing.";
            return false;
        }

        try
        {
            var expectedHmac = ComputeEnvelopeHmac(
                ipcSecret,
                envelope.ProtocolVersion,
                envelope.MessageType,
                envelope.CorrelationId,
                envelope.TimestampUtc,
                envelope.SequenceNumber,
                envelope.NonceBase64,
                envelope.PayloadJson);

            var expectedBytes = Convert.FromBase64String(expectedHmac);
            var actualBytes = Convert.FromBase64String(envelope.HmacBase64);
            if (!CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
            {
                failureReason = "IPC message HMAC verification failed.";
                return false;
            }
        }
        catch
        {
            failureReason = "IPC message HMAC could not be decoded.";
            return false;
        }

        failureReason = string.Empty;
        return true;
    }

    public static string ComputeHelloProof(
        string ipcSecret,
        string challengeNonceBase64,
        int processId,
        int windowsSessionId,
        string interactiveUsername)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ipcSecret);
        ArgumentException.ThrowIfNullOrWhiteSpace(challengeNonceBase64);
        var data = Encoding.UTF8.GetBytes($"{challengeNonceBase64}:{processId}:{windowsSessionId}:{interactiveUsername}");
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(ipcSecret));
        return Convert.ToBase64String(hmac.ComputeHash(data));
    }

    public static bool VerifyHelloProof(
        string ipcSecret,
        string expectedChallengeNonceBase64,
        AgentHelloPayload? hello)
    {
        if (hello is null || string.IsNullOrWhiteSpace(expectedChallengeNonceBase64))
            return false;

        if (!string.Equals(hello.ChallengeNonceBase64, expectedChallengeNonceBase64, StringComparison.Ordinal))
            return false;

        try
        {
            var expected = Convert.FromBase64String(ComputeHelloProof(
                ipcSecret,
                expectedChallengeNonceBase64,
                hello.ProcessId,
                hello.WindowsSessionId,
                hello.InteractiveUsername));
            var actual = Convert.FromBase64String(hello.NonceProofHmac);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch
        {
            return false;
        }
    }

    public static async Task WriteEnvelopeAsync<T>(
        Stream stream,
        AgentIpcMessageType messageType,
        T payload,
        string ipcSecret,
        long sequenceNumber,
        CancellationToken cancellationToken)
    {
        var envelope = CreateSignedEnvelope(messageType, payload, ipcSecret, sequenceNumber);
        var bodyBytes = JsonSerializer.SerializeToUtf8Bytes(envelope);
        if (bodyBytes.Length is <= 0 or > MaxFrameBytes)
            throw new InvalidDataException($"Serialized IPC frame exceeds limit ({bodyBytes.Length} > {MaxFrameBytes}).");

        var lengthPrefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lengthPrefix, bodyBytes.Length);
        await stream.WriteAsync(lengthPrefix, cancellationToken);
        await stream.WriteAsync(bodyBytes, cancellationToken);
        await stream.FlushAsync(cancellationToken);
    }

    public static async Task<AgentIpcEnvelope?> ReadEnvelopeAsync(Stream stream, CancellationToken cancellationToken)
    {
        var lengthBuf = new byte[4];
        var read = await ReadExactAsync(stream, lengthBuf, cancellationToken);
        if (read == 0)
            return null;

        var length = BinaryPrimitives.ReadInt32LittleEndian(lengthBuf);
        if (length is <= 0 or > MaxFrameBytes)
            throw new InvalidDataException($"Invalid IPC frame length {length} (max {MaxFrameBytes}).");

        var payloadBuf = new byte[length];
        if (await ReadExactAsync(stream, payloadBuf, cancellationToken) != length)
            return null;

        return JsonSerializer.Deserialize<AgentIpcEnvelope>(payloadBuf);
    }

    private static string ComputeEnvelopeHmac(
        string secret,
        int protocolVersion,
        AgentIpcMessageType messageType,
        string correlationId,
        DateTimeOffset timestampUtc,
        long sequenceNumber,
        string nonceBase64,
        string payloadJson)
    {
        var payloadHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payloadJson))).ToLowerInvariant();
        var canonical = $"{protocolVersion}|{(int)messageType}|{correlationId}|{timestampUtc.ToUnixTimeMilliseconds()}|{sequenceNumber}|{nonceBase64}|{payloadHash}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical)));
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var bytesRead = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cancellationToken);
            if (bytesRead == 0)
                return offset == 0 ? 0 : throw new EndOfStreamException("Unexpected end of IPC stream.");

            offset += bytesRead;
        }
        return offset;
    }
}
