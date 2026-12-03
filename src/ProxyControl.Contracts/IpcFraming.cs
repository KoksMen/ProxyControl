using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyControl.Contracts;

public sealed class IpcFrameException : Exception
{
    public IpcErrorCode ErrorCode { get; }

    public IpcFrameException(IpcErrorCode errorCode, string message) : base(message)
    {
        ErrorCode = errorCode;
    }
}

public static class IpcFraming
{
    public static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() }
    };

    public static bool IsMajorVersionCompatible(string? version)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            return false;
        }

        string[] parts = version!.Split('.');
        if (parts.Length == 0 || !int.TryParse(parts[0], out int major))
        {
            return false;
        }

        return major == IpcConstants.ProtocolMajorVersion;
    }

    public static async Task WriteMessageAsync<T>(
        Stream stream,
        T message,
        int maxMessageBytes,
        CancellationToken cancellationToken)
    {
        if (stream == null) throw new ArgumentNullException(nameof(stream));
        if (message == null) throw new ArgumentNullException(nameof(message));

        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        if (payload.Length == 0 || payload.Length > maxMessageBytes)
        {
            throw new IpcFrameException(
                IpcErrorCode.MessageTooLarge,
                $"Serialized IPC message size {payload.Length} bytes exceeds limit {maxMessageBytes} bytes.");
        }

        byte[] lengthPrefix = BitConverter.GetBytes(payload.Length);
        if (!BitConverter.IsLittleEndian)
        {
            Array.Reverse(lengthPrefix);
        }

        await stream.WriteAsync(lengthPrefix, 0, lengthPrefix.Length, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, 0, payload.Length, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<T> ReadMessageAsync<T>(
        Stream stream,
        int maxMessageBytes,
        CancellationToken cancellationToken)
    {
        if (stream == null) throw new ArgumentNullException(nameof(stream));

        byte[] lengthPrefix = new byte[4];
        await ReadExactAsync(stream, lengthPrefix, 4, cancellationToken).ConfigureAwait(false);

        if (!BitConverter.IsLittleEndian)
        {
            Array.Reverse(lengthPrefix);
        }

        int length = BitConverter.ToInt32(lengthPrefix, 0);
        if (length <= 0)
        {
            throw new IpcFrameException(IpcErrorCode.InvalidFrame, $"Invalid IPC frame length: {length}.");
        }

        if (length > maxMessageBytes)
        {
            throw new IpcFrameException(
                IpcErrorCode.MessageTooLarge,
                $"Incoming IPC frame size {length} bytes exceeds limit {maxMessageBytes} bytes.");
        }

        byte[] buffer = new byte[length];
        await ReadExactAsync(stream, buffer, length, cancellationToken).ConfigureAwait(false);

        try
        {
            T? value = JsonSerializer.Deserialize<T>(buffer, JsonOptions);
            if (value == null)
            {
                throw new IpcFrameException(IpcErrorCode.InvalidFrame, "Deserialized IPC payload was null.");
            }

            return value;
        }
        catch (JsonException ex)
        {
            throw new IpcFrameException(IpcErrorCode.InvalidFrame, $"Malformed JSON in IPC frame: {ex.Message}");
        }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, int count, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer, offset, count - offset, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("IPC pipe closed before full frame was received.");
            }

            offset += read;
        }
    }
}
