using System;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyControl.Contracts;

public sealed class NamedPipeIpcClient
{
    private readonly string _pipeName;
    private readonly string _callerName;
    private readonly string _callerVersion;
    private readonly int _maxMessageBytes;

    public NamedPipeIpcClient(
        string pipeName,
        string callerName,
        string callerVersion,
        int maxMessageBytes = IpcConstants.MaxMessageBytes)
    {
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? throw new ArgumentException("Pipe name is required.", nameof(pipeName)) : pipeName;
        _callerName = callerName ?? string.Empty;
        _callerVersion = callerVersion ?? string.Empty;
        _maxMessageBytes = maxMessageBytes > 0 ? maxMessageBytes : IpcConstants.MaxMessageBytes;
    }

    public async Task<IpcResponse> SendAsync(
        string command,
        object? payload = null,
        string? correlationId = null,
        string? protocolVersionOverride = null,
        TimeSpan? connectTimeout = null,
        TimeSpan? requestTimeout = null,
        CancellationToken cancellationToken = default)
    {
        string corrId = string.IsNullOrWhiteSpace(correlationId) ? Guid.NewGuid().ToString("N") : correlationId!;
        var request = new IpcRequest
        {
            ProtocolVersion = protocolVersionOverride ?? IpcConstants.ProtocolVersion,
            CorrelationId = corrId,
            Command = command,
            CallerName = _callerName,
            CallerVersion = _callerVersion,
            PayloadJson = payload == null ? null : JsonSerializer.Serialize(payload, IpcFraming.JsonOptions)
        };

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linkedCts.CancelAfter(requestTimeout ?? IpcConstants.DefaultRequestTimeout);

        try
        {
            using var pipe = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                System.Security.Principal.TokenImpersonationLevel.Identification);
            int connectMs = (int)(connectTimeout ?? IpcConstants.DefaultConnectTimeout).TotalMilliseconds;
            await pipe.ConnectAsync(connectMs, linkedCts.Token).ConfigureAwait(false);

            await IpcFraming.WriteMessageAsync(pipe, request, _maxMessageBytes, linkedCts.Token).ConfigureAwait(false);
            IpcResponse response = await IpcFraming.ReadMessageAsync<IpcResponse>(pipe, _maxMessageBytes, linkedCts.Token).ConfigureAwait(false);

            if (!IpcFraming.IsMajorVersionCompatible(response.ProtocolVersion))
            {
                return IpcResponse.Fail(
                    corrId,
                    IpcErrorCode.VersionMismatch,
                    $"Server protocol version '{response.ProtocolVersion}' is incompatible with client '{IpcConstants.ProtocolVersion}'.");
            }

            return response;
        }
        catch (IpcFrameException ex)
        {
            return IpcResponse.Fail(corrId, ex.ErrorCode, ex.Message);
        }
        catch (TimeoutException ex)
        {
            return IpcResponse.Fail(corrId, IpcErrorCode.Timeout, ex.Message);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return IpcResponse.Fail(corrId, IpcErrorCode.Timeout, $"IPC request '{command}' timed out.");
        }
        catch (UnauthorizedAccessException ex)
        {
            return IpcResponse.Fail(corrId, IpcErrorCode.Unauthorized, $"IPC access denied (administrator privileges required): {ex.Message}");
        }
        catch (IOException ex)
        {
            return IpcResponse.Fail(corrId, IpcErrorCode.DependencyUnavailable, $"IPC pipe I/O error: {ex.Message}");
        }
    }
}

public sealed class NamedPipeIpcServer : IDisposable
{
    private readonly string _pipeName;
    private readonly Func<IpcRequest, CancellationToken, Task<IpcResponse>> _handler;
    private readonly Func<string, NamedPipeServerStream> _pipeFactory;
    private readonly int _maxMessageBytes;
    private readonly Action<string>? _logCallback;
    private readonly Func<NamedPipeServerStream, bool>? _clientValidator;
    private CancellationTokenSource? _cts;
    private Task? _listenTask;
    private NamedPipeServerStream? _activeAcceptPipe;
    private bool _disposed;

    public NamedPipeIpcServer(
        string pipeName,
        Func<IpcRequest, CancellationToken, Task<IpcResponse>> handler,
        Func<string, NamedPipeServerStream>? pipeFactory = null,
        int maxMessageBytes = IpcConstants.MaxMessageBytes,
        Action<string>? logCallback = null,
        Func<NamedPipeServerStream, bool>? clientValidator = null)
    {
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? throw new ArgumentException("Pipe name is required.", nameof(pipeName)) : pipeName;
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _pipeFactory = pipeFactory ?? CreateDefaultPipe;
        _maxMessageBytes = maxMessageBytes > 0 ? maxMessageBytes : IpcConstants.MaxMessageBytes;
        _logCallback = logCallback;
        _clientValidator = clientValidator;
    }

    public void Start()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(NamedPipeIpcServer));
        if (_cts != null) return;

        _cts = new CancellationTokenSource();
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token), _cts.Token);
    }

    public async Task StopAsync()
    {
        if (_cts == null) return;

        _cts.Cancel();
        DisposeActiveAcceptPipe();
        if (_listenTask != null)
        {
            try
            {
                await Task.WhenAny(_listenTask, Task.Delay(1500)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        _cts.Dispose();
        _cts = null;
        _listenTask = null;
    }

    private void DisposeActiveAcceptPipe()
    {
        NamedPipeServerStream? pipe = Interlocked.Exchange(ref _activeAcceptPipe, null);
        if (pipe != null)
        {
            try { pipe.Dispose(); }
            catch (ObjectDisposedException) { }
            catch (IOException) { }
        }
    }

    private async Task ListenLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = _pipeFactory(_pipeName);
                Interlocked.Exchange(ref _activeAcceptPipe, server);
                if (cancellationToken.IsCancellationRequested)
                {
                    DisposeActiveAcceptPipe();
                    break;
                }

                await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                Interlocked.CompareExchange(ref _activeAcceptPipe, null, server);

                NamedPipeServerStream connectedPipe = server;
                server = null;
                _ = Task.Run(() => HandleClientAsync(connectedPipe, cancellationToken), cancellationToken);
            }
            catch (OperationCanceledException)
            {
                Interlocked.CompareExchange(ref _activeAcceptPipe, null, server);
                server?.Dispose();
                break;
            }
            catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested)
            {
                Interlocked.CompareExchange(ref _activeAcceptPipe, null, server);
                break;
            }
            catch (Exception ex)
            {
                Interlocked.CompareExchange(ref _activeAcceptPipe, null, server);
                server?.Dispose();
                _logCallback?.Invoke($"IPC accept error on '{_pipeName}': {ex.Message}");
                try
                {
                    await Task.Delay(100, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        using (pipe)
        {
            if (_clientValidator != null)
            {
                bool allowed = false;
                try
                {
                    allowed = _clientValidator(pipe);
                }
                catch (Exception ex)
                {
                    _logCallback?.Invoke($"IPC client validation error on '{_pipeName}': {ex.Message}");
                }

                if (!allowed)
                {
                    _logCallback?.Invoke($"IPC client rejected by validator on '{_pipeName}'.");
                    return;
                }
            }

            IpcResponse response;
            string correlationId = Guid.NewGuid().ToString("N");
            try
            {
                IpcRequest request = await IpcFraming.ReadMessageAsync<IpcRequest>(pipe, _maxMessageBytes, cancellationToken).ConfigureAwait(false);
                correlationId = string.IsNullOrWhiteSpace(request.CorrelationId) ? correlationId : request.CorrelationId;

                if (!IpcFraming.IsMajorVersionCompatible(request.ProtocolVersion))
                {
                    response = IpcResponse.Fail(
                        correlationId,
                        IpcErrorCode.VersionMismatch,
                        $"Client protocol version '{request.ProtocolVersion}' is incompatible with server '{IpcConstants.ProtocolVersion}'.");
                }
                else
                {
                    response = await _handler(request, cancellationToken).ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(response.CorrelationId))
                    {
                        response.CorrelationId = correlationId;
                    }
                }
            }
            catch (IpcFrameException ex)
            {
                response = IpcResponse.Fail(correlationId, ex.ErrorCode, ex.Message);
            }
            catch (Exception ex)
            {
                response = IpcResponse.Fail(correlationId, IpcErrorCode.InternalError, $"Unhandled IPC server error: {ex.Message}");
            }

            try
            {
                if (pipe.IsConnected)
                {
                    await IpcFraming.WriteMessageAsync(pipe, response, _maxMessageBytes, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logCallback?.Invoke($"IPC write error on '{_pipeName}' [{correlationId}]: {ex.Message}");
            }
        }
    }

    private static NamedPipeServerStream CreateDefaultPipe(string pipeName) =>
        new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        DisposeActiveAcceptPipe();
        _cts?.Dispose();
        _cts = null;
    }
}
