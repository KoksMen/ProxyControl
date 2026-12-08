using System.Net;
using System.Net.Sockets;

namespace ProxyControl.Tests;

internal static class TestPortAllocator
{
    private static readonly object Gate = new();
    private static readonly HashSet<int> AllocatedPorts = new();

    /// <summary>
    /// Allocates a free loopback TCP port pair (port and port + 1, supporting both sing-box and Xray)
    /// that is not already reserved by another concurrent test in this process.
    /// </summary>
    public static int AllocateConsecutiveCoreBasePort()
    {
        lock (Gate)
        {
            for (int attempt = 0; attempt < 128; attempt++)
            {
                using var primary = new TcpListener(IPAddress.Loopback, 0);
                primary.Start();
                int basePort = ((IPEndPoint)primary.LocalEndpoint).Port;

                if (basePort >= 65535 ||
                    AllocatedPorts.Contains(basePort) ||
                    AllocatedPorts.Contains(basePort + 1))
                {
                    continue;
                }

                if (!CanBindLoopback(basePort + 1))
                {
                    continue;
                }

                AllocatedPorts.Add(basePort);
                AllocatedPorts.Add(basePort + 1);
                return basePort;
            }

            throw new InvalidOperationException("Failed to allocate a free loopback port pair for core tests.");
        }
    }

    private static bool CanBindLoopback(int port)
    {
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}
