using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

[Collection("UiLocalization")]
public sealed class Ticket17iDnsCorrelationCacheLimitsTests
{
    [Fact]
    public void WarmedHostnames_RemainsBounded_WhenMoreThanMaxEntriesUniqueHostsAreAdded()
    {
        DnsDomainCorrelationService.ClearForTest();
        try
        {
            int max = DnsDomainCorrelationService.MaxEntries;
            int total = max + 200;

            for (int i = 0; i < total; i++)
            {
                DnsDomainCorrelationService.WarmHostnameInBackground($"host-{i}.invalid");
            }

            Assert.InRange(DnsDomainCorrelationService.WarmedHostnamesCountForTest, 1, max);
        }
        finally
        {
            DnsDomainCorrelationService.ClearForTest();
        }
    }

    [Fact]
    public void PendingOrNegativePtr_RemainsBounded_WhenMoreThanMaxEntriesUniqueIpsAreAdded()
    {
        DnsDomainCorrelationService.ClearForTest();
        try
        {
            int max = DnsDomainCorrelationService.MaxEntries;
            int total = max + 200;

            for (int i = 0; i < total; i++)
            {
                int b2 = (i / 254) % 255;
                int b3 = (i % 254) + 1;
                string ip = $"198.18.{b2}.{b3}";
                DnsDomainCorrelationService.ResolveDomainOrQueueLookup(ip, out _, allowBackgroundPtr: true);
            }

            Assert.InRange(DnsDomainCorrelationService.PendingOrNegativePtrCountForTest, 1, max);
        }
        finally
        {
            DnsDomainCorrelationService.ClearForTest();
        }
    }
}
