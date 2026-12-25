using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace ProxyControl.Services
{
    internal static class ProxyTlsValidator
    {
        public static bool Validate(
            object sender,
            X509Certificate? certificate,
            X509Chain? chain,
            SslPolicyErrors errors)
        {
            // Enforce full TLS chain and hostname validation by default.
            return errors == SslPolicyErrors.None;
        }
    }
}
