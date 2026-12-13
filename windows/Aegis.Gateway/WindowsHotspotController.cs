// Windows Runtime tethering integration for a packaged app with wiFiControl.
// The selected upstream is explicit. Home egress and fail-closed behavior are
// not established by these APIs and MUST be independently verified.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;

namespace Aegis.Gateway
{
    public sealed class WindowsHotspotController
    {
        private readonly SemaphoreSlim gate = new SemaphoreSlim(1, 1);
        private readonly HashSet<string> blockedMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private NetworkOperatorTetheringManager active;

        public IReadOnlyList<string> AvailableProfiles()
        {
            return NetworkInformation.GetConnectionProfiles()
                .Where(p => p.NetworkAdapter != null)
                .Select(p => p.NetworkAdapter.NetworkAdapterId + " " + p.ProfileName)
                .ToArray();
        }

        // Requires explicit acceptance because profile selection alone does not
        // prove that Wintun packets reach home, and no kill switch is installed.
        public async Task StartAsync(Guid upstreamAdapterId, string ssid, string passphrase,
                                     bool acknowledgeUnverifiedRouting)
        {
            if (!acknowledgeUnverifiedRouting)
                throw new InvalidOperationException("Home egress and fail-closed routing are not verified.");
            if (upstreamAdapterId == Guid.Empty || String.IsNullOrWhiteSpace(ssid) ||
                ssid.Length > 32 || String.IsNullOrEmpty(passphrase) ||
                passphrase.Length < 8 || passphrase.Length > 63 ||
                passphrase.Any(c => c < 32 || c > 126))
                throw new ArgumentException("Invalid adapter, SSID or passphrase.");
            await gate.WaitAsync();
            try
            {
                if (active != null) throw new InvalidOperationException("Already started by this controller.");
                var matches = NetworkInformation.GetConnectionProfiles()
                    .Where(p => p.NetworkAdapter != null && p.NetworkAdapter.NetworkAdapterId == upstreamAdapterId)
                    .ToArray();
                if (matches.Length != 1)
                    throw new InvalidOperationException("The exact upstream does not expose one usable connection profile. No fallback will be used.");
                var profile = matches[0];
                var capability = NetworkOperatorTetheringManager.GetTetheringCapabilityFromConnectionProfile(profile);
                if (capability != TetheringCapability.Enabled)
                    throw new InvalidOperationException("Tethering unavailable: " + capability);
                var manager = NetworkOperatorTetheringManager.CreateFromConnectionProfile(profile);
                if (manager.TetheringOperationalState != TetheringOperationalState.Off)
                    throw new InvalidOperationException("Existing hotspot is not off; refusing to take it over.");
                var config = manager.GetCurrentAccessPointConfiguration();
                config.Ssid = ssid;
                config.Passphrase = passphrase;
                await manager.ConfigureAccessPointAsync(config);
                var result = await manager.StartTetheringAsync();
                if (result.Status != TetheringOperationStatus.Success)
                    throw new InvalidOperationException("Hotspot start failed: " + result.Status);
                active = manager;
            }
            finally { gate.Release(); }
        }

        public async Task<IReadOnlyList<string>> GetClientsAsync()
        {
            await gate.WaitAsync();
            try
            {
                if (active == null) return Array.Empty<string>();
                return active.GetTetheringClients().Select(c => c.MacAddress).ToArray();
            }
            finally { gate.Release(); }
        }

        public async Task BlockClientAsync(string macAddress)
        {
            if (String.IsNullOrWhiteSpace(macAddress)) throw new ArgumentException("MAC address required.");
            await gate.WaitAsync();
            try { blockedMacs.Add(macAddress.Trim()); }
            finally { gate.Release(); }
        }

        public async Task UnblockClientAsync(string macAddress)
        {
            if (String.IsNullOrWhiteSpace(macAddress)) return;
            await gate.WaitAsync();
            try { blockedMacs.Remove(macAddress.Trim()); }
            finally { gate.Release(); }
        }

        public async Task<IReadOnlyList<string>> GetAllowedClientsAsync()
        {
            await gate.WaitAsync();
            try
            {
                if (active == null) return Array.Empty<string>();
                return active.GetTetheringClients()
                    .Select(c => c.MacAddress)
                    .Where(mac => !blockedMacs.Contains(mac))
                    .ToArray();
            }
            finally { gate.Release(); }
        }

        public async Task StopAsync()
        {
            await gate.WaitAsync();
            try
            {
                if (active == null) return;
                var result = await active.StopTetheringAsync();
                if (result.Status != TetheringOperationStatus.Success)
                    throw new InvalidOperationException("Hotspot stop failed: " + result.Status);
                active = null;
            }
            finally { gate.Release(); }
        }
    }
}
