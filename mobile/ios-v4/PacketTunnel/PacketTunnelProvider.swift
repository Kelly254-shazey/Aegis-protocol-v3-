import Foundation
import Network
import NetworkExtension
import Security

/// Direct v4 home connection. Requires a real signed Packet Tunnel extension,
/// provisioned identity, trusted CA, router status key and tested configuration.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "ai.aegis.v4.packet-tunnel")
    private var connection: NWConnection?
    private var status: RouterStatus?
    private var statusTimer: DispatchSourceTimer?
    private var startTimer: DispatchSourceTimer?
    private var startCallback: ((Error?) -> Void)?
    private var peerDER: Data?
    private var framer = PacketFramer()
    private var active = false

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            self.startCallback = completionHandler
            do { try self.begin() } catch { self.fail(error) }
        }
    }
    private func begin() throws {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let c = proto.providerConfiguration,
              let host = c["homeHost"] as? String, !host.isEmpty,
              let portValue = c["homePort"] as? UInt16, let port = NWEndpoint.Port(rawValue: portValue),
              let serverName = c["homeServerName"] as? String, !serverName.isEmpty,
              let caDER = c["deviceCaDER"] as? Data, let ca = SecCertificateCreateWithData(nil, caDER as CFData),
              let identityRef = c["identityPersistentRef"] as? Data,
              let statusString = c["statusURL"] as? String, let statusURL = URL(string: statusString),
              let routerID = c["routerID"] as? String,
              let statusKey = c["statusSigningPublicKey"] as? Data,
              let statusCaDER = c["statusCaDER"] as? Data else { throw Failure.configuration }
        var result: CFTypeRef?
        let query: [String: Any] = [kSecValuePersistentRef as String: identityRef, kSecReturnRef as String: true]
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let item = result,
              CFGetTypeID(item) == SecIdentityGetTypeID() else { throw Failure.identity }
        let identity = item as! SecIdentity
        guard let tlsIdentity = sec_identity_create(identity) else { throw Failure.identity }
        status = try RouterStatus(origin: statusURL, routerID: routerID, signingKey: statusKey, caDER: statusCaDER)
        let tls = NWProtocolTLS.Options(); let sec = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
        sec_protocol_options_set_local_identity(sec, tlsIdentity)
        serverName.withCString { sec_protocol_options_set_tls_server_name(sec, $0) }
        "aegis-ip-stream-v4".withCString { sec_protocol_options_add_tls_application_protocol(sec, $0) }
        sec_protocol_options_set_verify_block(sec, { [weak self] _, secTrust, complete in
            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
            SecTrustSetAnchorCertificates(trust, [ca] as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
            var error: CFError?
            guard SecTrustEvaluateWithError(trust, &error), let leaf = SecTrustGetCertificateAtIndex(trust, 0) else { complete(false); return }
            self?.peerDER = SecCertificateCopyData(leaf) as Data
            complete(self != nil)
        }, queue)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: parameters); connection = conn
        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready: self.authorizeAndConfigure(c, connection: conn)
            case .failed(let error): self.fail(error)
            case .cancelled: if self.active { self.fail(Failure.disconnected) }
            default: break
            }
        }
        let timer = DispatchSource.makeTimerSource(queue: queue);timer.schedule(deadline: .now()+20);timer.setEventHandler { [weak self] in self?.fail(Failure.timeout) };startTimer=timer;timer.resume()
        conn.start(queue: queue)
    }
    private func authorizeAndConfigure(_ c: [String: Any], connection conn: NWConnection) {
        guard let metadata = conn.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
              let protocolName = sec_protocol_metadata_get_negotiated_protocol(metadata.securityProtocolMetadata),
              String(cString: protocolName) == "aegis-ip-stream-v4", let der = peerDER,
              let status = status, let address = c["clientIPv4"] as? String,
              let mask = c["clientIPv4Mask"] as? String, let dns = c["dnsIPv4"] as? String else { fail(Failure.configuration); return }
        status.check(peerCertificate: der) { [weak self] error in
            guard let self = self else { return }
            self.queue.async {
                if let error = error { self.fail(error); return }
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: c["homeHost"] as? String ?? "")
                settings.mtu = 1280
                let ipv4 = NEIPv4Settings(addresses: [address], subnetMasks: [mask]);ipv4.includedRoutes = [NEIPv4Route.default()];settings.ipv4Settings = ipv4
                settings.dnsSettings = NEDNSSettings(servers: [dns])
                if let addr6 = c["clientIPv6"] as? String, !addr6.isEmpty, let prefix = c["clientIPv6Prefix"] as? NSNumber {
                    let ipv6 = NEIPv6Settings(addresses: [addr6], networkPrefixLengths: [prefix]);ipv6.includedRoutes = [NEIPv6Route.default()];settings.ipv6Settings = ipv6
                }
                self.setTunnelNetworkSettings(settings) { error in self.queue.async {
                    if let error = error { self.fail(error); return }
                    self.active = true;self.startTimer?.cancel();self.startTimer = nil;self.finishStart(nil)
                    self.readPackets();self.receive();self.startStatusMonitor()
                }}
            }
        }
    }
    private func readPackets() {
        guard active else { return }
        packetFlow.readPackets { [weak self] packets, _ in self?.queue.async { self?.send(packets, index: 0) } }
    }
    private func send(_ packets: [Data], index: Int) {
        guard active, let conn = connection else { return }
        if index >= packets.count { readPackets(); return }
        do { let frame = try PacketFramer.encode(packets[index]);conn.send(content: frame, completion: .contentProcessed { [weak self] error in
            self?.queue.async { if let error = error { self?.fail(error) } else { self?.send(packets, index: index + 1) } }
        }) } catch { fail(error) }
    }
    private func receive() {
        guard active, let conn = connection else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, error in
            self?.queue.async { guard let self = self, self.active else { return }; if let error = error { self.fail(error); return }
                if complete { self.fail(Failure.disconnected); return }
                do { if let data = data { for packet in try self.framer.ingest(data) {
                    guard let first = packet.first else { throw Failure.packet }
                    let family: Int32 = first >> 4 == 4 ? AF_INET : (first >> 4 == 6 ? AF_INET6 : 0)
                    guard family != 0, self.packetFlow.writePackets([packet], withProtocols: [NSNumber(value: family)]) else { throw Failure.packet }
                }};self.receive() } catch { self.fail(error) }
            }
        }
    }
    private func startStatusMonitor() {
        let timer = DispatchSource.makeTimerSource(queue: queue);timer.schedule(deadline: .now()+15, repeating: 15)
        timer.setEventHandler { [weak self] in guard let self = self, self.active, let status = self.status, let der = self.peerDER else { return }
            status.check(peerCertificate: der) { [weak self] error in if let error = error { self?.queue.async { self?.fail(error) } } }
        };statusTimer=timer;timer.resume()
    }
    private func finishStart(_ error: Error?) { let callback = startCallback;startCallback=nil;callback?(error) }
    private func fail(_ error: Error) {
        let wasActive=active;active=false;startTimer?.cancel();startTimer=nil;statusTimer?.cancel();statusTimer=nil;status?.close();status=nil;connection?.cancel();connection=nil
        finishStart(error);if wasActive { cancelTunnelWithError(error) }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { self.active=false;self.startTimer?.cancel();self.statusTimer?.cancel();self.status?.close();self.connection?.cancel();self.finishStart(Failure.disconnected);completionHandler() }
    }
    enum Failure: Error { case configuration, identity, timeout, disconnected, packet }
}
