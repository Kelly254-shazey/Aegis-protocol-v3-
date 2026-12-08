import Foundation
import CryptoKit
import Security

/// Verifies the control service's signed status for the exact peer certificate.
final class RouterStatus: NSObject, URLSessionTaskDelegate {
    private let origin: URL
    private let routerID: String
    private let signer: Curve25519.Signing.PublicKey
    private let statusCA: SecCertificate
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
    init(origin: URL, routerID: String, signingKey: Data, caDER: Data) throws {
        guard origin.scheme == "https", origin.host != nil, origin.user == nil, origin.password == nil,
              origin.query == nil, origin.fragment == nil, origin.path.isEmpty || origin.path == "/",
              routerID.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else { throw StatusError.invalid }
        self.origin = origin; self.routerID = routerID
        self.signer = try Curve25519.Signing.PublicKey(rawRepresentation: signingKey)
        guard let ca = SecCertificateCreateWithData(nil, caDER as CFData) else { throw StatusError.invalid }
        self.statusCA = ca
        super.init()
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let host = origin.host else { completionHandler(.cancelAuthenticationChallenge, nil); return }
        SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString))
        SecTrustSetAnchorCertificates(trust, [statusCA] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    func check(peerCertificate: Data, completion: @escaping (Error?) -> Void) {
        let endpoint = origin.appendingPathComponent("v4/device-status/\(routerID)")
        var request = URLRequest(url: endpoint); request.timeoutInterval = 5; request.cachePolicy = .reloadIgnoringLocalCacheData
        session.dataTask(with: request) { [signer, routerID] data, response, error in
            do {
                if let error = error { throw error }
                guard let response = response as? HTTPURLResponse, response.statusCode == 200,
                      let data = data, data.count <= 8192,
                      let envelope = try JSONSerialization.jsonObject(with: data) as? [String: String],
                      let p = envelope["payload"], let s = envelope["signature"],
                      let payload = Self.decode(p), let signature = Self.decode(s), payload.count <= 4096,
                      signature.count == 64 else { throw StatusError.invalid }
                var signed = Data("aegis-v4-device-status-v1\0".utf8); signed.append(payload)
                guard signer.isValidSignature(signature, for: signed),
                      let claim = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                      let id = claim["id"] as? String, let role = claim["role"] as? String,
                      let hash = claim["cert_sha256"] as? String, let revoked = claim["revoked"] as? Bool,
                      let issued = claim["issued"] as? Int64, let expires = claim["expires"] as? Int64 else { throw StatusError.invalid }
                let expected = SHA256.hash(data: peerCertificate).map { String(format: "%02x", $0) }.joined()
                let now = Int64(Date().timeIntervalSince1970)
                guard id == routerID, role == "router", !revoked, hash == expected,
                      issued <= now + 5, expires > now, expires > issued, expires - issued <= 45 else { throw StatusError.invalid }
                completion(nil)
            } catch { completion(error) }
        }.resume()
    }
    func close() { session.invalidateAndCancel() }
    private static func decode(_ s: String) -> Data? {
        let normalized = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: normalized + String(repeating: "=", count: (4 - normalized.count % 4) % 4))
    }
    enum StatusError: Error { case invalid }
}
