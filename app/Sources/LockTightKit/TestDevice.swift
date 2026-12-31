#if DEBUG
import CryptoKit
import Foundation
import Security

/// Another device for the tests of local sharing. It uses the network code of macOS, which iPhones
/// use too, and it accepts only the certificate with the fingerprint that the app shows. It is not a
/// part of the finished app.
public final class TestDevice: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    public struct Reply: Sendable {
        /// 0 without an answer.
        public var status = 0
        public var body = Data()
        /// It got no answer, or only a part of it.
        public var failed = false
        public var text: String { String(decoding: body, as: UTF8.self) }
    }

    public let user: String
    public var password: String
    /// It reads a file at about 200 KB a second, until this is false.
    public var isSlow: Bool

    /// Of the certificate that it was shown the last time.
    public private(set) var fingerprint: String?
    private let expected: String?
    /// It has TLS 1.2 and nothing newer, like Finder.
    private let tls12: Bool
    private lazy var session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 15
        c.connectionProxyDictionary = [:]
        c.tlsMinimumSupportedProtocolVersion = tls12 ? .TLSv12 : .TLSv13
        c.tlsMaximumSupportedProtocolVersion = c.tlsMinimumSupportedProtocolVersion
        return URLSession(configuration: c, delegate: self, delegateQueue: nil)
    }()

    /// `expect`: the only fingerprint that it accepts.
    public init(user: String, password: String, expect: String? = nil, isSlow: Bool = false, tls12: Bool = false) {
        self.user = user
        self.password = password
        self.isSlow = isSlow
        self.tls12 = tls12
        expected = expect
    }

    public func urlSession(_ s: URLSession, task: URLSessionTask, didReceive c: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?)
    {
        guard let t = c.protectionSpace.serverTrust,
              let first = (SecTrustCopyCertificateChain(t) as? [SecCertificate])?.first
        else { return (.performDefaultHandling, nil) }
        let digest = SHA256.hash(data: SecCertificateCopyData(first) as Data)
        fingerprint = digest.map { String(format: "%02X", $0) }.joined(separator: ":")
        guard expected == nil || expected == fingerprint else { return (.cancelAuthenticationChallenge, nil) }
        return (.useCredential, URLCredential(trust: t))
    }

    public func ask(_ method: String, _ url: String, headers: [String: String] = [:], body: Data? = nil) async -> Reply {
        var r = URLRequest(url: URL(string: url)!)
        r.httpMethod = method
        r.httpBody = body
        r.setValue("Basic " + Data("\(user):\(password)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        for (k, v) in headers { r.setValue(v, forHTTPHeaderField: k) }
        var out = Reply()
        do {
            guard isSlow else {
                let (data, answer) = try await session.data(for: r)
                out.status = (answer as? HTTPURLResponse)?.statusCode ?? 0
                out.body = data
                return out
            }
            let (bytes, answer) = try await session.bytes(for: r)
            out.status = (answer as? HTTPURLResponse)?.statusCode ?? 0
            for try await b in bytes {
                out.body.append(b)
                if out.body.count % 20_000 == 0, isSlow { try await Task.sleep(nanoseconds: 100_000_000) }
            }
        } catch {
            out.failed = true
        }
        return out
    }

    /// Close its connections.
    public func leave() async { await session.reset() }
    public func end() { session.invalidateAndCancel() }
}
#endif
