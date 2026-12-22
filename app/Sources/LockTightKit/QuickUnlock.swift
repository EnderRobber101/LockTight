import CryptoKit
import Foundation
import LocalAuthentication

/// A P-256 key-agreement key whose private half the app never sees: in production a Secure
/// Enclave key that needs Touch ID for every use; in tests a software key.
public protocol AgreementKeyProvider: Sendable {
    /// Make a new key; returns its opaque stored form and its public key.
    func create() throws -> (stored: Data, publicKey: P256.KeyAgreement.PublicKey)
    /// ECDH with the stored key. For the Secure Enclave this asks for Touch ID.
    func agree(stored: Data, with peer: P256.KeyAgreement.PublicKey, reason: String) throws
        -> SharedSecret
}

public enum Biometry {
    /// Nil if Touch ID can be used now; otherwise why not, in plain words.
    public static func unavailableReason() -> String? {
        let ctx = LAContext()
        var err: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
            return nil
        }
        switch LAError.Code(rawValue: err?.code ?? 0) {
        case .biometryNotEnrolled:
            return "No fingerprints are set up on this Mac. Add one in System Settings → Touch ID & Password."
        case .biometryNotAvailable:
            return "This Mac has no Touch ID sensor available (a closed laptop lid also turns it off)."
        case .biometryLockout:
            return "Touch ID is locked after too many attempts. Unlock your Mac with its password first."
        default:
            return err?.localizedDescription ?? "Touch ID is not available."
        }
    }
}

/// The Secure Enclave key: usable only on this Mac, only after Touch ID, and only with the
/// fingerprints enrolled when it was made (adding or removing a fingerprint retires it).
public struct SecureEnclaveKeys: AgreementKeyProvider {
    public init() {}

    public func create() throws -> (stored: Data, publicKey: P256.KeyAgreement.PublicKey) {
        guard SecureEnclave.isAvailable else { throw LTError.invalid("this Mac has no Secure Enclave") }
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &err)
        else {
            throw LTError.invalid("could not set up Touch ID protection: \(String(describing: err?.takeRetainedValue()))")
        }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false,
                                                                accessControl: ac)
        return (key.dataRepresentation, key.publicKey)
    }

    public func agree(stored: Data, with peer: P256.KeyAgreement.PublicKey, reason: String) throws
        -> SharedSecret
    {
        let ctx = LAContext()
        ctx.localizedReason = reason
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: stored,
                                                                authenticationContext: ctx)
        return try key.sharedSecretFromKeyAgreement(with: peer)
    }
}

/// A software key (tests only: it offers no protection).
public struct SoftwareKeys: AgreementKeyProvider {
    public init() {}

    public func create() throws -> (stored: Data, publicKey: P256.KeyAgreement.PublicKey) {
        let k = P256.KeyAgreement.PrivateKey()
        return (k.rawRepresentation, k.publicKey)
    }

    public func agree(stored: Data, with peer: P256.KeyAgreement.PublicKey, reason: String) throws
        -> SharedSecret
    {
        try P256.KeyAgreement.PrivateKey(rawRepresentation: stored).sharedSecretFromKeyAgreement(with: peer)
    }
}

/// Stores the vault's 256-bit quick-unlock key (from `locktight quick-unlock enable`)
/// sealed to a Secure Enclave key, so unlocking needs this Mac's Secure Enclave and a
/// fingerprint.
///
/// Sealing: an ephemeral P-256 key agrees with the enclave key (ECDH), HKDF-SHA256 turns the
/// shared secret into an AES-256-GCM key, and the quick key is sealed with the vault id as
/// associated data. The file holds the enclave key's opaque handle (useless off this Mac's
/// Secure Enclave), the ephemeral public key and the sealed box.
public struct QuickUnlockStore: Sendable {
    public let folder: URL
    public let keys: AgreementKeyProvider

    static let salt = Data("locktight/app-quick-unlock/v1".utf8)

    public init(folder: URL, keys: AgreementKeyProvider = SecureEnclaveKeys()) {
        self.folder = folder
        self.keys = keys
    }

    struct Sealed: Codable {
        var version: Int
        var vaultId: String
        var enclaveKey: Data
        var ephemeralPublic: Data
        var box: Data
        var createdAt: Date
    }

    func file(_ vaultId: String) -> URL {
        folder.appendingPathComponent("quick-\(vaultId).json")
    }

    public func exists(vaultId: String) -> Bool {
        FileManager.default.fileExists(atPath: file(vaultId).path)
    }

    static func symmetricKey(_ shared: SharedSecret, vaultId: String) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt,
                                       sharedInfo: Data(vaultId.utf8), outputByteCount: 32)
    }

    /// Seal `quickKey` (64 hex digits) for this vault.
    public func save(vaultId: String, quickKey: String) throws {
        guard let raw = Data(hex: quickKey), raw.count == 32 else {
            throw LTError.invalid("the quick-unlock key must be 64 hex digits")
        }
        let (stored, enclavePublic) = try keys.create()
        let eph = P256.KeyAgreement.PrivateKey()
        let shared = try eph.sharedSecretFromKeyAgreement(with: enclavePublic)
        let box = try AES.GCM.seal(raw, using: QuickUnlockStore.symmetricKey(shared, vaultId: vaultId),
                                   authenticating: Data(vaultId.utf8))
        guard let combined = box.combined else { throw LTError.invalid("sealing failed") }
        let s = Sealed(version: 1, vaultId: vaultId, enclaveKey: stored,
                       ephemeralPublic: eph.publicKey.x963Representation, box: combined,
                       createdAt: Date())
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let data = try JSONEncoder().encode(s)
        try data.write(to: file(vaultId), options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file(vaultId).path)
    }

    /// Unseal the quick key (asks for Touch ID). Returns 64 hex digits.
    public func load(vaultId: String, reason: String) throws -> String {
        let data = try Data(contentsOf: file(vaultId))
        let s = try JSONDecoder().decode(Sealed.self, from: data)
        guard s.version == 1, s.vaultId == vaultId else {
            throw LTError.invalid("the Touch ID unlock file belongs to another vault")
        }
        let eph = try P256.KeyAgreement.PublicKey(x963Representation: s.ephemeralPublic)
        let shared = try keys.agree(stored: s.enclaveKey, with: eph, reason: reason)
        let box = try AES.GCM.SealedBox(combined: s.box)
        let raw = try AES.GCM.open(box, using: QuickUnlockStore.symmetricKey(shared, vaultId: vaultId),
                                   authenticating: Data(vaultId.utf8))
        return raw.hex
    }

    /// Forget the sealed key. The enclave key is gone with it (its handle only lived here).
    public func remove(vaultId: String) {
        try? FileManager.default.removeItem(at: file(vaultId))
    }
}

/// Whether an error from `load` means the user cancelled the Touch ID prompt.
public func isUserCancel(_ error: Error) -> Bool {
    let ns = error as NSError
    if ns.domain == LAErrorDomain,
       [LAError.userCancel.rawValue, LAError.appCancel.rawValue, LAError.systemCancel.rawValue]
           .contains(ns.code)
    {
        return true
    }
    return false
}

extension Data {
    init?(hex: String) {
        let chars = Array(hex.utf8)
        guard chars.count % 2 == 0 else { return nil }
        var out = Data(capacity: chars.count / 2)
        func v(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: return c - 48
            case 97...102: return c - 87
            case 65...70: return c - 55
            default: return nil
            }
        }
        var i = 0
        while i < chars.count {
            guard let hi = v(chars[i]), let lo = v(chars[i + 1]) else { return nil }
            out.append(hi << 4 | lo)
            i += 2
        }
        self = out
    }

    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
