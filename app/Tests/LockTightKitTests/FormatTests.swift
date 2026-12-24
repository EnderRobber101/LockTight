import CryptoKit
import Foundation
import XCTest

/// Opens the kept vault and backup (`crates/locktight-core/tests/fixtures/v1`) with Apple's
/// CryptoKit and the format as `docs/ARCHITECTURE.md` describes it, without any of LockTight's
/// own code. The Rust tests open the same files (`tests/format_v1.rs`). So the format does not
/// depend on what one library happens to do, for ML-KEM-1024, ML-DSA-87, X25519, Ed25519,
/// HKDF-SHA-512 and AES-256-GCM.
@available(macOS 26.0, *)
final class FormatTests: XCTestCase {
    struct Fixture: Decodable {
        struct Vault: Decodable {
            var id, recovery_seed, master_key, settings_file, snapshot_file: String
            var version: UInt64
        }
        struct Backup: Decodable {
            var id, key_seed, settings_file, index_file: String
            var version: UInt64
        }
        var vault: Vault
        var backup: Backup
    }

    struct SealedSettings: Decodable {
        struct Envelope: Decodable { var mlkem_ct, x25519_eph, sealed: Data }
        var vault_id: String
        var suite: Int
        var recovery_envelope: Envelope
        var signing_public_ml_dsa_87, signing_public_ed25519: Data
    }

    static let dir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("crates/locktight-core/tests/fixtures/v1")
    static let small = 1 << 20
    static let kemCipher = 1568, tag = 16, signatureSize = 64 + 4627

    func fixture() throws -> Fixture {
        try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: Self.dir.appendingPathComponent("fixture.json")))
    }

    func file(_ path: String) throws -> Data { try Data(contentsOf: Self.dir.appendingPathComponent(path)) }

    // MARK: The building blocks, as the format defines them

    func hex(_ s: String) -> Data {
        var d = Data(), i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            d.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    func label(_ s: String) -> Data { Data(s.utf8) }
    func bigEndian(_ n: UInt64) -> Data { withUnsafeBytes(of: n.bigEndian) { Data($0) } }
    func sha512(_ d: Data) -> Data { Data(SHA512.hash(data: d)) }

    func hkdf(_ key: Data, salt: Data, info: Data, size: Int = 32) -> Data {
        HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: key), salt: salt, info: info, outputByteCount: size)
            .withUnsafeBytes { Data($0) }
    }

    /// One AES-256-GCM frame: the nonce is 4 zero bytes and the frame's number.
    func open(_ sealed: Data, key: Data, aad: Data, frame: UInt64 = 0) throws -> Data {
        let sealed = Data(sealed)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: Data(count: 4) + bigEndian(frame)),
                                        ciphertext: sealed.dropLast(Self.tag), tag: sealed.suffix(Self.tag))
        return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad + bigEndian(frame))
    }

    /// `length (4 bytes) || data || zeros`.
    func unpad(_ d: Data) -> Data {
        let d = Data(d)
        let n = d.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        return Data(d.dropFirst(4).prefix(n))
    }

    /// The private half of ML-KEM-1024 + X25519, from the 32 bytes of a recovery kit.
    struct HybridKey {
        var kem: MLKEM1024.PrivateKey
        var x: Curve25519.KeyAgreement.PrivateKey
    }

    func hybridKey(_ seed: Data) throws -> HybridKey {
        HybridKey(
            kem: try MLKEM1024.PrivateKey(
                seedRepresentation: hkdf(seed, salt: Data(), info: label("locktight/recovery/ml-kem-1024/v1"), size: 64),
                publicKey: nil),
            x: try Curve25519.KeyAgreement.PrivateKey(
                rawRepresentation: hkdf(seed, salt: Data(), info: label("locktight/recovery/x25519/v1"))))
    }

    func open(_ key: HybridKey, kem: Data, eph: Data, sealed: Data, aad: Data) throws -> Data {
        let a = try key.kem.decapsulate(kem).withUnsafeBytes { Data($0) }
        let b = try key.x.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: eph)).withUnsafeBytes { Data($0) }
        let info = kem + eph + key.x.publicKey.rawRepresentation + sha512(key.kem.publicKey.rawRepresentation) + aad
        return try open(sealed, key: hkdf(a + b, salt: label("locktight/hybrid-kem/v1"), info: info), aad: aad)
    }

    /// The same, for a file: ML-KEM ciphertext, X25519 key, sealed bytes.
    func open(_ key: HybridKey, file d: Data, aad: Data) throws -> Data {
        let d = Data(d)
        return try open(key, kem: d.prefix(Self.kemCipher), eph: Data(d.dropFirst(Self.kemCipher).prefix(32)),
                        sealed: Data(d.dropFirst(Self.kemCipher + 32)), aad: aad)
    }

    /// Ed25519 over SHA-512(length of the context || context || message), and ML-DSA-87 with it.
    func bothSignaturesHold(_ sig: Data, message: Data, context: Data, mldsaSeed: Data, edSeed: Data) throws -> Bool {
        XCTAssertEqual(sig.count, Self.signatureSize)
        let sig = Data(sig)
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed).publicKey
        let ml = try MLDSA87.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil).publicKey
        let digest = sha512(bigEndian(UInt64(context.count)) + context + message)
        return ed.isValidSignature(sig.prefix(64), for: digest)
            && ml.isValidSignature(Data(sig.dropFirst(64)), for: message, context: context)
    }

    // MARK: The vault

    func testVaultSettingsOpenWithTheRecoveryWords() throws {
        let f = try fixture().vault
        let key = try hybridKey(hex(f.recovery_seed))
        let d = try file("vault/" + f.settings_file)
        XCTAssertEqual(d.count, Self.small)
        let json = unpad(try open(key, file: d, aad: label("locktight/config-object/v1")))
        let decoder = JSONDecoder()
        decoder.dataDecodingStrategy = .base64
        let s = try decoder.decode(SealedSettings.self, from: json)
        XCTAssertEqual(s.vault_id, f.id)
        XCTAssertEqual(s.suite, 1)
        let e = s.recovery_envelope
        let master = try open(key, kem: e.mlkem_ct, eph: e.x25519_eph, sealed: e.sealed,
                              aad: label("locktight/vault-mk/v1") + hex(f.id))
        XCTAssertEqual(master, hex(f.master_key))

        // The signing keys come from the master key, and are the ones the settings name.
        let ml = try MLDSA87.PrivateKey(
            seedRepresentation: hkdf(master, salt: hex(f.id), info: label("locktight/sig/ml-dsa-87/v1")), publicKey: nil)
        XCTAssertEqual(ml.publicKey.rawRepresentation, s.signing_public_ml_dsa_87)
        let ed = try Curve25519.Signing.PrivateKey(
            rawRepresentation: hkdf(master, salt: hex(f.id), info: label("locktight/sig/ed25519/v1")))
        XCTAssertEqual(ed.publicKey.rawRepresentation, s.signing_public_ed25519)

        // Other words, and a changed file, open nothing.
        XCTAssertThrowsError(try open(try hybridKey(Data(repeating: 1, count: 32)), file: d, aad: label("locktight/config-object/v1")))
        for at in [0, Self.kemCipher + 3, Self.small - 1] {
            var bad = d
            bad[at] ^= 1
            XCTAssertThrowsError(try open(key, file: bad, aad: label("locktight/config-object/v1")), "byte \(at)")
        }
    }

    func testSignedFileListOpensWithTheMasterKey() throws {
        let f = try fixture().vault
        let master = hex(f.master_key), id = hex(f.id)
        let d = try file("vault/" + f.snapshot_file)
        XCTAssertEqual(d.count, Self.small)
        let salt = d.prefix(32), header = Data(d.prefix(128))
        let key = hkdf(master, salt: salt, info: label("locktight/catalog/v1") + id)
        let fields = try open(Data(d.dropFirst(32).prefix(96)), key: key, aad: salt, frame: .max)
        XCTAssertEqual(fields.prefix(4), label("LTC1"))
        XCTAssertEqual(Data(fields[4..<6]), Data([0, 1]), "suite 1")
        XCTAssertEqual(Data(fields[8..<16]), bigEndian(f.version))
        XCTAssertEqual(Data(fields[32..<48]), id)

        // The body fills the file but for the header and the sealed signature.
        let sealedSignature = Self.signatureSize + Self.tag, frameSize = 65536 + Self.tag
        let room = d.count - 128 - sealedSignature
        let bodySize = room / frameSize * frameSize + (room % frameSize > Self.tag ? room % frameSize : 0)
        var plain = Data(), at = 128, n: UInt64 = 0
        while at < 128 + bodySize {
            let end = min(at + frameSize, 128 + bodySize)
            plain += try open(Data(d[at..<end]), key: key, aad: header, frame: n)
            (at, n) = (end, n + 1)
        }
        let size = plain.prefix(8).reduce(0) { $0 << 8 | Int($1) }
        XCTAssertGreaterThan(size, 100)
        XCTAssertEqual(Data(plain[8..<12]), Data([0x28, 0xB5, 0x2F, 0xFD]), "a zstd file follows")
        XCTAssertTrue(plain.dropFirst(8 + size).allSatisfy { $0 == 0 })

        let sig = try open(Data(d[at..<(at + sealedSignature)]), key: key, aad: header, frame: .max - 1)
        let seeds = (hkdf(master, salt: id, info: label("locktight/sig/ml-dsa-87/v1")),
                     hkdf(master, salt: id, info: label("locktight/sig/ed25519/v1")))
        let context = label("locktight/catalog-signature/v1"), message = sha512(Data(d[..<at]))
        XCTAssertTrue(try bothSignaturesHold(sig, message: message, context: context, mldsaSeed: seeds.0, edSeed: seeds.1))
        XCTAssertFalse(try bothSignaturesHold(sig, message: sha512(message), context: context, mldsaSeed: seeds.0, edSeed: seeds.1))
    }

    // MARK: The backup

    func testBackupListOpensWithTheBackupKey() throws {
        struct Settings: Decodable { var backup_id: String; var sig_mldsa_seed, sig_ed_seed: Data }
        let f = try fixture().backup
        let key = try hybridKey(hkdf(hex(f.key_seed), salt: Data(), info: label("locktight/backup/kem-seed/v1")))
        let json = unpad(try open(key, file: try file("backup/" + f.settings_file), aad: label("locktight/backup/settings/v1")))
        let s = try JSONDecoder().decode(Settings.self, from: json)
        XCTAssertEqual(s.backup_id, f.id)

        let d = try file("backup/" + f.index_file)
        let envelope = Self.kemCipher + 32 + 32 + Self.tag
        let aad = label("locktight/backup/run-key/v1") + label(f.id) + bigEndian(f.version)
        let run = try open(key, file: d.prefix(envelope), aad: aad)
        XCTAssertEqual(run.count, 32)
        let indexKey = hkdf(run, salt: bigEndian(f.version), info: label("locktight/backup/index/v1"))
        let body = unpad(try open(Data(d.dropFirst(envelope)), key: indexKey, aad: aad))
        XCTAssertEqual(Data(body[Self.signatureSize..<(Self.signatureSize + 4)]), Data([0x28, 0xB5, 0x2F, 0xFD]), "a zstd file follows")
        let list = try unzstd(Data(body.dropFirst(Self.signatureSize)))
        let message = bigEndian(f.version) + label(f.id) + sha512(list)
        XCTAssertTrue(try bothSignaturesHold(Data(body.prefix(Self.signatureSize)), message: message,
                                             context: label("locktight/backup/index-signature/v1"),
                                             mldsaSeed: s.sig_mldsa_seed, edSeed: s.sig_ed_seed))
        XCTAssertFalse(try bothSignaturesHold(Data(body.prefix(Self.signatureSize)), message: message + Data([0]),
                                              context: label("locktight/backup/index-signature/v1"),
                                              mldsaSeed: s.sig_mldsa_seed, edSeed: s.sig_ed_seed))
    }

    /// macOS has no zstd for apps, so the unpacked list is kept next to the fixture.
    func unzstd(_ d: Data) throws -> Data {
        let list = try file("backup-index.json")
        XCTAssertLessThan(d.count, list.count)
        return list
    }
}
