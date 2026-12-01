// SPDX-License-Identifier: GPL-3.0-only
// Ed25519 (EdDSA) signing for Verificator update DMGs.

import CryptoKit
import Foundation
import Security

let keychainService = "com.babadogantech.verificator.update-signing"
let keychainAccount = "ed25519-private-key"

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
    exit(1)
}

func keychainQuery() -> [String: Any] {
    [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: keychainService,
        kSecAttrAccount as String: keychainAccount,
    ]
}

func storedPrivateKey() -> Curve25519.Signing.PrivateKey? {
    var query = keychainQuery()
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = result as? Data else {
        fail("could not read signing key from keychain (\(status))")
    }
    guard let raw = Data(base64Encoded: data), let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else {
        fail("signing key in keychain is malformed")
    }
    return key
}

func requirePrivateKey() -> Curve25519.Signing.PrivateKey {
    guard let key = storedPrivateKey() else {
        fail("no signing key in keychain; run `generate` or `import` first")
    }
    return key
}

func store(_ key: Curve25519.Signing.PrivateKey) {
    var item = keychainQuery()
    item[kSecAttrLabel as String] = "Verificator update signing key (Ed25519)"
    item[kSecValueData as String] = Data(key.rawRepresentation.base64EncodedString().utf8)
    let status = SecItemAdd(item as CFDictionary, nil)
    guard status == errSecSuccess else {
        fail("could not store signing key in keychain (\(status))")
    }
}

func writeBackup(_ key: Curve25519.Signing.PrivateKey, to path: String) {
    let url = URL(fileURLWithPath: path)
    guard !FileManager.default.fileExists(atPath: url.path) else {
        fail("backup file already exists: \(path)")
    }
    do {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let created = FileManager.default.createFile(
            atPath: url.path,
            contents: Data((key.rawRepresentation.base64EncodedString() + "\n").utf8),
            attributes: [.posixPermissions: 0o600]
        )
        guard created else { fail("could not write backup file: \(path)") }
    } catch {
        fail("could not write backup file: \(error.localizedDescription)")
    }
}

func publicKeyString(_ key: Curve25519.Signing.PrivateKey) -> String {
    key.publicKey.rawRepresentation.base64EncodedString()
}

func readFile(_ path: String) -> Data {
    guard let data = FileManager.default.contents(atPath: path) else {
        fail("could not read \(path)")
    }
    return data
}

/// The message a release signature covers; must stay equal to `UpdateSignature.message` in the app.
func releaseMessage(version: String, file: String) -> Data {
    let digest = SHA256.hash(data: readFile(file)).map { String(format: "%02x", $0) }.joined()
    return Data("verificator-update-v1\n\(version)\n\(digest)\n".utf8)
}

var arguments = CommandLine.arguments.dropFirst()
guard let command = arguments.popFirst() else {
    fail("missing command (generate, import, public-key, sign, verify, sign-release, verify-release)")
}

switch (command, Array(arguments)) {
case ("generate", let args) where args.count == 1:
    guard storedPrivateKey() == nil else {
        fail("a signing key already exists in the keychain; refusing to overwrite it")
    }
    let key = Curve25519.Signing.PrivateKey()
    writeBackup(key, to: args[0])
    store(key)
    print(publicKeyString(key))

case ("import", let args) where args.count == 1:
    guard storedPrivateKey() == nil else {
        fail("a signing key already exists in the keychain; refusing to overwrite it")
    }
    let text = String(decoding: readFile(args[0]), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let raw = Data(base64Encoded: text), let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else {
        fail("backup file does not contain a valid Ed25519 private key")
    }
    store(key)
    print(publicKeyString(key))

case ("public-key", let args) where args.isEmpty:
    print(publicKeyString(requirePrivateKey()))

case ("sign-release", let args) where args.count == 2:
    let signature = try requirePrivateKey().signature(for: releaseMessage(version: args[0], file: args[1]))
    print(signature.base64EncodedString())

case ("verify-release", let args) where args.count == 4:
    guard
        let signature = Data(base64Encoded: args[2]),
        let publicKeyData = Data(base64Encoded: args[3]),
        let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData)
    else {
        fail("malformed signature or public key")
    }
    guard publicKey.isValidSignature(signature, for: releaseMessage(version: args[0], file: args[1])) else {
        fail("release signature is NOT valid for \(args[1]) as version \(args[0])")
    }
    print("release signature OK")

case ("sign", let args) where args.count == 1:
    let signature = try requirePrivateKey().signature(for: readFile(args[0]))
    print(signature.base64EncodedString())

case ("verify", let args) where args.count == 3:
    guard
        let signature = Data(base64Encoded: args[1]),
        let publicKeyData = Data(base64Encoded: args[2]),
        let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData)
    else {
        fail("malformed signature or public key")
    }
    guard publicKey.isValidSignature(signature, for: readFile(args[0])) else {
        fail("signature is NOT valid for \(args[0])")
    }
    print("signature OK")

default:
    fail("invalid command or arguments; see the header of \(#file) for usage")
}
