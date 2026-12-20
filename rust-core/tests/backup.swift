// Independent MIG1 interoperability test for the Android Rust document API.
import CommonCrypto
import CryptoKit
import Foundation

@main
struct BackupSmoke {
    static func main() throws {
        let password = "example-pass-测试"
        let doc = #"{"version":1,"rules":"MATCH,REJECT","profile":{"version":1},"shareLinks":"trojan://fixture@127.0.0.1:443#local"}"#
        guard let raw = ar_document("export",doc,"rule",password,"{}","fixture") else { fatalError("export failed") }
        defer { ar_string_free(raw) }
        var envelope = try JSONSerialization.jsonObject(with: Data(bytes: raw, count: strlen(raw))) as! [String: Any]
        let rounds = envelope["rounds"] as! Int
        let salt = Data(base64Encoded: envelope["salt"] as! String)!
        let bytes = Data(base64Encoded: envelope["sealed"] as! String)!
        let aad = Data("approute-configuration-encrypted|1|pbkdf2-sha256|\(rounds)|".utf8) + salt
        var derived = [UInt8](repeating: 0, count: 32)
        let status = password.withCString { secret in
            salt.withUnsafeBytes { input in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), secret, password.utf8.count,
                    input.bindMemory(to: UInt8.self).baseAddress, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds), &derived, 32)
            }
        }
        precondition(status == kCCSuccess && rounds == 600_000)
        let key = SymmetricKey(data: derived)
        let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: bytes), using: key, authenticating: aad)
        let data = try JSONSerialization.jsonObject(with: plain) as! [String: Any]
        precondition(data["shareLinks"] as? String == "trojan://fixture@127.0.0.1:443#local")
        precondition(data["includesSecrets"] as? Bool == true)
        let sealed = try AES.GCM.seal(plain, using: key, authenticating: aad)
        envelope["sealed"] = sealed.combined!.base64EncodedString()
        let input = String(decoding: try JSONSerialization.data(withJSONObject: envelope), as: UTF8.self)
        guard let read = ar_document("inspect","",input,password,"","") else { fatalError("restore failed") }
        defer { ar_string_free(read) }
        let result = try JSONSerialization.jsonObject(with: Data(bytes: read, count: strlen(read))) as! [String: Any]
        let summary = result["summary"] as! [String: Any]
        precondition(summary["nodes"] as? Int == 1 && summary["secrets"] as? Bool == true)
        print("MIG1 backup round trip passed via Rust and CryptoKit")
    }
}
