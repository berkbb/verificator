// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// Mac App Store makbuzunun (`Contents/_MASReceipt/receipt`) varlık ve yapı özeti.
/// Kriptografik doğrulama, ağ erişimi veya App Store sorgusu yapılmaz; yalnızca bilgilendirme verisidir.
public struct AppStoreReceiptInfo: Sendable, Equatable, Codable {
    /// Paket köküne göre makbuz yolu.
    public static let relativeReceiptPath = "Contents/_MASReceipt/receipt"

    /// Makbuzun beklenen mutlak yolu.
    public let receiptPath: String
    /// Yolda normal bir dosya var mı.
    public let exists: Bool
    /// Bayt cinsinden boyut (yoksa 0).
    public let byteSize: Int64
    /// Başlık DER/BER kodlu bir PKCS#7 `signedData` kapsayıcısına benziyor mu (yalnızca ucuz başlık denetimi).
    public let looksLikePKCS7: Bool

    public init(receiptPath: String, exists: Bool, byteSize: Int64, looksLikePKCS7: Bool) {
        self.receiptPath = receiptPath
        self.exists = exists
        self.byteSize = byteSize
        self.looksLikePKCS7 = looksLikePKCS7
    }

    /// Bir uygulama paketinin Mac App Store makbuzunu salt-okunur olarak inceler.
    public static func inspect(bundleAt bundleURL: URL) -> AppStoreReceiptInfo {
        let receiptURL = bundleURL.appendingPathComponent(relativeReceiptPath)
        let attributes = try? FileManager.default.attributesOfItem(atPath: receiptURL.path)
        guard let attributes, attributes[.type] as? FileAttributeType == .typeRegular else {
            return AppStoreReceiptInfo(receiptPath: receiptURL.path, exists: false, byteSize: 0, looksLikePKCS7: false)
        }
        let size = (attributes[.size] as? NSNumber)?.int64Value ?? 0

        var header = Data()
        if let handle = try? FileHandle(forReadingFrom: receiptURL) {
            defer { try? handle.close() }
            header = (try? handle.read(upToCount: headerProbeLength)) ?? Data()
        }
        return AppStoreReceiptInfo(
            receiptPath: receiptURL.path,
            exists: true,
            byteSize: size,
            looksLikePKCS7: looksLikePKCS7Container(header: header, totalSize: size)
        )
    }

    private static let headerProbeLength = 32

    /// DER kodlu `1.2.840.113549.1.7.2` (pkcs7-signedData) nesne tanımlayıcısı.
    private static let signedDataOID: [UInt8] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]

    /// `SEQUENCE { OID signedData, … }` başlığını denetler. Belirli uzunluklu kodlamada bildirilen uzunluğun
    /// dosyaya sığması gerekir; belirsiz uzunluklu (BER `0x80`) kodlama da kabul edilir.
    internal static func looksLikePKCS7Container(header: Data, totalSize: Int64) -> Bool {
        let bytes = [UInt8](header)
        guard bytes.count >= 2, bytes[0] == 0x30 else { return false }

        var offset = 2
        let lengthByte = bytes[1]
        if lengthByte & 0x80 == 0 {
            guard Int64(lengthByte) + 2 <= totalSize else { return false }
        } else if lengthByte != 0x80 {
            let lengthOctets = Int(lengthByte & 0x7F)
            guard lengthOctets <= 4, bytes.count >= 2 + lengthOctets else { return false }
            var declared: Int64 = 0
            for octet in bytes[2..<(2 + lengthOctets)] {
                declared = (declared << 8) | Int64(octet)
            }
            offset += lengthOctets
            guard declared + Int64(offset) <= totalSize else { return false }
        }

        guard bytes.count >= offset + signedDataOID.count else { return false }
        return Array(bytes[offset..<(offset + signedDataOID.count)]) == signedDataOID
    }
}
