import Foundation

enum ReceiptCache {
    static func save(_ receipt: Data, id: String) throws {
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        try receipt.write(to: dir.appendingPathComponent("receipt-\(id).json"), options: .noFileProtection)
    }
}
