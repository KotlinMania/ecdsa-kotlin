#if canImport(Testing)
import Testing
import Ecdsa

@Suite("Ecdsa Swift Export Tests")
struct EcdsaExportTests {
    @Test("Ecdsa RecoveryId exports cleanly to Swift")
    func testRecoveryIdSwiftExport() throws {
        let recId = Ecdsa.recovery.RecoveryId.Companion.shared.new(isYOdd: true, isXReduced: false)
        #expect(recId.isYOdd())
        #expect(!recId.isXReduced())
        #expect(recId.toByte() == 1)
        #expect(Ecdsa.recovery.RecoveryId.Companion.shared.fromByte(byte: 4) == nil)
    }
}
#elseif canImport(XCTest)
import XCTest
import Ecdsa

final class EcdsaExportTests: XCTestCase {
    func testRecoveryIdSwiftExport() throws {
        let recId = Ecdsa.recovery.RecoveryId.Companion.shared.new(isYOdd: true, isXReduced: false)
        XCTAssertTrue(recId.isYOdd())
        XCTAssertFalse(recId.isXReduced())
        XCTAssertEqual(recId.toByte(), 1)
        XCTAssertNil(Ecdsa.recovery.RecoveryId.Companion.shared.fromByte(byte: 4))
    }
}
#endif
