import Foundation
import Security

enum DynamicSignature {
    static func check(_ code: SecCode, requirement expression: String) -> OSStatus {
        var requirement: SecRequirement?
        let status = SecRequirementCreateWithString(expression as CFString, [], &requirement)
        guard status == errSecSuccess else { return status }
        guard let requirement else { return errSecParam }
        // The static validation flags are invalid for a running guest (errSecCSInvalidFlags).
        return SecCodeCheckValidity(code, [], requirement)
    }
}
