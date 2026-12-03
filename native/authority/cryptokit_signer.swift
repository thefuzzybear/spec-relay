import CryptoKit
import Foundation

// Private input is read from stdin and is never written to a file or argument.
struct Request: Decodable {
    let version: Int
    let operation: String
    let key: String
    let message: String
    let signature: String?
}

struct Response: Encodable {
    let version: Int
    let signature: String?
    let valid: Bool?
}

func run() throws {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard input.count <= 4 * 1024 * 1024 else { throw Failure.invalid }
    let request = try JSONDecoder().decode(Request.self, from: input)
    guard request.version == 1,
          let key = Data(base64Encoded: request.key), key.count == 32,
          let message = Data(base64Encoded: request.message), message.count <= 2 * 1024 * 1024
    else { throw Failure.invalid }
    let response: Response
    switch request.operation {
    case "sign":
        guard request.signature == nil else { throw Failure.invalid }
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: key)
        response = Response(version: 1, signature: try privateKey.signature(for: message).base64EncodedString(), valid: nil)
    case "verify":
        guard let text = request.signature, let signature = Data(base64Encoded: text), signature.count == 64
        else { throw Failure.invalid }
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: key)
        response = Response(version: 1, signature: nil, valid: publicKey.isValidSignature(signature, for: message))
    default:
        throw Failure.invalid
    }
    FileHandle.standardOutput.write(try JSONEncoder().encode(response))
}

enum Failure: Error { case invalid }

do {
    try run()
} catch {
    exit(1)
}
