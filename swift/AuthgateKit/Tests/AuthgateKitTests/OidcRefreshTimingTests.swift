import Foundation
import Testing
@testable import AuthgateKit

/// When a session sends its refresh token, and which answers end the session.
///
/// The server's clock runs an hour ahead of the device in these tests: only the time between issue and
/// first use counts, never the absolute time in the token.
@Suite("OIDC refresh timing")
struct OidcRefreshTimingTests {
    private static let settings = OidcSettings(
        issuer: URL(string: "https://auth.example.test/auth/v1/")!,
        clientId: "flightdeck-ipad",
        redirectUri: URL(string: "flightdeck://oauth/callback")!
    )
    private static let signIn = Date(timeIntervalSince1970: 1_800_000_000)
    /// The times of auth-staging: an access token for 600 s, a refresh token valid after 420 s.
    private static let lifetime: TimeInterval = 600
    private static let wait: TimeInterval = 420

    /// Records what reaches the token endpoint.
    private actor TokenEndpoint {
        private(set) var refreshes = 0
        private let status: Int
        init(status: Int = 200) { self.status = status }

        func answer(_ request: URLRequest) throws -> (Data, URLResponse) {
            let url = try #require(request.url)
            var code = 200
            var body: [String: Any] = [:]
            if url.path.hasSuffix("/oidc/token") {
                refreshes += 1
                code = status
                body = status == 200
                    ? [
                        "access_token": "a\(refreshes)", "expires_in": OidcRefreshTimingTests.lifetime,
                        "refresh_token": try OidcRefreshTimingTests.refreshToken("r\(refreshes)"),
                    ]
                    : ["error": "refused"]
            }
            let response = try #require(HTTPURLResponse(url: url, statusCode: code, httpVersion: nil, headerFields: nil))
            return (try JSONSerialization.data(withJSONObject: body), response)
        }
    }

    private final class Store: OidcRefreshTokenStore, OidcTokenSnapshotStore, @unchecked Sendable {
        private let lock = NSLock()
        private var token: String?
        private var snapshot: OidcTokenSnapshot?
        func load() -> String? { lock.withLock { token } }
        func save(_ token: String?) { lock.withLock { self.token = token } }
        func loadSnapshot() -> OidcTokenSnapshot? { lock.withLock { snapshot } }
        func saveSnapshot(_ snapshot: OidcTokenSnapshot?) { lock.withLock { self.snapshot = snapshot } }
    }

    private static func refreshToken(_ id: String) throws -> String {
        let issued = signIn.timeIntervalSince1970 + 3600
        let claims = try JSONSerialization.data(withJSONObject: ["jti": id, "iat": issued, "nbf": issued + wait])
        return "e30.\(OidcPkce.base64Url(claims)).c2ln"
    }

    private static func client(_ endpoint: TokenEndpoint) -> OidcClient {
        OidcClient(settings: settings) { try await endpoint.answer($0) }
    }

    private static func signedInSession(_ endpoint: TokenEndpoint, store: Store = Store()) async throws -> OidcSession {
        let session = OidcSession(client: client(endpoint), store: store)
        await session.signedIn(with: OidcTokens(
            accessToken: "a0", accessTokenExpiry: signIn.addingTimeInterval(lifetime),
            refreshToken: try refreshToken("r0"), idToken: nil
        ), now: signIn)
        return session
    }

    @Test("A 401 soon after sign-in does not send the refresh token before it is valid")
    func rejectedAccessTokenWaits() async throws {
        let endpoint = TokenEndpoint()
        let session = try await Self.signedInSession(endpoint)
        await session.invalidateAccessToken()

        #expect(try await session.accessToken(now: Self.signIn.addingTimeInterval(1)) == "a0")
        #expect(try await session.accessToken(now: Self.signIn.addingTimeInterval(Self.wait - 1), force: true) == "a0")
        #expect(await endpoint.refreshes == 0)

        #expect(try await session.accessToken(now: Self.signIn.addingTimeInterval(Self.wait)) == "a1")
        #expect(await endpoint.refreshes == 1)
    }

    @Test("The wait goes on after the app was started again")
    func waitSurvivesRestart() async throws {
        let endpoint = TokenEndpoint()
        let store = Store()
        await (try Self.signedInSession(endpoint, store: store)).invalidateAccessToken()

        let restarted = OidcSession(client: Self.client(endpoint), store: store)
        #expect(try await restarted.accessToken(now: Self.signIn.addingTimeInterval(1)) == "a0")
        #expect(await endpoint.refreshes == 0)
        #expect(try await restarted.accessToken(now: Self.signIn.addingTimeInterval(Self.wait)) == "a1")
    }

    @Test("A late 401 for the previous access token does not use up the new refresh token")
    func lateRejectionAfterRefresh() async throws {
        let endpoint = TokenEndpoint()
        let session = try await Self.signedInSession(endpoint)
        let nearExpiry = Self.signIn.addingTimeInterval(Self.lifetime - 30)
        #expect(try await session.accessToken(now: nearExpiry) == "a1")

        await session.invalidateAccessToken()
        #expect(try await session.accessToken(now: nearExpiry.addingTimeInterval(5)) == "a1")
        #expect(await endpoint.refreshes == 1)
    }

    @Test("A clock that was set back does not hold the refresh back")
    func clockSetBack() async throws {
        let endpoint = TokenEndpoint()
        let session = try await Self.signedInSession(endpoint)
        await session.invalidateAccessToken()
        #expect(try await session.accessToken(now: Self.signIn.addingTimeInterval(-3600)) == "a1")
    }

    @Test("A refresh that is refused for now keeps the session", arguments: [408, 425, 429, 500, 503])
    func temporaryRefusal(status: Int) async throws {
        let session = try await Self.signedInSession(TokenEndpoint(status: status))
        await #expect(throws: OidcError.tokenEndpoint(status: status, message: "refused")) {
            try await session.accessToken(now: Self.signIn.addingTimeInterval(Self.lifetime))
        }
        #expect(session.isSignedIn)
    }

    @Test("A refresh token that the server refuses for good ends the session", arguments: [400, 401, 403])
    func deadRefreshToken(status: Int) async throws {
        let session = try await Self.signedInSession(TokenEndpoint(status: status))
        await #expect(throws: OidcError.notSignedIn) {
            try await session.accessToken(now: Self.signIn.addingTimeInterval(Self.lifetime))
        }
        #expect(!session.isSignedIn)
    }

    @Test("Only a JWT with both times names a wait")
    func waitOfRefreshToken() throws {
        #expect(OidcRefreshWindow.wait(of: try Self.refreshToken("r0")) == Self.wait)
        #expect(OidcRefreshWindow.wait(of: "opaque-token") == nil)
        #expect(OidcRefreshWindow.wait(of: "e30.e30.c2ln") == nil)
        #expect(OidcRefreshWindow.wait(of: "e30..c2ln") == nil)
    }
}
