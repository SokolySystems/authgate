import Foundation
import Testing
@testable import AuthgateKit

/// OIDC sign-in pieces , against a fake token endpoint.
@Suite("OIDC auth")
struct OidcAuthTests {
    private static let settings = OidcSettings(
        issuer: URL(string: "https://auth.example.test/auth/v1/")!,
        clientId: "flightdeck-ipad",
        redirectUri: URL(string: "flightdeck://oauth/callback")!
    )

    final class MemoryStore: OidcRefreshTokenStore, @unchecked Sendable {
        var token: String?
        init(_ t: String? = nil) { token = t }
        func load() -> String? { token }
        func save(_ token: String?) { self.token = token }
    }

    actor Counter {
        var n = 0
        func bump() -> Int { n += 1; return n }
    }

    private static func tokenResponse(_ body: [String: Any], status: Int = 200) -> (Data, URLResponse) {
        let data = try! JSONSerialization.data(withJSONObject: body)
        let resp = HTTPURLResponse(url: settings.tokenEndpoint, statusCode: status, httpVersion: nil, headerFields: nil)!
        return (data, resp)
    }

    @Test("Authorize URL carries PKCE S256, state, nonce and the registered redirect")
    func authorizeUrl() throws {
        let req = OidcClient(settings: Self.settings).makeAuthorizationRequest()
        let items = Dictionary(uniqueKeysWithValues: (URLComponents(url: req.url, resolvingAgainstBaseURL: false)?.queryItems ?? []).map { ($0.name, $0.value ?? "") })
        #expect(req.url.path == "/auth/v1/oidc/authorize")
        #expect(items["code_challenge_method"] == "S256")
        #expect(items["code_challenge"] == OidcPkce.challenge(for: req.codeVerifier))
        #expect(items["redirect_uri"] == "flightdeck://oauth/callback")
        #expect(items["state"] == req.state && items["nonce"] == req.nonce)
        // RFC 7636 test vector.
        #expect(OidcPkce.challenge(for: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test("Callback: state must match; errors and missing code are reported")
    func callback() throws {
        let client = OidcClient(settings: Self.settings)
        let req = client.makeAuthorizationRequest()
        #expect(try client.code(from: URL(string: "flightdeck://oauth/callback?code=abc&state=\(req.state)")!, for: req) == "abc")
        #expect(throws: OidcError.stateMismatch) { try client.code(from: URL(string: "flightdeck://oauth/callback?code=abc&state=x")!, for: req) }
        #expect(throws: OidcError.callbackError("denied")) { try client.code(from: URL(string: "flightdeck://oauth/callback?error=access_denied&error_description=denied")!, for: req) }
    }

    @Test("Session refreshes only near expiry, once for concurrent callers, and keeps the rotated token")
    func refresh() async throws {
        let calls = Counter()
        let client = OidcClient(settings: Self.settings) { req in
            let n = await calls.bump()
            #expect(String(data: req.httpBody ?? Data(), encoding: .utf8)?.contains("grant_type=refresh_token") == true)
            try await Task.sleep(nanoseconds: 50_000_000)
            return Self.tokenResponse(["access_token": "a\(n)", "expires_in": 600, "refresh_token": "r\(n)"])
        }
        let store = MemoryStore("r0")
        let session = OidcSession(client: client, store: store)
        async let t1 = session.accessToken()
        async let t2 = session.accessToken()
        let (a, b) = try await (t1, t2)
        #expect(a == "a1" && b == "a1")
        #expect(await calls.n == 1)
        #expect(store.token == "r1")
        #expect(try await session.accessToken() == "a1")
        await session.invalidateAccessToken()
        #expect(try await session.accessToken() == "a2")
    }

    @Test("Signing out during a refresh keeps the user signed out")
    func signOutDuringRefresh() async throws {
        let client = OidcClient(settings: Self.settings) { _ in
            try await Task.sleep(nanoseconds: 100_000_000)
            return Self.tokenResponse(["access_token": "a1", "expires_in": 600, "refresh_token": "r1"])
        }
        let store = MemoryStore("r0")
        let session = OidcSession(client: client, store: store)
        let pending = Task { try await session.accessToken() }
        try await Task.sleep(nanoseconds: 20_000_000)
        await session.signOut()
        await #expect(throws: OidcError.notSignedIn) { try await pending.value }
        #expect(store.token == nil)
        #expect(!session.isSignedIn)
    }

    @Test("A rejected refresh token signs the user out")
    func deadRefreshToken() async {
        let client = OidcClient(settings: Self.settings) { _ in Self.tokenResponse(["error": "invalid_grant"], status: 400) }
        let store = MemoryStore("r0")
        let session = OidcSession(client: client, store: store)
        await #expect(throws: OidcError.notSignedIn) { try await session.accessToken() }
        #expect(store.token == nil)
    }

    final class SnapshotMemoryStore: OidcRefreshTokenStore, OidcTokenSnapshotStore, @unchecked Sendable {
        var token: String?
        var snapshot: OidcTokenSnapshot?
        func load() -> String? { token }
        func save(_ token: String?) {
            self.token = token
            if token == nil { snapshot = nil }
        }
        func loadSnapshot() -> OidcTokenSnapshot? { snapshot }
        func saveSnapshot(_ snapshot: OidcTokenSnapshot?) { self.snapshot = snapshot }
    }

    @Test("Cold restart reuses unexpired access token snapshot without hitting refresh_token")
    func coldRestartReusesAccessTokenSnapshot() async throws {
        let refreshCalls = Counter()
        let revokePaths = Counter()
        let store = SnapshotMemoryStore()
        let client = OidcClient(settings: Self.settings) { req in
            if req.url?.path.hasSuffix("/oidc/token/revoke") == true {
                _ = await revokePaths.bump()
                return (Data(), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
            }
            _ = await refreshCalls.bump()
            return Self.tokenResponse(["access_token": "refreshed", "expires_in": 600, "refresh_token": "r2"])
        }

        let firstSession = OidcSession(client: client, store: store)
        await firstSession.signedIn(with: OidcTokens(
            accessToken: "persisted-a0",
            accessTokenExpiry: Date().addingTimeInterval(600),
            refreshToken: "r0",
            idToken: "id0"
        ))
        #expect(store.snapshot?.accessToken == "persisted-a0")

        // Simulate app relaunch with a fresh OidcSession backed by the same Keychain store.
        let relaunched = OidcSession(client: client, store: store)
        #expect(relaunched.isSignedIn)
        let reused = try await relaunched.accessToken()
        #expect(reused == "persisted-a0")
        #expect(await refreshCalls.n == 0)

        // Signing out clears both refresh token & snapshot and fires revocation.
        await relaunched.signOut()
        #expect(!relaunched.isSignedIn)
        #expect(store.token == nil)
        #expect(store.snapshot == nil)
        try await Task.sleep(nanoseconds: 50_000_000)
        #expect(await revokePaths.n == 1)
    }

    @Test("Rauthy JSON message field and prompt/extraQueryItems are preserved")
    func rauthyMessageAndAuthorizeExtras() async throws {
        let req = OidcClient(settings: Self.settings).makeAuthorizationRequest(
            prompt: "login",
            extraQueryItems: [URLQueryItem(name: "passkey", value: "auto")]
        )
        let items = Dictionary(
            uniqueKeysWithValues: (URLComponents(url: req.url, resolvingAgainstBaseURL: false)?.queryItems ?? [])
                .map { ($0.name, $0.value ?? "") }
        )
        #expect(items["prompt"] == "login")
        #expect(items["passkey"] == "auto")

        let client = OidcClient(settings: Self.settings) { _ in
            Self.tokenResponse(["error": "invalid_grant", "message": "JwtTokenNotValidYet"], status: 400)
        }
        await #expect(throws: OidcError.tokenEndpoint(status: 400, message: "JwtTokenNotValidYet")) {
            try await client.refresh("r0")
        }
    }
}
