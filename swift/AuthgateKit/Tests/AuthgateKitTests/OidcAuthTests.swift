import AuthenticationServices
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

    @Test("OidcClient attaches non-empty User-Agent to token and revoke requests")
    func oidcClientSendsUserAgent() async throws {
        let userAgents = RequestUserAgents()
        let client = OidcClient(settings: Self.settings) { req in
            await userAgents.record(req.url?.path ?? "", req.value(forHTTPHeaderField: "User-Agent"))
            if req.url?.path.hasSuffix("/oidc/token/revoke") == true {
                return (Data(), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
            }
            return Self.tokenResponse(["access_token": "a1", "expires_in": 600, "refresh_token": "r1"])
        }
        _ = try await client.refresh("r0")
        await client.revoke("r1")

        let recorded = await userAgents.entries
        #expect(recorded.count == 2)
        for (_, ua) in recorded {
            #expect(ua?.isEmpty == false)
        }
    }

    @Test("Native passkey challenge + authorize happy path exchanges S256 code and sends User-Agent")
    func passkeyHappyPath() async throws {
        let requests = RecordedRequests()
        let challengeBytes = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0xFF, 0xFE])
        let challengeB64Url = OidcPkce.base64Url(challengeBytes)
        let credId = OidcPkce.base64Url(Data([0xAA, 0xBB, 0xCC, 0xDD]))
        let authData = OidcPkce.base64Url(Data([0x10, 0x20, 0x30]))
        let clientData = OidcPkce.base64Url(Data(#"{"type":"webauthn.get"}"#.utf8))
        let signature = OidcPkce.base64Url(Data([0x99, 0x88, 0x77]))
        let userHandle = OidcPkce.base64Url(Data([0x42, 0x43]))

        let issuerNoTrailingSlash = OidcSettings(
            issuer: URL(string: "https://auth.example.test/auth/v1")!,
            clientId: "flightdeck-ipad",
            redirectUri: URL(string: "flightdeck://oauth/callback")!
        )
        let passkeyClient = OidcPasskeyClient(settings: issuerNoTrailingSlash) { req in
            await requests.record(req)
            let path = req.url?.path ?? ""
            if path == "/auth/v1/oidc/passkey/challenge" {
                let json: [String: Any] = [
                    "auth_session": "sess-123",
                    "public_key": [
                        "challenge": challengeB64Url,
                        "rpId": "auth.example.test",
                        "allowCredentials": [
                            ["id": credId, "type": "public-key"],
                        ],
                        "userVerification": "required",
                    ],
                ]
                return (try! JSONSerialization.data(withJSONObject: json), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
            }
            if path == "/auth/v1/oidc/passkey/authorize" {
                let bodyObj = try! JSONSerialization.jsonObject(with: req.httpBody ?? Data()) as! [String: Any]
                let state = bodyObj["state"] as! String
                return (
                    try! JSONSerialization.data(withJSONObject: [
                        "authorization_code": "pk-code-1",
                        "state": state,
                    ]),
                    HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                )
            }
            if path == "/auth/v1/oidc/token" {
                return Self.tokenResponse([
                    "access_token": "native-access",
                    "expires_in": 900,
                    "refresh_token": "native-refresh",
                    "id_token": "native-id",
                ])
            }
            Issue.record("Unexpected path: \(path)")
            return (Data(), HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!)
        }

        let result = try await passkeyClient.signIn { challenge in
            #expect(challenge.authSession == "sess-123")
            #expect(challenge.rpId == "auth.example.test")
            #expect(challenge.challenge == challengeB64Url)
            #expect(OidcPkce.base64UrlDecode(challenge.challenge) == challengeBytes)
            #expect(challenge.allowCredentials == [OidcPasskeyAllowCredential(id: credId, type: "public-key")])
            #expect(challenge.userVerification == "required")
            return OidcPasskeyAssertion(
                credentialId: credId,
                authenticatorData: authData,
                clientDataJSON: clientData,
                signature: signature,
                userHandle: userHandle
            )
        }

        guard case let .signedIn(tokens) = result else {
            Issue.record("Expected .signedIn, got \(result)")
            return
        }
        #expect(tokens.accessToken == "native-access")
        #expect(tokens.refreshToken == "native-refresh")
        #expect(tokens.idToken == "native-id")

        let all = await requests.all
        #expect(all.count == 3)
        #expect(all.map { $0.url?.absoluteString } == [
            "https://auth.example.test/auth/v1/oidc/passkey/challenge",
            "https://auth.example.test/auth/v1/oidc/passkey/authorize",
            "https://auth.example.test/auth/v1/oidc/token",
        ])
        for req in all {
            let ua = req.value(forHTTPHeaderField: "User-Agent") ?? ""
            #expect(!ua.isEmpty)
        }

        let challengeBody = try #require(JSONSerialization.jsonObject(with: all[0].httpBody ?? Data()) as? [String: Any])
        #expect(challengeBody["client_id"] as? String == "flightdeck-ipad")

        let authorizeBody = try #require(JSONSerialization.jsonObject(with: all[1].httpBody ?? Data()) as? [String: Any])
        #expect(authorizeBody["auth_session"] as? String == "sess-123")
        #expect(authorizeBody["client_id"] as? String == "flightdeck-ipad")
        #expect(authorizeBody["redirect_uri"] as? String == "flightdeck://oauth/callback")
        #expect(authorizeBody["code_challenge_method"] as? String == "S256")
        #expect(authorizeBody["scope"] as? String == "openid email")
        let sentChallenge = try #require(authorizeBody["code_challenge"] as? String)
        let sentCred = try #require(authorizeBody["credential"] as? [String: Any])
        #expect(sentCred["id"] as? String == credId)
        #expect(sentCred["rawId"] as? String == credId)
        #expect(sentCred["type"] as? String == "public-key")
        let sentResponse = try #require(sentCred["response"] as? [String: Any])
        for field in [sentCred["id"] as? String, sentResponse["authenticatorData"] as? String, sentResponse["clientDataJSON"] as? String, sentResponse["signature"] as? String, sentResponse["userHandle"] as? String] {
            let value = try #require(field)
            #expect(!value.contains("=") && !value.contains("+") && !value.contains("/"))
        }

        let tokenBodyStr = String(data: all[2].httpBody ?? Data(), encoding: .utf8) ?? ""
        let tokenParams = Dictionary(
            uniqueKeysWithValues: tokenBodyStr.split(separator: "&").compactMap { pair -> (String, String)? in
                let parts = pair.split(separator: "=", maxSplits: 1)
                guard parts.count == 2 else { return nil }
                return (String(parts[0]), String(parts[1]).removingPercentEncoding ?? String(parts[1]))
            }
        )
        #expect(tokenParams["grant_type"] == "authorization_code")
        #expect(tokenParams["code"] == "pk-code-1")
        let verifier = try #require(tokenParams["code_verifier"])
        #expect(OidcPkce.challenge(for: verifier) == sentChallenge)
    }

    @Test("Authorize returning redirect_to_web falls back cleanly to web")
    func passkeyAuthorizeRedirectToWebFallback() async throws {
        let client = OidcPasskeyClient(settings: Self.settings) { req in
            if req.url?.path == "/auth/v1/oidc/passkey/challenge" {
                let json: [String: Any] = [
                    "auth_session": "sess-456",
                    "public_key": [
                        "challenge": OidcPkce.base64Url(Data([1, 2, 3])),
                        "rpId": "auth.example.test",
                    ],
                ]
                return (try! JSONSerialization.data(withJSONObject: json), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
            }
            if req.url?.path == "/auth/v1/oidc/passkey/authorize" {
                let json: [String: Any] = ["redirect_to_web": "https://auth.example.test/auth/v1/oidc/authorize"]
                return (try! JSONSerialization.data(withJSONObject: json), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
            }
            Issue.record("Token endpoint should not be called on redirect_to_web")
            return (Data(), HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!)
        }

        let result = try await client.signIn { _ in
            OidcPasskeyAssertion(
                credentialId: "Y3JlZA",
                authenticatorData: "YXV0aA",
                clientDataJSON: "Y2xpZW50",
                signature: "c2ln"
            )
        }
        #expect(result == .fallbackToWeb)
    }

    @Test("Challenge HTTP 404 / 501 / redirect_to_web and non-canceled ASAuthorizationError fall back to web")
    func passkeyChallengeFallbacks() async throws {
        for status in [404, 405, 501] {
            let client = OidcPasskeyClient(settings: Self.settings) { req in
                (Data("{}".utf8), HTTPURLResponse(url: req.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
            }
            let result = try await client.signIn { _ in
                Issue.record("Assertion should not run when challenge returns \(status)")
                throw ASAuthorizationError(.canceled)
            }
            #expect(result == .fallbackToWeb)
        }

        let redirectBoolClient = OidcPasskeyClient(settings: Self.settings) { req in
            let data = try! JSONSerialization.data(withJSONObject: ["redirect_to_web": true])
            return (data, HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }
        #expect(try await redirectBoolClient.signIn { _ in throw ASAuthorizationError(.canceled) } == .fallbackToWeb)

        let challengeClient = OidcPasskeyClient(settings: Self.settings) { req in
            let json: [String: Any] = [
                "auth_session": "sess-789",
                "public_key": [
                    "challenge": "AQID==",
                    "rp_id": "auth.example.test",
                ],
            ]
            return (try! JSONSerialization.data(withJSONObject: json), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }
        #expect(try await challengeClient.signIn { _ in throw ASAuthorizationError(.failed) } == .fallbackToWeb)

        await #expect(throws: ASAuthorizationError.self) {
            _ = try await challengeClient.signIn { _ in throw ASAuthorizationError(.canceled) }
        }
    }
}

private actor RequestUserAgents {
    var entries: [(String, String?)] = []
    func record(_ path: String, _ ua: String?) {
        entries.append((path, ua))
    }
}

private actor RecordedRequests {
    var all: [URLRequest] = []
    func record(_ request: URLRequest) {
        all.append(request)
    }
}
