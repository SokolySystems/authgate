import CryptoKit
import Foundation
import Security

/// OIDC sign-in for a native iOS app: authorization code + PKCE S256 against an identity provider
/// (our Rauthy), refresh token in the Keychain (this device only), access token in memory. The
/// browser step (`ASWebAuthenticationSession`) is `AuthgateWebSignIn`; this file builds the
/// authorize URL, exchanges the code and keeps the tokens fresh.
public struct OidcSettings: Equatable, Sendable {
    /// Issuer as in the discovery document (Rauthy: `https://<auth-domain>/auth/v1/`, trailing `/`).
    public let issuer: URL
    public let clientId: String
    /// `flightdeck://oauth/callback`; must be registered on the Rauthy client.
    public let redirectUri: URL
    public let scopes: [String]

    public init(issuer: URL, clientId: String, redirectUri: URL, scopes: [String] = ["openid", "email"]) {
        self.issuer = issuer
        self.clientId = clientId
        self.redirectUri = redirectUri
        self.scopes = scopes
    }

    /// Rauthy's endpoints under the issuer (`…/oidc/authorize`, `…/oidc/token`, `…/oidc/token/revoke`, `…/oidc/logout`).
    /// Read from the discovery document in production; these are its documented paths.
    var authorizeEndpoint: URL { issuer.appendingPathComponent("oidc/authorize") }
    var tokenEndpoint: URL { issuer.appendingPathComponent("oidc/token") }
    var revocationEndpoint: URL { issuer.appendingPathComponent("oidc/token/revoke") }
    var passkeyChallengeEndpoint: URL { issuer.appendingPathComponent("oidc/passkey/challenge") }
    var passkeyAuthorizeEndpoint: URL { issuer.appendingPathComponent("oidc/passkey/authorize") }
}

/// One sign-in attempt: the PKCE verifier and the `state` / `nonce` to check on return.
public struct OidcAuthorizationRequest: Equatable, Sendable {
    public let url: URL
    public let state: String
    public let codeVerifier: String
    public let nonce: String
}

public enum OidcError: Error, LocalizedError, Equatable, Sendable {
    case notSignedIn
    case stateMismatch
    case callbackError(String)
    case missingCode
    case tokenEndpoint(status: Int, message: String)
    case badTokenResponse

    public var errorDescription: String? {
        switch self {
        case .notSignedIn: "Not signed in."
        case .stateMismatch: "Sign-in was interrupted (state mismatch). Try again."
        case let .callbackError(e): "Sign-in failed: \(e)"
        case .missingCode: "Sign-in returned no authorization code."
        case let .tokenEndpoint(status, message): "Sign-in server error \(status): \(message)"
        case .badTokenResponse: "Sign-in server returned an unexpected response."
        }
    }
}

/// Tokens as returned by the token endpoint.
public struct OidcTokens: Equatable, Sendable {
    public let accessToken: String
    public let accessTokenExpiry: Date
    public let refreshToken: String?
    public let idToken: String?

    public init(accessToken: String, accessTokenExpiry: Date, refreshToken: String?, idToken: String?) {
        self.accessToken = accessToken
        self.accessTokenExpiry = accessTokenExpiry
        self.refreshToken = refreshToken
        self.idToken = idToken
    }
}

/// Serializable token snapshot persisted across cold launches so an unexpired access token can
/// still be used without prematurely invoking a refresh token restricted by Rauthy's `nbf`.
public struct OidcTokenSnapshot: Codable, Equatable, Sendable {
    public let accessToken: String
    public let accessTokenExpiry: Date
    public let refreshToken: String?
    public let idToken: String?
    /// When the tokens arrived, by the clock of this device.
    public let receivedAt: Date?

    public init(
        accessToken: String, accessTokenExpiry: Date, refreshToken: String?, idToken: String?, receivedAt: Date? = nil
    ) {
        self.accessToken = accessToken
        self.accessTokenExpiry = accessTokenExpiry
        self.refreshToken = refreshToken
        self.idToken = idToken
        self.receivedAt = receivedAt
    }

    init(_ tokens: OidcTokens, receivedAt: Date?) {
        self.init(
            accessToken: tokens.accessToken,
            accessTokenExpiry: tokens.accessTokenExpiry,
            refreshToken: tokens.refreshToken,
            idToken: tokens.idToken,
            receivedAt: receivedAt
        )
    }

    var tokens: OidcTokens {
        OidcTokens(
            accessToken: accessToken,
            accessTokenExpiry: accessTokenExpiry,
            refreshToken: refreshToken,
            idToken: idToken
        )
    }
}

enum OidcPkce {
    static func randomUrlSafe(_ bytes: Int = 32) -> String {
        var data = Data(count: bytes)
        _ = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, bytes, $0.baseAddress!) }
        return base64Url(data)
    }

    static func challenge(for verifier: String) -> String {
        base64Url(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    static func base64Url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func base64UrlDecode(_ string: String) -> Data? {
        var s = string
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem == 1 { return nil }
        if rem > 0 {
            s += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: s)
    }
}

/// The part of a refresh token that says when it may be used for the first time.
enum OidcRefreshWindow {
    /// Seconds between issue and first use (`nbf` - `iat`), or nil for a token that is not a JWT or names
    /// no such time. The difference holds on a device whose clock is wrong; `nbf` alone does not.
    static func wait(of refreshToken: String) -> TimeInterval? {
        let parts = refreshToken.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let payload = OidcPkce.base64UrlDecode(String(parts[1])),
              let claims = try? JSONDecoder().decode(Claims.self, from: payload)
        else { return nil }
        return claims.nbf - claims.iat
    }

    private struct Claims: Decodable {
        let nbf: TimeInterval
        let iat: TimeInterval
    }
}

/// Builds sign-in requests and talks to the token endpoint. Stateless; `OidcSession` keeps tokens.
public struct OidcClient: Sendable {
    public static let defaultUserAgent = "AuthgateKit/1.0 (Apple; OIDC)"

    public let settings: OidcSettings
    private let http: @Sendable (URLRequest) async throws -> (Data, URLResponse)

    public init(
        settings: OidcSettings,
        http: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse) = { try await URLSession.shared.data(for: $0) }
    ) {
        self.settings = settings
        self.http = http
    }

    public func makeAuthorizationRequest(
        prompt: String? = nil,
        extraQueryItems: [URLQueryItem] = []
    ) -> OidcAuthorizationRequest {
        let verifier = OidcPkce.randomUrlSafe()
        let state = OidcPkce.randomUrlSafe(16)
        let nonce = OidcPkce.randomUrlSafe(16)
        var c = URLComponents(url: settings.authorizeEndpoint, resolvingAgainstBaseURL: false)!
        var items = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: settings.clientId),
            URLQueryItem(name: "redirect_uri", value: settings.redirectUri.absoluteString),
            URLQueryItem(name: "scope", value: settings.scopes.joined(separator: " ")),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: OidcPkce.challenge(for: verifier)),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        if let prompt, !prompt.isEmpty {
            items.append(URLQueryItem(name: "prompt", value: prompt))
        }
        for extra in extraQueryItems where !items.contains(where: { $0.name == extra.name }) {
            items.append(extra)
        }
        c.queryItems = items
        return OidcAuthorizationRequest(url: c.url!, state: state, codeVerifier: verifier, nonce: nonce)
    }

    /// Reads `code` from the callback URL after checking `state` and `error`.
    public func code(from callback: URL, for request: OidcAuthorizationRequest) throws -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
        if let error = value("error") { throw OidcError.callbackError(value("error_description") ?? error) }
        guard value("state") == request.state else { throw OidcError.stateMismatch }
        guard let code = value("code"), !code.isEmpty else { throw OidcError.missingCode }
        return code
    }

    public func exchange(code: String, for request: OidcAuthorizationRequest, now: Date = Date()) async throws -> OidcTokens {
        try await tokenRequest([
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.redirectUri.absoluteString,
            "client_id": settings.clientId,
            "code_verifier": request.codeVerifier,
        ], now: now)
    }

    public func refresh(_ refreshToken: String, now: Date = Date()) async throws -> OidcTokens {
        try await tokenRequest([
            "grant_type": "refresh_token",
            "refresh_token": refreshToken,
            "client_id": settings.clientId,
        ], now: now)
    }

    /// Best-effort RFC 7009 token revocation so server-side refresh tokens end immediately on sign-out.
    public func revoke(_ token: String, tokenTypeHint: String = "refresh_token") async {
        var req = URLRequest(url: settings.revocationEndpoint)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue(Self.defaultUserAgent, forHTTPHeaderField: "User-Agent")
        req.httpBody = Self.formEncode([
            "token": token,
            "token_type_hint": tokenTypeHint,
            "client_id": settings.clientId,
        ]).data(using: .utf8)
        req.timeoutInterval = 5
        _ = try? await http(req)
    }

    private func tokenRequest(_ form: [String: String], now: Date) async throws -> OidcTokens {
        var req = URLRequest(url: settings.tokenEndpoint)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue(Self.defaultUserAgent, forHTTPHeaderField: "User-Agent")
        req.httpBody = Self.formEncode(form).data(using: .utf8)
        req.timeoutInterval = 20
        let (data, response) = try await http(req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200...299).contains(status) else {
            let msg = (obj["error_description"] as? String)
                ?? (obj["message"] as? String)
                ?? (obj["error"] as? String)
                ?? "HTTP \(status)"
            throw OidcError.tokenEndpoint(status: status, message: msg)
        }
        guard let access = obj["access_token"] as? String, !access.isEmpty else { throw OidcError.badTokenResponse }
        let expiresIn = (obj["expires_in"] as? Double) ?? (obj["expires_in"] as? Int).map(Double.init) ?? 300
        return OidcTokens(
            accessToken: access,
            accessTokenExpiry: now.addingTimeInterval(expiresIn),
            refreshToken: obj["refresh_token"] as? String,
            idToken: obj["id_token"] as? String
        )
    }

    static func formEncode(_ form: [String: String]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return form.sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")" }
            .joined(separator: "&")
    }
}

/// Where the refresh token lives. `KeychainRefreshTokenStore` in the app; in-memory in tests.
public protocol OidcRefreshTokenStore: Sendable {
    func load() -> String?
    func save(_ token: String?)
}

/// Optional extension allowing a store to also persist the full access+refresh snapshot.
public protocol OidcTokenSnapshotStore: Sendable {
    func loadSnapshot() -> OidcTokenSnapshot?
    func saveSnapshot(_ snapshot: OidcTokenSnapshot?)
}

public struct KeychainRefreshTokenStore: OidcRefreshTokenStore, OidcTokenSnapshotStore {
    private let item: KeychainItem
    private let snapshotItem: KeychainItem
    /// `service` scopes the item to one app / identity provider.
    public init(service: String, account: String = "oidc-refresh-token") {
        item = KeychainItem(service: service, account: account)
        snapshotItem = KeychainItem(service: service, account: "\(account).snapshot")
    }
    public func load() -> String? { item.read().flatMap { String(data: $0, encoding: .utf8) } }
    public func save(_ token: String?) {
        if let token {
            try? item.write(Data(token.utf8))
        } else {
            item.delete()
            snapshotItem.delete()
        }
    }
    public func loadSnapshot() -> OidcTokenSnapshot? {
        guard let data = snapshotItem.read() else { return nil }
        return try? JSONDecoder().decode(OidcTokenSnapshot.self, from: data)
    }
    public func saveSnapshot(_ snapshot: OidcTokenSnapshot?) {
        if let snapshot, let data = try? JSONEncoder().encode(snapshot) {
            try? snapshotItem.write(data)
        } else {
            snapshotItem.delete()
        }
    }
}

/// Holds the session: refreshes the access token only when it is about to expire, one refresh at
/// a time (Rauthy deletes a used refresh token, so two parallel refreshes would sign the user out),
/// and never before the refresh token is valid (Rauthy takes that for a stolen token and ends the
/// session).
public actor OidcSession {
    private let client: OidcClient
    private let store: any OidcRefreshTokenStore
    private var current: OidcTokens?
    /// When `current` arrived. Its refresh token is valid only some time after that.
    private var receivedAt: Date?
    private var refreshing: Task<OidcTokens, Error>?
    /// Bumped by every sign-in and sign-out: a refresh that started before one must not write
    /// its (rotated) refresh token back afterwards.
    private var epoch: UInt64 = 0
    /// Refresh when the access token has less than this left.
    static let refreshMargin: TimeInterval = 60

    public init(client: OidcClient, store: any OidcRefreshTokenStore) {
        self.client = client
        self.store = store
        if let snapshot = (store as? any OidcTokenSnapshotStore)?.loadSnapshot() {
            let fallbackRefresh = store.load()
            current = OidcTokens(
                accessToken: snapshot.accessToken,
                accessTokenExpiry: snapshot.accessTokenExpiry,
                refreshToken: snapshot.refreshToken ?? fallbackRefresh,
                idToken: snapshot.idToken
            )
            receivedAt = snapshot.receivedAt
        }
    }

    public nonisolated var isSignedIn: Bool {
        if store.load() != nil {
            return true
        }
        if let snapshot = (store as? any OidcTokenSnapshotStore)?.loadSnapshot() {
            return snapshot.accessTokenExpiry > Date()
        }
        return false
    }

    public func signedIn(with tokens: OidcTokens, now: Date = Date()) {
        epoch &+= 1
        install(tokens, receivedAt: now)
    }

    private func install(_ tokens: OidcTokens, receivedAt: Date) {
        current = tokens
        self.receivedAt = receivedAt
        if let r = tokens.refreshToken { store.save(r) }
        (store as? any OidcTokenSnapshotStore)?.saveSnapshot(OidcTokenSnapshot(tokens, receivedAt: receivedAt))
    }

    public func signOut() {
        let rtToRevoke = current?.refreshToken ?? store.load()
        epoch &+= 1
        current = nil
        receivedAt = nil
        refreshing?.cancel()
        refreshing = nil
        store.save(nil)
        (store as? any OidcTokenSnapshotStore)?.saveSnapshot(nil)
        if let rtToRevoke {
            let client = client
            Task { await client.revoke(rtToRevoke) }
        }
    }

    /// Marks the access token as expired (the relay said 401), so it is refreshed as soon as the
    /// refresh token is valid. Until then requests keep using it: the relay may take it again, and
    /// a relay that does not is no reason to lose the session.
    public func invalidateAccessToken() {
        if let t = current {
            let expired = OidcTokens(
                accessToken: t.accessToken,
                accessTokenExpiry: .distantPast,
                refreshToken: t.refreshToken,
                idToken: t.idToken
            )
            current = expired
            (store as? any OidcTokenSnapshotStore)?.saveSnapshot(OidcTokenSnapshot(expired, receivedAt: receivedAt))
        } else {
            (store as? any OidcTokenSnapshotStore)?.saveSnapshot(nil)
        }
    }

    /// Whether the refresh token is not valid yet. A clock that was set back to before the tokens
    /// arrived says nothing about their age, so it does not hold the refresh back.
    private func isTooEarlyToRefresh(_ tokens: OidcTokens, now: Date) -> Bool {
        guard let receivedAt, let wait = tokens.refreshToken.flatMap(OidcRefreshWindow.wait) else { return false }
        let age = now.timeIntervalSince(receivedAt)
        return age >= 0 && age < wait
    }

    /// The statuses that mean "later", not "this refresh token is dead": request timeout, too early,
    /// too many requests.
    private static let temporaryStatuses: Set<Int> = [408, 425, 429]

    /// A valid access token, refreshing if needed. `force` refreshes even if the current one looks
    /// valid (after a 401), but not before the refresh token is valid.
    public func accessToken(now: Date = Date(), force: Bool = false) async throws -> String {
        if let t = current {
            let isFresh = !force && t.accessTokenExpiry.timeIntervalSince(now) > Self.refreshMargin
            if isFresh || isTooEarlyToRefresh(t, now: now) { return t.accessToken }
        }
        if let task = refreshing { return try await task.value.accessToken }
        guard let refreshToken = current?.refreshToken ?? store.load() else { throw OidcError.notSignedIn }
        let client = client
        let task = Task { try await client.refresh(refreshToken, now: now) }
        let started = epoch
        let sent = ContinuousClock.now
        refreshing = task
        defer { if epoch == started { refreshing = nil } }
        do {
            let tokens: OidcTokens
            do {
                tokens = try await task.value
            } catch where epoch != started {
                // signOut() cancelled this refresh: report "signed out", not CancellationError.
                throw OidcError.notSignedIn
            }
            // Signed out (or in again) while the request was in flight: drop the result.
            guard epoch == started else { throw OidcError.notSignedIn }
            // Rauthy rotates refresh tokens; keep the old one if none came back.
            let kept = OidcTokens(
                accessToken: tokens.accessToken, accessTokenExpiry: tokens.accessTokenExpiry,
                refreshToken: tokens.refreshToken ?? refreshToken, idToken: tokens.idToken
            )
            // The server issued the tokens after `now`, by up to the time the request took.
            let took = sent.duration(to: .now) / .seconds(1)
            install(kept, receivedAt: now.addingTimeInterval(took))
            return kept.accessToken
        } catch let OidcError.tokenEndpoint(status, _)
            where (400...499).contains(status) && !Self.temporaryStatuses.contains(status) {
            // The refresh token is dead (expired, revoked, or the user was disabled).
            if epoch == started { signOut() }
            throw OidcError.notSignedIn
        }
    }
}

/// One `OidcSession` per settings for the whole process, so every briefing request shares the
/// same refresh (Rauthy deletes a used refresh token).
public final class OidcSessionRegistry: @unchecked Sendable {
    public static let shared = OidcSessionRegistry()
    private let lock = NSLock()
    private var sessions: [String: OidcSession] = [:]

    public func session(for settings: OidcSettings) -> OidcSession {
        lock.lock()
        defer { lock.unlock() }
        let key = settings.issuer.absoluteString + "|" + settings.clientId
        if let s = sessions[key] { return s }
        let s = OidcSession(
            client: OidcClient(settings: settings),
            store: KeychainRefreshTokenStore(service: "authgate." + settings.clientId)
        )
        sessions[key] = s
        return s
    }
}

/// A generic-password Keychain item that never leaves this device
/// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: not synced, not in backups).
struct KeychainItem: Sendable {
    let service: String
    let account: String

    func read() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    func write(_ data: Data) throws {
        delete()
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw AuthgateKeychainError(status: status) }
    }

    func delete() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

public struct AuthgateKeychainError: Error, Equatable, Sendable {
    public let status: OSStatus
}
