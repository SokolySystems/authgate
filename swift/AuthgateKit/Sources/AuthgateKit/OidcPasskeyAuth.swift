import AuthenticationServices
import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Credential descriptor returned in `/oidc/passkey/challenge`'s `public_key.allowCredentials`.
public struct OidcPasskeyAllowCredential: Equatable, Sendable {
    public let id: String
    public let type: String

    public init(id: String, type: String = "public-key") {
        self.id = id
        self.type = type
    }
}

/// Parsed challenge payload from `POST <issuer>/oidc/passkey/challenge`.
public struct OidcPasskeyChallenge: Equatable, Sendable {
    public let authSession: String
    public let challenge: String
    public let rpId: String
    public let allowCredentials: [OidcPasskeyAllowCredential]
    public let userVerification: String?

    public init(
        authSession: String,
        challenge: String,
        rpId: String,
        allowCredentials: [OidcPasskeyAllowCredential] = [],
        userVerification: String? = nil
    ) {
        self.authSession = authSession
        self.challenge = challenge
        self.rpId = rpId
        self.allowCredentials = allowCredentials
        self.userVerification = userVerification
    }
}

/// Base64url-encoded WebAuthn assertion returned by the platform passkey authenticator.
public struct OidcPasskeyAssertion: Equatable, Sendable {
    public let credentialId: String
    public let authenticatorData: String
    public let clientDataJSON: String
    public let signature: String
    public let userHandle: String?

    public init(
        credentialId: String,
        authenticatorData: String,
        clientDataJSON: String,
        signature: String,
        userHandle: String? = nil
    ) {
        self.credentialId = credentialId
        self.authenticatorData = authenticatorData
        self.clientDataJSON = clientDataJSON
        self.signature = signature
        self.userHandle = userHandle
    }
}

/// Outcome of `POST <issuer>/oidc/passkey/challenge`.
public enum OidcPasskeyChallengeOutcome: Equatable, Sendable {
    case challenge(OidcPasskeyChallenge)
    case fallbackToWeb
}

/// Outcome of `POST <issuer>/oidc/passkey/authorize`.
public enum OidcPasskeyAuthorizeOutcome: Equatable, Sendable {
    case authorized(code: String)
    case fallbackToWeb
}

/// Result of running the native passkey OIDC login flow before any web session fallback.
public enum OidcPasskeyFlowResult: Equatable, Sendable {
    case signedIn(OidcTokens)
    case fallbackToWeb
}

/// Stateless client for the native passkey OIDC challenge -> assertion -> authorize -> token flow.
public struct OidcPasskeyClient: Sendable {
    public let settings: OidcSettings
    private let http: @Sendable (URLRequest) async throws -> (Data, URLResponse)
    private let oidcClient: OidcClient

    public init(
        settings: OidcSettings,
        http: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse) = { try await URLSession.shared.data(for: $0) }
    ) {
        self.settings = settings
        self.http = http
        self.oidcClient = OidcClient(settings: settings, http: http)
    }

    /// Step 1: Request a WebAuthn challenge from `POST <issuer>/oidc/passkey/challenge`.
    public func requestChallenge() async throws -> OidcPasskeyChallengeOutcome {
        let req = try makeJsonPost(
            url: settings.passkeyChallengeEndpoint,
            body: ["client_id": settings.clientId]
        )
        let (data, response) = try await http(req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if Self.isUnsupportedPasskeyStatus(status) {
            return .fallbackToWeb
        }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        if let obj, Self.isRedirectToWeb(obj) {
            return .fallbackToWeb
        }
        guard (200...299).contains(status) else {
            throw OidcError.tokenEndpoint(status: status, message: Self.errorMessage(from: obj, status: status))
        }
        guard let obj,
              let authSession = Self.nonEmptyString(obj["auth_session"]),
              let publicKey = obj["public_key"] as? [String: Any],
              let challenge = Self.nonEmptyString(publicKey["challenge"]),
              OidcPkce.base64UrlDecode(challenge) != nil,
              let rpId = Self.nonEmptyString(publicKey["rpId"]) ?? Self.nonEmptyString(publicKey["rp_id"])
        else {
            throw OidcError.badTokenResponse
        }

        let rawAllow = (publicKey["allowCredentials"] as? [[String: Any]])
            ?? (publicKey["allow_credentials"] as? [[String: Any]])
            ?? []
        let allowCredentials = rawAllow.compactMap { entry -> OidcPasskeyAllowCredential? in
            guard let id = Self.nonEmptyString(entry["id"]) else { return nil }
            let type = Self.nonEmptyString(entry["type"]) ?? "public-key"
            return OidcPasskeyAllowCredential(id: id, type: type)
        }
        let userVerification = Self.nonEmptyString(publicKey["userVerification"])
            ?? Self.nonEmptyString(publicKey["user_verification"])

        return .challenge(
            OidcPasskeyChallenge(
                authSession: authSession,
                challenge: challenge,
                rpId: rpId,
                allowCredentials: allowCredentials,
                userVerification: userVerification
            )
        )
    }

    /// Step 3: Submit the signed passkey assertion and PKCE S256 parameters to `POST <issuer>/oidc/passkey/authorize`.
    public func authorize(
        authSession: String,
        assertion: OidcPasskeyAssertion,
        request: OidcAuthorizationRequest
    ) async throws -> OidcPasskeyAuthorizeOutcome {
        var responseDict: [String: Any] = [
            "authenticatorData": assertion.authenticatorData,
            "clientDataJSON": assertion.clientDataJSON,
            "signature": assertion.signature,
        ]
        if let userHandle = assertion.userHandle, !userHandle.isEmpty {
            responseDict["userHandle"] = userHandle
        }

        let payload: [String: Any] = [
            "auth_session": authSession,
            "credential": [
                "id": assertion.credentialId,
                "rawId": assertion.credentialId,
                "type": "public-key",
                "response": responseDict,
            ],
            "client_id": settings.clientId,
            "redirect_uri": settings.redirectUri.absoluteString,
            "code_challenge": OidcPkce.challenge(for: request.codeVerifier),
            "code_challenge_method": "S256",
            "scope": settings.scopes.joined(separator: " "),
            "nonce": request.nonce,
            "state": request.state,
        ]

        let req = try makeJsonPost(url: settings.passkeyAuthorizeEndpoint, body: payload)
        let (data, response) = try await http(req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if Self.isUnsupportedPasskeyStatus(status) {
            return .fallbackToWeb
        }
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        if let obj, Self.isRedirectToWeb(obj) {
            return .fallbackToWeb
        }
        guard (200...299).contains(status) else {
            throw OidcError.tokenEndpoint(status: status, message: Self.errorMessage(from: obj, status: status))
        }
        guard let obj else {
            throw OidcError.badTokenResponse
        }
        if let returnedState = obj["state"] as? String, returnedState != request.state {
            throw OidcError.stateMismatch
        }
        guard let code = Self.nonEmptyString(obj["authorization_code"]) ?? Self.nonEmptyString(obj["code"]) else {
            throw OidcError.missingCode
        }
        return .authorized(code: code)
    }

    /// Runs Steps 1 -> 2 -> 3 -> 4 (challenge, platform passkey assertion, authorize, and `/oidc/token` exchange).
    /// Returns `.fallbackToWeb` when the server or authenticator indicates web login should be used;
    /// rethrows `ASAuthorizationError.canceled` directly so callers treat user cancellation silently.
    public func signIn(
        prompt: String? = nil,
        extraQueryItems: [URLQueryItem] = [],
        now: Date = Date(),
        performAssertion: @Sendable (OidcPasskeyChallenge) async throws -> OidcPasskeyAssertion
    ) async throws -> OidcPasskeyFlowResult {
        let challenge: OidcPasskeyChallenge
        switch try await requestChallenge() {
        case .fallbackToWeb:
            return .fallbackToWeb
        case let .challenge(c):
            challenge = c
        }

        let assertion: OidcPasskeyAssertion
        do {
            assertion = try await performAssertion(challenge)
        } catch let authError as ASAuthorizationError {
            if authError.code == .canceled {
                throw authError
            }
            return .fallbackToWeb
        }

        let pkceRequest = oidcClient.makeAuthorizationRequest(prompt: prompt, extraQueryItems: extraQueryItems)
        let code: String
        switch try await authorize(authSession: challenge.authSession, assertion: assertion, request: pkceRequest) {
        case .fallbackToWeb:
            return .fallbackToWeb
        case let .authorized(authorizationCode):
            code = authorizationCode
        }

        let tokens = try await oidcClient.exchange(code: code, for: pkceRequest, now: now)
        return .signedIn(tokens)
    }

    private func makeJsonPost(url: URL, body: [String: Any]) throws -> URLRequest {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(OidcClient.defaultUserAgent, forHTTPHeaderField: "User-Agent")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        req.timeoutInterval = 20
        return req
    }

    private static func isUnsupportedPasskeyStatus(_ status: Int) -> Bool {
        status == 404 || status == 405 || status == 501
    }

    static func isRedirectToWeb(_ obj: [String: Any]) -> Bool {
        if let flag = obj["redirect_to_web"] as? Bool {
            return flag
        }
        if let url = obj["redirect_to_web"] as? String {
            return !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return false
    }

    private static func nonEmptyString(_ value: Any?) -> String? {
        guard let str = value as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func errorMessage(from obj: [String: Any]?, status: Int) -> String {
        (obj?["error_description"] as? String)
            ?? (obj?["message"] as? String)
            ?? (obj?["error"] as? String)
            ?? "HTTP \(status)"
    }
}

#if canImport(UIKit)
/// Performs native WebAuthn assertion requests on iOS/iPadOS/visionOS via `ASAuthorizationController`.
@MainActor
final class AuthgatePasskeyController: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private var continuation: CheckedContinuation<OidcPasskeyAssertion, Error>?
    private var activeController: ASAuthorizationController?

    func performAssertion(for challenge: OidcPasskeyChallenge) async throws -> OidcPasskeyAssertion {
        guard let challengeData = OidcPkce.base64UrlDecode(challenge.challenge) else {
            throw OidcError.badTokenResponse
        }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: challenge.rpId)
        let request = provider.createCredentialAssertionRequest(challenge: challengeData)
        if !challenge.allowCredentials.isEmpty {
            let descriptors = challenge.allowCredentials.compactMap { cred -> ASAuthorizationPlatformPublicKeyCredentialDescriptor? in
                guard let idData = OidcPkce.base64UrlDecode(cred.id) else { return nil }
                return ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: idData)
            }
            if !descriptors.isEmpty {
                request.allowedCredentials = descriptors
            }
        }
        if let uv = challenge.userVerification?.lowercased() {
            switch uv {
            case "required":
                request.userVerificationPreference = .required
            case "preferred":
                request.userVerificationPreference = .preferred
            case "discouraged":
                request.userVerificationPreference = .discouraged
            default:
                break
            }
        }

        return try await withCheckedThrowingContinuation { cont in
            self.continuation = cont
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            self.activeController = controller
            controller.performRequests()
        }
    }

    func presentationAnchor(for _: ASAuthorizationController) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.keyWindow }
            .first ?? ASPresentationAnchor()
    }

    nonisolated func authorizationController(
        controller _: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        Task { @MainActor in
            guard let cont = self.continuation else { return }
            self.continuation = nil
            self.activeController = nil

            guard let assertion = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
                cont.resume(throwing: ASAuthorizationError(.invalidResponse))
                return
            }
            let rawUserID: Data? = assertion.userID
            let userHandle = rawUserID.flatMap { $0.isEmpty ? nil : OidcPkce.base64Url($0) }
            cont.resume(
                returning: OidcPasskeyAssertion(
                    credentialId: OidcPkce.base64Url(assertion.credentialID),
                    authenticatorData: OidcPkce.base64Url(assertion.rawAuthenticatorData),
                    clientDataJSON: OidcPkce.base64Url(assertion.rawClientDataJSON),
                    signature: OidcPkce.base64Url(assertion.signature),
                    userHandle: userHandle
                )
            )
        }
    }

    nonisolated func authorizationController(
        controller _: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        Task { @MainActor in
            guard let cont = self.continuation else { return }
            self.continuation = nil
            self.activeController = nil
            cont.resume(throwing: error)
        }
    }
}
#endif
